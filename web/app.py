"""
Zero-dependency Web Dashboard backend (Python stdlib ThreadingHTTPServer + SSE).
Provides:
- Real-time Server-Sent Events (/api/events) streaming live NGTP TCP frames & chunk telemetry
- File upload & sample generator triggering REAL NGTP binary TCP socket transfers
- Post-transfer on-disk Re-Verify and 1-bit Disk Tamper simulation
- Server status, LAN IP discovery, and HMAC secret configuration
"""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import queue
import socket
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

from client.tcp_client import NGTPTCPClient, TransferConfig
from core.events import EventBus, global_event_bus
from core.integrity import sanitize_filename
from core.protocol import DEFAULT_CHUNK_SIZE
from server.tcp_server import NGTPTCPServer

STATIC_DIR = Path(__file__).parent / "static"


def discover_local_ips() -> list[str]:
    ips = {"127.0.0.1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127."):
                ips.add(ip)
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ips.add(s.getsockname()[0])
    except OSError:
        pass
    return sorted(ips)


class DashboardContext:
    def __init__(
        self,
        tcp_server: NGTPTCPServer,
        event_bus: Optional[EventBus] = None,
        staging_dir: Optional[Path] = None,
    ) -> None:
        self.tcp_server = tcp_server
        self.event_bus = event_bus or global_event_bus
        self.staging_dir = (staging_dir or (tcp_server.storage_dir / "client_staging")).resolve()
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self._transfer_lock = threading.Lock()
        self._active_transfer_thread: Optional[threading.Thread] = None
        self._last_result: Optional[Dict[str, Any]] = None

    def start_transfer_async(self, config: TransferConfig) -> Dict[str, Any]:
        def _worker() -> None:
            client = NGTPTCPClient(event_bus=self.event_bus)
            result = client.send_file(config)
            with self._transfer_lock:
                self._last_result = result.to_dict()

        t = threading.Thread(target=_worker, name="ngtp-ui-client", daemon=True)
        with self._transfer_lock:
            self._active_transfer_thread = t
        t.start()
        return {"started": True, "filename": Path(config.file_path).name}

    def generate_sample_file(self, size_kb: int, deterministic: bool = True) -> Path:
        size_kb = max(16, min(size_kb, 10240))  # 16 KB .. 10 MB
        total_bytes = size_kb * 1024
        if deterministic:
            fname = f"sample_payload_{size_kb}KB.bin"
            path = self.staging_dir / fname
            if not path.exists() or path.stat().st_size != total_bytes:
                # Deterministic pseudo-random binary payload so Resume demo matches SHA-256 across runs
                seed_block = hashlib.sha256(f"NGTP-SAMPLE-{size_kb}".encode()).digest()
                with path.open("wb") as f:
                    written = 0
                    counter = 0
                    while written < total_bytes:
                        block = hashlib.sha512(seed_block + counter.to_bytes(4, "big")).digest() * 16
                        to_write = min(len(block), total_bytes - written)
                        f.write(block[:to_write])
                        written += to_write
                        counter += 1
            return path
        else:
            fname = f"random_payload_{size_kb}KB_{int(time.time())}.bin"
            path = self.staging_dir / fname
            path.write_bytes(os.urandom(total_bytes))
            return path


def make_handler_class(ctx: DashboardContext):
    class DashboardHTTPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep terminal output clean; telemetry goes through EventBus
            return

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def _serve_static(self, rel_path: str) -> None:
            clean_rel = rel_path.lstrip("/") or "index.html"
            target = (STATIC_DIR / clean_rel).resolve()
            if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.exists() or not target.is_file():
                self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
                return
            mime, _ = mimetypes.guess_type(str(target))
            content = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            if path == "/" or path == "/index.html":
                self._serve_static("index.html")
                return
            if path.startswith("/static/"):
                self._serve_static(path[len("/static/"):])
                return

            if path == "/api/status":
                status = ctx.tcp_server.get_status()
                status["local_ips"] = discover_local_ips()
                status["last_result"] = ctx._last_result
                self._send_json(status)
                return

            if path == "/api/history":
                limit = int(query.get("limit", ["40"])[0])
                self._send_json({"records": ctx.tcp_server.get_audit_history(limit=limit)})
                return

            if path == "/api/events/recent":
                self._send_json({"events": ctx.event_bus.recent_events(limit=120)})
                return

            if path == "/api/events":
                self._handle_sse()
                return

            if path == "/api/files/download":
                record_id = query.get("record_id", [""])[0]
                records = ctx.tcp_server.get_audit_history(limit=200)
                target_rec = next((r for r in records if r.get("record_id") == record_id), None)
                if not target_rec:
                    self._send_json({"error": "Record not found"}, HTTPStatus.NOT_FOUND)
                    return
                saved = Path(target_rec["saved_path"])
                if not saved.exists():
                    self._send_json({"error": "File not found on disk"}, HTTPStatus.NOT_FOUND)
                    return
                data = saved.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", f'attachment; filename="{saved.name}"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            self._send_json({"error": "Endpoint not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            try:
                if path == "/api/server/config":
                    body = self._read_json_body()
                    if "hmac_secret" in body:
                        ctx.tcp_server.set_hmac_secret(str(body["hmac_secret"]))
                    self._send_json(ctx.tcp_server.get_status())
                    return

                if path == "/api/transfer/sample":
                    body = self._read_json_body()
                    size_kb = int(body.get("size_kb", 512))
                    deterministic = bool(body.get("deterministic", True))
                    sample_path = ctx.generate_sample_file(size_kb, deterministic=deterministic)

                    cfg = self._build_transfer_config(sample_path, body)
                    res = ctx.start_transfer_async(cfg)
                    self._send_json(res, HTTPStatus.ACCEPTED)
                    return

                if path == "/api/transfer/upload":
                    length = int(self.headers.get("Content-Length", "0"))
                    if length > 50 * 1024 * 1024:
                        self._send_json({"error": "File exceeds 50 MB dashboard upload limit"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                        return
                    filename = sanitize_filename(
                        urllib.parse.unquote(query.get("filename", ["uploaded.bin"])[0])
                    )
                    staged = ctx.staging_dir / filename
                    remaining = length
                    with staged.open("wb") as f:
                        while remaining > 0:
                            chunk = self.rfile.read(min(65536, remaining))
                            if not chunk:
                                break
                            f.write(chunk)
                            remaining -= len(chunk)

                    params = {k: v[0] for k, v in query.items()}
                    cfg = self._build_transfer_config(staged, params)
                    res = ctx.start_transfer_async(cfg)
                    self._send_json(res, HTTPStatus.ACCEPTED)
                    return

                if path == "/api/audit/reverify":
                    body = self._read_json_body()
                    record_id = str(body.get("record_id", ""))
                    res = ctx.tcp_server.reverify_saved_file(record_id)
                    self._send_json(res)
                    return

                if path == "/api/audit/tamper":
                    body = self._read_json_body()
                    record_id = str(body.get("record_id", ""))
                    res = ctx.tcp_server.tamper_saved_file(record_id)
                    self._send_json(res)
                    return

                self._send_json({"error": "Endpoint not found"}, HTTPStatus.NOT_FOUND)
            except Exception as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

        def _build_transfer_config(self, file_path: Path, params: Dict[str, Any]) -> TransferConfig:
            def _to_bool(val: Any, default: bool = False) -> bool:
                if isinstance(val, bool):
                    return val
                if val is None:
                    return default
                return str(val).lower() in {"1", "true", "yes", "on"}

            stop_raw = params.get("stop_after_chunks")
            stop_after = int(stop_raw) if stop_raw not in (None, "", "null", "0", 0) else None
            corrupt_pct = float(params.get("corrupt_rate", 0.0))
            corrupt_prob = corrupt_pct / 100.0 if corrupt_pct > 1.0 else max(0.0, corrupt_pct)

            return TransferConfig(
                host=str(params.get("host", "127.0.0.1")).strip() or "127.0.0.1",
                port=int(params.get("port", ctx.tcp_server.bound_port)),
                file_path=file_path,
                chunk_size=int(params.get("chunk_size", DEFAULT_CHUNK_SIZE)),
                max_retries=int(params.get("max_retries", 5)),
                hmac_secret=str(params.get("hmac_secret", "")).strip() or None,
                enable_resume=_to_bool(params.get("enable_resume"), True),
                corrupt_probability=min(1.0, max(0.0, corrupt_prob)),
                corrupt_on_retry=_to_bool(params.get("corrupt_on_retry"), False),
                simulate_e2e_tamper=_to_bool(params.get("simulate_e2e_tamper"), False),
                latency_ms=max(0, min(500, int(params.get("latency_ms", 0)))),
                stop_after_chunks=stop_after,
            )

        def _handle_sse(self) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            sub_queue = ctx.event_bus.subscribe()
            try:
                # Initial hello comment
                self.wfile.write(b": connected to NGTP telemetry stream\n\n")
                self.wfile.flush()

                while True:
                    try:
                        event = sub_queue.get(timeout=15.0)
                        payload = f"event: {event['type']}\ndata: {json.dumps(event, ensure_ascii=False)}\n\n"
                        self.wfile.write(payload.encode("utf-8"))
                        self.wfile.flush()
                    except queue.Empty:
                        # Keep-alive heartbeat
                        self.wfile.write(b": heartbeat\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass
            finally:
                ctx.event_bus.unsubscribe(sub_queue)

    return DashboardHTTPHandler


class DashboardWebServer:
    def __init__(
        self,
        tcp_server: NGTPTCPServer,
        web_host: str = "127.0.0.1",
        web_port: int = 8080,
        event_bus: Optional[EventBus] = None,
    ) -> None:
        self.ctx = DashboardContext(tcp_server=tcp_server, event_bus=event_bus)
        self.web_host = web_host
        self.web_port = web_port
        self._httpd = ThreadingHTTPServer((web_host, web_port), make_handler_class(self.ctx))
        self._httpd.daemon_threads = True

    @property
    def bound_port(self) -> int:
        return int(self._httpd.server_address[1])

    def serve_forever(self) -> None:
        try:
            self._httpd.serve_forever(poll_interval=0.4)
        except KeyboardInterrupt:
            pass
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
