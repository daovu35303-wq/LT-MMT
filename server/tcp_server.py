"""
Multi-threaded NGTP TCP Server with:
- Binary NGTP v1.0 framing over raw TCP sockets
- Concurrent multi-client session handling via threading
- Layer 1: Per-chunk CRC-32 verification + ARQ CHUNK_NACK retransmission requests
- Layer 2: End-to-End SHA-256 & MD5 file integrity verification
- Layer 3: Optional HMAC-SHA256 origin authenticity verification
- Resumable chunked transfers (.part + .meta.json)
- Persistent JSON audit log + post-transfer on-disk re-verification
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from core.events import EventBus, global_event_bus
from core.integrity import (
    compute_file_digest,
    sanitize_filename,
    tamper_file_one_byte,
    verify_session_hmac,
)
from core.protocol import (
    FrameFlags,
    MsgType,
    ProtocolError,
    recv_frame,
    send_json_frame,
)


class NGTPTCPServer:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 9000,
        storage_dir: str | Path = "storage",
        hmac_secret: Optional[str] = None,
        event_bus: Optional[EventBus] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.storage_dir = Path(storage_dir).resolve()
        self.received_dir = self.storage_dir / "received"
        self.partials_dir = self.storage_dir / "partials"
        self.audit_file = self.storage_dir / "audit_log.json"
        self.hmac_secret = hmac_secret or ""
        self.event_bus = event_bus or global_event_bus

        self.received_dir.mkdir(parents=True, exist_ok=True)
        self.partials_dir.mkdir(parents=True, exist_ok=True)

        self._sock: Optional[socket.socket] = None
        self._running = False
        self._accept_thread: Optional[threading.Thread] = None
        self._client_threads: List[threading.Thread] = []
        self._lock = threading.Lock()
        self._audit_lock = threading.Lock()
        self._session_counter = 1000
        self._active_sessions: Dict[int, Dict[str, Any]] = {}
        self._started_at: Optional[float] = None
        self._stats = {
            "total_connections": 0,
            "completed_transfers": 0,
            "verified_transfers": 0,
            "failed_transfers": 0,
            "total_bytes_received": 0,
            "total_chunks_verified": 0,
            "total_nacks_sent": 0,
        }

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def bound_port(self) -> int:
        if self._sock:
            return int(self._sock.getsockname()[1])
        return self.port

    def set_hmac_secret(self, secret: str) -> None:
        with self._lock:
            self.hmac_secret = secret.strip()
        self.event_bus.publish(
            "server_config_updated",
            {"hmac_enabled": bool(self.hmac_secret)},
        )

    def start(self) -> None:
        if self._running:
            return
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(32)
        sock.settimeout(0.5)

        self._sock = sock
        self._running = True
        self._started_at = time.time()
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name="ngtp-tcp-accept", daemon=True
        )
        self._accept_thread.start()

        self.event_bus.publish(
            "server_started",
            {
                "host": self.host,
                "port": self.bound_port,
                "storage_dir": str(self.storage_dir),
                "hmac_required": bool(self.hmac_secret),
            },
        )

    def stop(self) -> None:
        self._running = False
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._accept_thread and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=2.0)
        self.event_bus.publish("server_stopped", {"port": self.port})

    def serve_forever(self) -> None:
        self.start()
        try:
            while self._running:
                time.sleep(0.3)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            active = list(self._active_sessions.values())
            stats = dict(self._stats)
            hmac_enabled = bool(self.hmac_secret)
        return {
            "running": self._running,
            "host": self.host,
            "port": self.bound_port,
            "uptime_sec": round(time.time() - self._started_at, 1) if self._started_at and self._running else 0.0,
            "hmac_enabled": hmac_enabled,
            "active_sessions": active,
            "stats": stats,
            "storage_dir": str(self.storage_dir),
        }

    def get_audit_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._audit_lock:
            records = self._load_audit_records_unlocked()
        return list(reversed(records[-limit:]))

    def reverify_saved_file(self, record_id: str) -> Dict[str, Any]:
        """Re-compute SHA-256 on an already received file and compare against its recorded hash."""
        with self._audit_lock:
            records = self._load_audit_records_unlocked()
            target = next((r for r in records if r.get("record_id") == record_id), None)
        if not target:
            raise FileNotFoundError(f"Audit record not found: {record_id}")
        saved_path = Path(target["saved_path"])
        if not saved_path.exists():
            raise FileNotFoundError(f"Saved file no longer exists on disk: {saved_path}")

        digest = compute_file_digest(saved_path)
        sha_match = digest.sha256 == target["client_sha256"]
        size_match = digest.file_size == target["file_size"]
        result = {
            "record_id": record_id,
            "filename": target["filename"],
            "saved_name": saved_path.name,
            "expected_sha256": target["client_sha256"],
            "current_sha256": digest.sha256,
            "expected_size": target["file_size"],
            "current_size": digest.file_size,
            "current_md5": digest.md5,
            "current_crc32": f"0x{digest.crc32:08X}",
            "intact": sha_match and size_match,
            "checked_at": round(time.time() * 1000),
        }
        self.event_bus.publish("file_reverified", result)
        return result

    def tamper_saved_file(self, record_id: str) -> Dict[str, Any]:
        """Flip 1 bit in a saved file on disk to demonstrate post-transfer integrity detection."""
        with self._audit_lock:
            records = self._load_audit_records_unlocked()
            target = next((r for r in records if r.get("record_id") == record_id), None)
        if not target:
            raise FileNotFoundError(f"Audit record not found: {record_id}")
        saved_path = Path(target["saved_path"])
        if not saved_path.exists():
            raise FileNotFoundError(f"Saved file not found: {saved_path}")
        info = tamper_file_one_byte(saved_path)
        info["record_id"] = record_id
        self.event_bus.publish("file_tampered_demo", info)
        return info

    def _next_session_id(self) -> int:
        with self._lock:
            self._session_counter += 1
            self._stats["total_connections"] += 1
            return self._session_counter

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while self._running:
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            t = threading.Thread(
                target=self._handle_client,
                args=(conn, addr),
                name=f"ngtp-client-{addr[0]}:{addr[1]}",
                daemon=True,
            )
            t.start()
            with self._lock:
                self._client_threads = [th for th in self._client_threads if th.is_alive()]
                self._client_threads.append(t)

    def _handle_client(self, conn: socket.socket, addr: tuple[str, int]) -> None:
        session_id = self._next_session_id()
        client_addr = f"{addr[0]}:{addr[1]}"
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn.settimeout(30.0)

        part_file = None
        meta_path: Optional[Path] = None
        part_path: Optional[Path] = None

        try:
            # 1. Wait for HELLO handshake frame
            hello_frame = recv_frame(conn)
            if hello_frame.header.msg_type != MsgType.HELLO:
                send_json_frame(
                    conn,
                    MsgType.ERROR,
                    {"code": "EXPECTED_HELLO", "message": "First frame must be HELLO"},
                    session_id=session_id,
                )
                return
            if not hello_frame.is_crc_valid:
                send_json_frame(
                    conn,
                    MsgType.ERROR,
                    {"code": "HELLO_CRC_INVALID", "message": "HELLO frame checksum failed"},
                    session_id=session_id,
                )
                return

            meta = hello_frame.payload_as_json()
            filename = sanitize_filename(str(meta.get("filename", "unnamed.bin")))
            file_size = int(meta.get("file_size", 0))
            chunk_size = max(1024, int(meta.get("chunk_size", 65536)))
            total_chunks = int(meta.get("total_chunks", 0))
            client_sha256 = str(meta.get("sha256", "")).lower()
            client_md5 = str(meta.get("md5", "")).lower()
            client_hmac = str(meta.get("hmac", "")).lower()
            resume_requested = bool(hello_frame.header.flags & FrameFlags.RESUME_REQ)
            hmac_flagged = bool(hello_frame.header.flags & FrameFlags.HMAC_ENABLED)

            # Prepare partial file & resume metadata
            resume_key = f"{client_sha256[:16]}_{filename}"
            part_path = self.partials_dir / f"{resume_key}.part"
            meta_path = self.partials_dir / f"{resume_key}.meta.json"

            received_chunks: Set[int] = set()
            resumed = False

            if resume_requested and part_path.exists() and meta_path.exists():
                try:
                    prev_meta = json.loads(meta_path.read_text(encoding="utf-8"))
                    if (
                        prev_meta.get("sha256") == client_sha256
                        and prev_meta.get("file_size") == file_size
                        and prev_meta.get("chunk_size") == chunk_size
                        and prev_meta.get("total_chunks") == total_chunks
                    ):
                        received_chunks = set(int(i) for i in prev_meta.get("received_chunks", []))
                        resumed = len(received_chunks) > 0
                except (OSError, ValueError):
                    received_chunks = set()

            if not resumed:
                with part_path.open("wb") as f:
                    if file_size > 0:
                        f.truncate(file_size)
                self._write_resume_meta(
                    meta_path,
                    filename=filename,
                    file_size=file_size,
                    chunk_size=chunk_size,
                    total_chunks=total_chunks,
                    sha256=client_sha256,
                    received_chunks=received_chunks,
                )

            session_info = {
                "session_id": session_id,
                "client": client_addr,
                "filename": filename,
                "file_size": file_size,
                "chunk_size": chunk_size,
                "total_chunks": total_chunks,
                "received_count": len(received_chunks),
                "nack_count": 0,
                "resumed": resumed,
                "resumed_chunks": len(received_chunks),
                "started_at": time.time(),
                "status": "RECEIVING",
            }
            with self._lock:
                self._active_sessions[session_id] = session_info

            self.event_bus.publish(
                "packet",
                {
                    "direction": "C->S",
                    "session_id": session_id,
                    "client": client_addr,
                    "header": hello_frame.header.to_dict(),
                    "detail": (
                        f"HELLO file='{filename}' size={file_size}B chunks={total_chunks} "
                        f"resume={resume_requested} hmac={hmac_flagged}"
                    ),
                },
            )
            self.event_bus.publish("session_started", dict(session_info))

            # 2. Send HELLO_ACK
            ack_body = {
                "session_id": session_id,
                "resumed": resumed,
                "received_chunks": sorted(received_chunks),
                "server_hmac_enabled": bool(self.hmac_secret),
            }
            ack_header = send_json_frame(
                conn,
                MsgType.HELLO_ACK,
                ack_body,
                session_id=session_id,
                flags=FrameFlags.RESUME_REQ if resumed else FrameFlags.NONE,
            )
            self.event_bus.publish(
                "packet",
                {
                    "direction": "S->C",
                    "session_id": session_id,
                    "client": client_addr,
                    "header": ack_header.to_dict(),
                    "detail": (
                        f"HELLO_ACK sid={session_id} resumed={resumed} "
                        f"already_have={len(received_chunks)}/{total_chunks}"
                    ),
                },
            )

            # 3. Receive chunks until FINISH
            part_file = part_path.open("r+b")
            session_nacks = 0
            session_bytes_wire = 0
            started_transfer = time.perf_counter()

            while True:
                frame = recv_frame(conn)
                mtype = frame.header.msg_type

                if mtype == MsgType.CHUNK_DATA:
                    seq = frame.header.seq_num
                    session_bytes_wire += len(frame.payload)

                    if seq >= total_chunks:
                        session_nacks += 1
                        with self._lock:
                            self._stats["total_nacks_sent"] += 1
                            session_info["nack_count"] = session_nacks
                        nack_hdr = send_json_frame(
                            conn,
                            MsgType.CHUNK_NACK,
                            {
                                "seq_num": seq,
                                "reason": "SEQ_OUT_OF_RANGE",
                                "expected_crc": f"0x{frame.header.checksum:08X}",
                                "actual_crc": f"0x{frame.computed_crc32:08X}",
                            },
                            session_id=session_id,
                            seq_num=seq,
                        )
                        self.event_bus.publish(
                            "packet",
                            {
                                "direction": "S->C",
                                "session_id": session_id,
                                "header": nack_hdr.to_dict(),
                                "detail": f"CHUNK_NACK seq={seq} reason=SEQ_OUT_OF_RANGE",
                            },
                        )
                        continue

                    if not frame.is_crc_valid:
                        session_nacks += 1
                        with self._lock:
                            self._stats["total_nacks_sent"] += 1
                            session_info["nack_count"] = session_nacks

                        nack_body = {
                            "seq_num": seq,
                            "reason": "CRC32_MISMATCH",
                            "expected_crc": f"0x{frame.header.checksum:08X}",
                            "actual_crc": f"0x{frame.computed_crc32:08X}",
                        }
                        nack_hdr = send_json_frame(
                            conn,
                            MsgType.CHUNK_NACK,
                            nack_body,
                            session_id=session_id,
                            seq_num=seq,
                        )
                        self.event_bus.publish(
                            "chunk_corrupted",
                            {
                                "session_id": session_id,
                                "seq_num": seq,
                                "total_chunks": total_chunks,
                                "expected_crc": nack_body["expected_crc"],
                                "actual_crc": nack_body["actual_crc"],
                                "payload_len": len(frame.payload),
                                "retransmit_flag": bool(frame.header.flags & FrameFlags.RETRANSMIT),
                            },
                        )
                        self.event_bus.publish(
                            "packet",
                            {
                                "direction": "S->C",
                                "session_id": session_id,
                                "header": nack_hdr.to_dict(),
                                "detail": (
                                    f"CHUNK_NACK seq={seq} CRC mismatch "
                                    f"(hdr={nack_body['expected_crc']} != calc={nack_body['actual_crc']})"
                                ),
                            },
                        )
                        continue

                    # Valid CRC-32 -> write chunk at deterministic offset
                    offset = seq * chunk_size
                    part_file.seek(offset)
                    part_file.write(frame.payload)
                    part_file.flush()

                    received_chunks.add(seq)
                    self._write_resume_meta(
                        meta_path,
                        filename=filename,
                        file_size=file_size,
                        chunk_size=chunk_size,
                        total_chunks=total_chunks,
                        sha256=client_sha256,
                        received_chunks=received_chunks,
                    )

                    with self._lock:
                        self._stats["total_chunks_verified"] += 1
                        self._stats["total_bytes_received"] += len(frame.payload)
                        session_info["received_count"] = len(received_chunks)

                    ack_hdr = send_json_frame(
                        conn,
                        MsgType.CHUNK_ACK,
                        {
                            "seq_num": seq,
                            "crc32": f"0x{frame.computed_crc32:08X}",
                            "received_count": len(received_chunks),
                        },
                        session_id=session_id,
                        seq_num=seq,
                    )
                    self.event_bus.publish(
                        "chunk_verified",
                        {
                            "session_id": session_id,
                            "seq_num": seq,
                            "total_chunks": total_chunks,
                            "received_count": len(received_chunks),
                            "payload_len": len(frame.payload),
                            "crc32": f"0x{frame.computed_crc32:08X}",
                            "retransmitted": bool(frame.header.flags & FrameFlags.RETRANSMIT),
                        },
                    )
                    self.event_bus.publish(
                        "packet",
                        {
                            "direction": "S->C",
                            "session_id": session_id,
                            "header": ack_hdr.to_dict(),
                            "detail": (
                                f"CHUNK_ACK seq={seq} len={len(frame.payload)}B "
                                f"crc=0x{frame.computed_crc32:08X}"
                                + (" [RECOVERED]" if (frame.header.flags & FrameFlags.RETRANSMIT) else "")
                            ),
                        },
                    )

                elif mtype == MsgType.FINISH:
                    self.event_bus.publish(
                        "packet",
                        {
                            "direction": "C->S",
                            "session_id": session_id,
                            "header": frame.header.to_dict(),
                            "detail": f"FINISH received_chunks={len(received_chunks)}/{total_chunks}",
                        },
                    )
                    part_file.flush()
                    part_file.close()
                    part_file = None

                    # Optional E2E tamper simulation (demonstrates Layer-2 SHA-256 catching post-chunk tampering)
                    simulated_e2e_tamper = bool(frame.header.flags & FrameFlags.TAMPER_E2E_SIM)
                    if simulated_e2e_tamper and file_size > 0:
                        tamper_file_one_byte(part_path)

                    # Layer 2: End-to-End SHA-256 + MD5 + Size check
                    missing_chunks = [i for i in range(total_chunks) if i not in received_chunks]
                    digest = compute_file_digest(part_path)
                    sha256_match = (digest.sha256 == client_sha256) and (len(missing_chunks) == 0)
                    size_match = digest.file_size == file_size
                    md5_match = (not client_md5) or (digest.md5 == client_md5)

                    # Layer 3: Origin Authenticity HMAC-SHA256
                    with self._lock:
                        server_secret = self.hmac_secret

                    hmac_status = "DISABLED"
                    hmac_ok = True
                    if server_secret or hmac_flagged:
                        if server_secret and client_hmac:
                            hmac_ok = verify_session_hmac(
                                server_secret, filename, digest.file_size, digest.sha256, client_hmac
                            )
                            hmac_status = "VERIFIED" if hmac_ok else "FAILED"
                        elif server_secret and not client_hmac:
                            hmac_ok = False
                            hmac_status = "MISSING_CLIENT_HMAC"
                        else:
                            hmac_ok = False
                            hmac_status = "SERVER_KEY_NOT_SET"

                    overall_verified = sha256_match and size_match and hmac_ok and len(missing_chunks) == 0
                    elapsed = max(0.001, time.perf_counter() - started_transfer)
                    throughput_mbps = round((file_size / (1024 * 1024)) / elapsed, 3)

                    saved_path_str = ""
                    saved_name = ""
                    if overall_verified:
                        final_path = self._allocate_final_path(filename)
                        shutil.move(str(part_path), str(final_path))
                        saved_path_str = str(final_path)
                        saved_name = final_path.name
                        if meta_path and meta_path.exists():
                            meta_path.unlink(missing_ok=True)
                    else:
                        # Save quarantined copy for forensic inspection
                        quarantine_path = self._allocate_final_path(f"CORRUPTED_{filename}")
                        shutil.move(str(part_path), str(quarantine_path))
                        saved_path_str = str(quarantine_path)
                        saved_name = quarantine_path.name
                        if meta_path and meta_path.exists():
                            meta_path.unlink(missing_ok=True)

                    record_id = f"NGTP-{session_id}-{int(time.time())}"
                    verify_report = {
                        "record_id": record_id,
                        "session_id": session_id,
                        "client": client_addr,
                        "filename": filename,
                        "saved_name": saved_name,
                        "saved_path": saved_path_str,
                        "file_size": file_size,
                        "received_size": digest.file_size,
                        "chunk_size": chunk_size,
                        "total_chunks": total_chunks,
                        "missing_chunks": missing_chunks,
                        "resumed": resumed,
                        "resumed_chunks": session_info["resumed_chunks"],
                        "nack_count": session_nacks,
                        "client_sha256": client_sha256,
                        "server_sha256": digest.sha256,
                        "sha256_match": sha256_match,
                        "client_md5": client_md5,
                        "server_md5": digest.md5,
                        "md5_match": md5_match,
                        "server_crc32": f"0x{digest.crc32:08X}",
                        "hmac_status": hmac_status,
                        "hmac_ok": hmac_ok,
                        "simulated_e2e_tamper": simulated_e2e_tamper,
                        "verified": overall_verified,
                        "status": "INTEGRITY_VERIFIED" if overall_verified else "INTEGRITY_FAILED",
                        "elapsed_sec": round(elapsed, 3),
                        "throughput_mb_s": throughput_mbps,
                        "wire_bytes": session_bytes_wire,
                        "completed_at": round(time.time() * 1000),
                    }

                    self._append_audit_record(verify_report)

                    with self._lock:
                        self._stats["completed_transfers"] += 1
                        if overall_verified:
                            self._stats["verified_transfers"] += 1
                        else:
                            self._stats["failed_transfers"] += 1
                        session_info["status"] = verify_report["status"]

                    res_hdr = send_json_frame(
                        conn,
                        MsgType.VERIFY_RESULT,
                        verify_report,
                        session_id=session_id,
                    )
                    self.event_bus.publish(
                        "packet",
                        {
                            "direction": "S->C",
                            "session_id": session_id,
                            "header": res_hdr.to_dict(),
                            "detail": (
                                f"VERIFY_RESULT status={verify_report['status']} "
                                f"sha256_match={sha256_match} hmac={hmac_status} nacks={session_nacks}"
                            ),
                        },
                    )
                    self.event_bus.publish("session_completed", verify_report)
                    break

                elif mtype == MsgType.ERROR:
                    err_body = frame.payload_as_json()
                    self.event_bus.publish(
                        "session_error",
                        {
                            "session_id": session_id,
                            "client": client_addr,
                            "detail": err_body,
                        },
                    )
                    break

                else:
                    send_json_frame(
                        conn,
                        MsgType.ERROR,
                        {"code": "UNEXPECTED_FRAME", "message": f"Unexpected frame type: {mtype.name}"},
                        session_id=session_id,
                    )
                    break

        except (ConnectionError, socket.timeout, ProtocolError, OSError) as exc:
            # Keep .part and .meta.json intact on unexpected disconnect so Client can Resume!
            self.event_bus.publish(
                "session_disconnected",
                {
                    "session_id": session_id,
                    "client": client_addr,
                    "reason": str(exc),
                    "resume_preserved": bool(part_path and part_path.exists()),
                },
            )
        finally:
            if part_file:
                try:
                    part_file.flush()
                    part_file.close()
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass
            with self._lock:
                self._active_sessions.pop(session_id, None)

    def _allocate_final_path(self, filename: str) -> Path:
        base = self.received_dir / filename
        if not base.exists():
            return base
        stem = base.stem
        suffix = base.suffix
        counter = 1
        while True:
            candidate = self.received_dir / f"{stem}_{counter}{suffix}"
            if not candidate.exists():
                return candidate
            counter += 1

    def _write_resume_meta(
        self,
        meta_path: Path,
        *,
        filename: str,
        file_size: int,
        chunk_size: int,
        total_chunks: int,
        sha256: str,
        received_chunks: Set[int],
    ) -> None:
        data = {
            "filename": filename,
            "file_size": file_size,
            "chunk_size": chunk_size,
            "total_chunks": total_chunks,
            "sha256": sha256,
            "received_chunks": sorted(received_chunks),
            "updated_at": time.time(),
        }
        tmp = meta_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, meta_path)

    def _load_audit_records_unlocked(self) -> List[Dict[str, Any]]:
        if not self.audit_file.exists():
            return []
        try:
            data = json.loads(self.audit_file.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _append_audit_record(self, record: Dict[str, Any]) -> None:
        with self._audit_lock:
            records = self._load_audit_records_unlocked()
            records.append(record)
            records = records[-200:]  # cap history size
            tmp = self.audit_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(records, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.audit_file)
