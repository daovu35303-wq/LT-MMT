"""
NetGuard Transfer (NGTP v1.0) — Main Entry Point
Supports 4 modes:
  1. dashboard (default): Runs both the Raw TCP NGTP Server & Web Dashboard
  2. server: Standalone multi-threaded NGTP TCP Server (CLI)
  3. client: Standalone NGTP TCP Client (CLI) for transferring any file over TCP/LAN
  4. hash:   Compute SHA-256, MD5, and CRC-32 of any local file
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from client.tcp_client import NGTPTCPClient, TransferConfig
from core.events import EventBus, global_event_bus
from core.integrity import compute_file_digest
from core.protocol import DEFAULT_CHUNK_SIZE
from server.tcp_server import NGTPTCPServer
from web.app import DashboardWebServer, discover_local_ips


def _print_cli_event(event: dict) -> None:
    etype = event["type"]
    d = event["data"]
    if etype == "server_started":
        print(f"[SERVER] Listening on TCP {d['host']}:{d['port']} (storage: {d['storage_dir']})")
    elif etype == "session_started":
        print(
            f"[SESSION #{d['session_id']}] Client {d['client']} -> "
            f"'{d['filename']}' ({d['file_size']} B, {d['total_chunks']} chunks, resumed={d['resumed']})"
        )
    elif etype == "chunk_corrupted":
        print(
            f"  [NACK] sid={d['session_id']} seq={d['seq_num']} CRC mismatch "
            f"(hdr={d['expected_crc']} != calc={d['actual_crc']}) -> requesting ARQ retry"
        )
    elif etype == "session_completed":
        print(
            f"[RESULT #{d['session_id']}] {d['status']} | sha256_match={d['sha256_match']} | "
            f"hmac={d['hmac_status']} | nacks={d['nack_count']} | {d['throughput_mb_s']} MB/s"
        )


def run_dashboard(args: argparse.Namespace) -> int:
    tcp_server = NGTPTCPServer(
        host=args.tcp_host,
        port=args.tcp_port,
        storage_dir=args.storage,
        hmac_secret=args.hmac_secret,
        event_bus=global_event_bus,
    )
    tcp_server.start()
    web_server = DashboardWebServer(
        tcp_server=tcp_server,
        web_host=args.web_host,
        web_port=args.web_port,
        event_bus=global_event_bus,
    )

    ips = discover_local_ips()
    print("=" * 68)
    print("  NetGuard Transfer (NGTP v1.0) — Network Integrity Transfer System")
    print("=" * 68)
    print(f"  Web Dashboard : http://{args.web_host}:{web_server.bound_port}")
    print(f"  TCP Server    : {args.tcp_host}:{tcp_server.bound_port} (Binary NGTP v1.0)")
    print(f"  LAN IPs       : {', '.join(ips)}")
    print(f"  Storage Dir   : {tcp_server.storage_dir}")
    print("  Press Ctrl+C to stop.")
    print("=" * 68)

    try:
        web_server.serve_forever()
    finally:
        tcp_server.stop()
    return 0


def run_server(args: argparse.Namespace) -> int:
    bus = EventBus()
    bus.add_callback(_print_cli_event)
    server = NGTPTCPServer(
        host=args.host,
        port=args.port,
        storage_dir=args.storage,
        hmac_secret=args.hmac_secret,
        event_bus=bus,
    )
    server.serve_forever()
    return 0


def run_client(args: argparse.Namespace) -> int:
    bus = EventBus()

    def _log_client(ev: dict) -> None:
        t = ev["type"]
        d = ev["data"]
        if t == "client_handshake_ok":
            print(
                f"[HANDSHAKE] session_id={d['session_id']} total_chunks={d['total_chunks']} "
                f"resumed={d['resumed']} skipped={len(d['already_received'])}"
            )
        elif t == "client_arq_retry":
            print(
                f"  [ARQ RETRY] chunk #{d['seq_num']} attempt {d['attempt']}/{d['max_retries']} "
                f"(reason={d['nack_info'].get('reason')}, expected={d['nack_info'].get('expected_crc')}, "
                f"actual={d['nack_info'].get('actual_crc')})"
            )

    bus.add_callback(_log_client)
    client = NGTPTCPClient(event_bus=bus)
    cfg = TransferConfig(
        host=args.host,
        port=args.port,
        file_path=args.file,
        chunk_size=args.chunk_size,
        max_retries=args.max_retries,
        hmac_secret=args.hmac_secret,
        enable_resume=not args.no_resume,
        corrupt_probability=args.corrupt_rate / 100.0 if args.corrupt_rate > 1 else args.corrupt_rate,
        simulate_e2e_tamper=args.simulate_e2e_tamper,
        latency_ms=args.latency_ms,
    )
    result = client.send_file(cfg)
    print("\n--- TRANSFER & INTEGRITY REPORT ---")
    print(f"Status        : {result.status}")
    print(f"Success       : {result.success}")
    print(f"Session ID    : {result.session_id}")
    print(f"File          : {result.filename} ({result.file_size} bytes, {result.total_chunks} chunks)")
    print(f"Resumed Skip  : {result.chunks_resumed} chunks")
    print(f"Faults / ARQ  : {result.corruptions_injected} bit-flips injected, {result.retransmissions} retries")
    print(f"Performance   : {result.throughput_mb_s} MB/s | Avg RTT: {result.avg_rtt_ms} ms | {result.elapsed_sec}s")
    print(f"Client SHA256 : {result.client_sha256}")
    if result.server_report:
        print(f"Server SHA256 : {result.server_report.get('server_sha256')}")
        print(f"SHA256 Match  : {result.server_report.get('sha256_match')}")
        print(f"HMAC Status   : {result.server_report.get('hmac_status')}")
    if result.error_message:
        print(f"Error         : {result.error_message}")
    return 0 if result.success else 1


def run_hash(args: argparse.Namespace) -> int:
    digest = compute_file_digest(Path(args.file))
    print(f"File    : {args.file}")
    print(f"Size    : {digest.file_size} bytes")
    print(f"SHA-256 : {digest.sha256}")
    print(f"MD5     : {digest.md5}")
    print(f"CRC-32  : 0x{digest.crc32:08X}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="NetGuard Transfer (NGTP v1.0) — Reliable TCP Transfer & Multi-Layer Integrity Verification"
    )
    sub = parser.add_subparsers(dest="command")

    # Dashboard (default)
    p_dash = sub.add_parser("dashboard", help="Run TCP Server + Web Dashboard (default)")
    p_dash.add_argument("--tcp-host", default="0.0.0.0", help="TCP server bind host (default: 0.0.0.0)")
    p_dash.add_argument("--tcp-port", type=int, default=9000, help="TCP server port (default: 9000)")
    p_dash.add_argument("--web-host", default="127.0.0.1", help="Web dashboard bind host (default: 127.0.0.1)")
    p_dash.add_argument("--web-port", type=int, default=8080, help="Web dashboard port (default: 8080)")
    p_dash.add_argument("--storage", default="storage", help="Directory for received files & audit logs")
    p_dash.add_argument("--hmac-secret", default="", help="Optional server HMAC-SHA256 pre-shared key")

    # Standalone TCP Server
    p_srv = sub.add_parser("server", help="Run standalone multi-threaded NGTP TCP Server")
    p_srv.add_argument("--host", default="0.0.0.0")
    p_srv.add_argument("--port", type=int, default=9000)
    p_srv.add_argument("--storage", default="storage")
    p_srv.add_argument("--hmac-secret", default="")

    # Standalone TCP Client
    p_cli = sub.add_parser("client", help="Send a file via NGTP TCP Client CLI")
    p_cli.add_argument("file", help="Path to source file")
    p_cli.add_argument("--host", default="127.0.0.1", help="Server IP/host")
    p_cli.add_argument("--port", type=int, default=9000, help="Server TCP port")
    p_cli.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE)
    p_cli.add_argument("--max-retries", type=int, default=5)
    p_cli.add_argument("--hmac-secret", default=None)
    p_cli.add_argument("--no-resume", action="store_true")
    p_cli.add_argument("--corrupt-rate", type=float, default=0.0, help="Bit-flip simulation rate (0..100%%)")
    p_cli.add_argument("--latency-ms", type=int, default=0, help="Simulated per-chunk delay in ms")
    p_cli.add_argument("--simulate-e2e-tamper", action="store_true", help="Demo Layer-2 SHA-256 failure")

    # Hash utility
    p_hash = sub.add_parser("hash", help="Compute SHA-256, MD5, and CRC-32 of a local file")
    p_hash.add_argument("file", help="Path to file")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        argv = ["dashboard"]
    args = parser.parse_args(argv)

    if args.command == "dashboard":
        return run_dashboard(args)
    if args.command == "server":
        return run_server(args)
    if args.command == "client":
        return run_client(args)
    if args.command == "hash":
        return run_hash(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
