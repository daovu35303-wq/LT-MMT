"""
NGTP TCP Client implementing:
- Raw TCP Socket binary protocol (NGTP v1.0)
- Chunked file streaming with per-chunk CRC-32 checksum
- Stop-and-Wait ARQ automatic retransmission upon receiving CHUNK_NACK
- End-to-End SHA-256 + MD5 digest and optional HMAC-SHA256 signing
- Resumable transfer support (skips chunks already verified by server)
- Built-in Network Fault Simulator (bit-flip corruption rate, artificial latency,
  E2E tamper simulation, partial disconnect for resume demonstration)
"""

from __future__ import annotations

import math
import random
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.events import EventBus, global_event_bus
from core.integrity import (
    compute_file_digest,
    compute_session_hmac,
    flip_single_bit,
)
from core.protocol import (
    DEFAULT_CHUNK_SIZE,
    FrameFlags,
    MsgType,
    ProtocolError,
    compute_crc32,
    recv_frame,
    send_frame,
    send_json_frame,
)


@dataclass
class TransferConfig:
    host: str = "127.0.0.1"
    port: int = 9000
    file_path: str | Path = ""
    chunk_size: int = DEFAULT_CHUNK_SIZE
    max_retries: int = 5
    timeout: float = 20.0
    hmac_secret: Optional[str] = None
    enable_resume: bool = True
    corrupt_probability: float = 0.0  # 0.0 .. 1.0
    corrupt_on_retry: bool = False    # False => retries transmit clean payload so ARQ recovers
    simulate_e2e_tamper: bool = False
    latency_ms: int = 0
    stop_after_chunks: Optional[int] = None  # For demonstrating/testing mid-transfer disconnect & resume
    rng_seed: Optional[int] = None


@dataclass
class TransferResult:
    success: bool
    status: str
    session_id: int
    filename: str
    file_size: int
    total_chunks: int
    chunks_sent: int
    chunks_resumed: int
    corruptions_injected: int
    retransmissions: int
    elapsed_sec: float
    throughput_mb_s: float
    avg_rtt_ms: float
    client_sha256: str
    server_report: Dict[str, Any] = field(default_factory=dict)
    error_message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "status": self.status,
            "session_id": self.session_id,
            "filename": self.filename,
            "file_size": self.file_size,
            "total_chunks": self.total_chunks,
            "chunks_sent": self.chunks_sent,
            "chunks_resumed": self.chunks_resumed,
            "corruptions_injected": self.corruptions_injected,
            "retransmissions": self.retransmissions,
            "elapsed_sec": self.elapsed_sec,
            "throughput_mb_s": self.throughput_mb_s,
            "avg_rtt_ms": self.avg_rtt_ms,
            "client_sha256": self.client_sha256,
            "server_report": self.server_report,
            "error_message": self.error_message,
        }


class NGTPTCPClient:
    def __init__(self, event_bus: Optional[EventBus] = None) -> None:
        self.event_bus = event_bus or global_event_bus

    def send_file(self, config: TransferConfig) -> TransferResult:
        path = Path(config.file_path)
        if not path.exists() or not path.is_file():
            raise FileNotFoundError(f"Source file not found: {path}")

        chunk_size = max(1024, int(config.chunk_size))
        digest = compute_file_digest(path)
        total_chunks = math.ceil(digest.file_size / chunk_size) if digest.file_size > 0 else 0
        rng = random.Random(config.rng_seed)

        hmac_val = ""
        hello_flags = FrameFlags.NONE
        if config.enable_resume:
            hello_flags |= FrameFlags.RESUME_REQ
        if config.hmac_secret:
            hmac_val = compute_session_hmac(
                config.hmac_secret, path.name, digest.file_size, digest.sha256
            )
            hello_flags |= FrameFlags.HMAC_ENABLED

        started_at = time.perf_counter()
        session_id = 0
        chunks_sent = 0
        chunks_resumed = 0
        corruptions_injected = 0
        retransmissions = 0
        rtts_ms: List[float] = []

        self.event_bus.publish(
            "client_transfer_init",
            {
                "host": config.host,
                "port": config.port,
                "filename": path.name,
                "file_size": digest.file_size,
                "chunk_size": chunk_size,
                "total_chunks": total_chunks,
                "client_sha256": digest.sha256,
                "client_md5": digest.md5,
                "corrupt_probability": config.corrupt_probability,
                "latency_ms": config.latency_ms,
                "hmac_enabled": bool(config.hmac_secret),
                "enable_resume": config.enable_resume,
                "simulate_e2e_tamper": config.simulate_e2e_tamper,
            },
        )

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(config.timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        try:
            sock.connect((config.host, config.port))

            # 1. Send HELLO handshake
            hello_body = {
                "filename": path.name,
                "file_size": digest.file_size,
                "chunk_size": chunk_size,
                "total_chunks": total_chunks,
                "sha256": digest.sha256,
                "md5": digest.md5,
                "crc32_hex": f"0x{digest.crc32:08X}",
                "hmac": hmac_val,
            }
            send_json_frame(sock, MsgType.HELLO, hello_body, flags=hello_flags)

            # 2. Receive HELLO_ACK
            ack = recv_frame(sock)
            if ack.header.msg_type == MsgType.ERROR:
                err = ack.payload_as_json()
                raise ProtocolError(f"Server rejected HELLO: {err}")
            if ack.header.msg_type != MsgType.HELLO_ACK:
                raise ProtocolError(f"Expected HELLO_ACK, got {ack.header.msg_type.name}")

            ack_data = ack.payload_as_json()
            session_id = int(ack_data["session_id"])
            already_received = set(int(i) for i in ack_data.get("received_chunks", []))
            chunks_resumed = len(already_received)

            self.event_bus.publish(
                "client_handshake_ok",
                {
                    "session_id": session_id,
                    "filename": path.name,
                    "total_chunks": total_chunks,
                    "resumed": bool(ack_data.get("resumed", False)),
                    "already_received": sorted(already_received),
                },
            )

            # 3. Stream chunks with Stop-and-Wait ARQ
            newly_transmitted_in_this_conn = 0
            with path.open("rb") as f:
                for seq in range(total_chunks):
                    if seq in already_received:
                        self.event_bus.publish(
                            "chunk_resumed_skip",
                            {
                                "session_id": session_id,
                                "seq_num": seq,
                                "total_chunks": total_chunks,
                            },
                        )
                        continue

                    if (
                        config.stop_after_chunks is not None
                        and newly_transmitted_in_this_conn >= config.stop_after_chunks
                    ):
                        # Intentional mid-stream drop for resume test/demo
                        elapsed = max(0.001, time.perf_counter() - started_at)
                        return TransferResult(
                            success=False,
                            status="INTERRUPTED_FOR_RESUME",
                            session_id=session_id,
                            filename=path.name,
                            file_size=digest.file_size,
                            total_chunks=total_chunks,
                            chunks_sent=chunks_sent,
                            chunks_resumed=chunks_resumed,
                            corruptions_injected=corruptions_injected,
                            retransmissions=retransmissions,
                            elapsed_sec=round(elapsed, 3),
                            throughput_mb_s=round((chunks_sent * chunk_size / (1024 * 1024)) / elapsed, 3),
                            avg_rtt_ms=round(sum(rtts_ms) / len(rtts_ms), 2) if rtts_ms else 0.0,
                            client_sha256=digest.sha256,
                            error_message="Connection intentionally interrupted to test resume",
                        )

                    f.seek(seq * chunk_size)
                    clean_data = f.read(chunk_size)
                    clean_crc = compute_crc32(clean_data)

                    chunk_acked = False
                    for attempt in range(config.max_retries + 1):
                        if config.latency_ms > 0:
                            time.sleep(config.latency_ms / 1000.0)

                        flags = FrameFlags.RETRANSMIT if attempt > 0 else FrameFlags.NONE
                        wire_payload = clean_data

                        should_corrupt = (
                            config.corrupt_probability > 0.0
                            and len(clean_data) > 0
                            and (attempt == 0 or config.corrupt_on_retry)
                            and (
                                config.corrupt_probability >= 1.0
                                or rng.random() < config.corrupt_probability
                            )
                        )

                        flipped_info = None
                        if should_corrupt:
                            wire_payload, byte_idx, bit_pos = flip_single_bit(
                                clean_data,
                                byte_index=rng.randrange(len(clean_data)),
                                bit_position=rng.randrange(8),
                            )
                            flags |= FrameFlags.CORRUPT_SIM
                            corruptions_injected += 1
                            flipped_info = {"byte_index": byte_idx, "bit_pos": bit_pos}

                        t0 = time.perf_counter()
                        hdr = send_frame(
                            sock,
                            MsgType.CHUNK_DATA,
                            wire_payload,
                            session_id=session_id,
                            seq_num=seq,
                            flags=flags,
                            # Keep clean_crc in header so server detects bit-flip on wire_payload!
                            checksum_override=clean_crc,
                        )

                        self.event_bus.publish(
                            "chunk_sent",
                            {
                                "session_id": session_id,
                                "seq_num": seq,
                                "total_chunks": total_chunks,
                                "attempt": attempt,
                                "payload_len": len(wire_payload),
                                "crc32": f"0x{clean_crc:08X}",
                                "corrupted_sim": should_corrupt,
                                "flipped_info": flipped_info,
                            },
                        )
                        self.event_bus.publish(
                            "packet",
                            {
                                "direction": "C->S",
                                "session_id": session_id,
                                "header": hdr.to_dict(),
                                "detail": (
                                    f"CHUNK_DATA seq={seq}/{total_chunks - 1} len={len(wire_payload)}B "
                                    f"crc=0x{clean_crc:08X}"
                                    + (f" [RETRY #{attempt}]" if attempt > 0 else "")
                                    + (
                                        f" [BIT-FLIP byte={flipped_info['byte_index']} bit={flipped_info['bit_pos']}]"
                                        if flipped_info
                                        else ""
                                    )
                                ),
                            },
                        )

                        resp = recv_frame(sock)
                        rtt_ms = (time.perf_counter() - t0) * 1000.0
                        rtts_ms.append(rtt_ms)

                        if resp.header.msg_type == MsgType.CHUNK_ACK and resp.header.seq_num == seq:
                            chunk_acked = True
                            chunks_sent += 1
                            newly_transmitted_in_this_conn += 1
                            break
                        elif resp.header.msg_type == MsgType.CHUNK_NACK:
                            retransmissions += 1
                            nack_info = resp.payload_as_json()
                            self.event_bus.publish(
                                "client_arq_retry",
                                {
                                    "session_id": session_id,
                                    "seq_num": seq,
                                    "attempt": attempt + 1,
                                    "max_retries": config.max_retries,
                                    "rtt_ms": round(rtt_ms, 2),
                                    "nack_info": nack_info,
                                },
                            )
                        elif resp.header.msg_type == MsgType.ERROR:
                            raise ProtocolError(f"Server error during transfer: {resp.payload_as_json()}")
                        else:
                            raise ProtocolError(f"Unexpected response frame: {resp.header.msg_type.name}")

                    if not chunk_acked:
                        err_msg = f"Chunk {seq} failed after {config.max_retries} ARQ retries"
                        send_json_frame(
                            sock,
                            MsgType.ERROR,
                            {"code": "MAX_RETRIES_EXCEEDED", "seq_num": seq, "message": err_msg},
                            session_id=session_id,
                            seq_num=seq,
                        )
                        elapsed = max(0.001, time.perf_counter() - started_at)
                        res = TransferResult(
                            success=False,
                            status="MAX_RETRIES_EXCEEDED",
                            session_id=session_id,
                            filename=path.name,
                            file_size=digest.file_size,
                            total_chunks=total_chunks,
                            chunks_sent=chunks_sent,
                            chunks_resumed=chunks_resumed,
                            corruptions_injected=corruptions_injected,
                            retransmissions=retransmissions,
                            elapsed_sec=round(elapsed, 3),
                            throughput_mb_s=0.0,
                            avg_rtt_ms=round(sum(rtts_ms) / len(rtts_ms), 2) if rtts_ms else 0.0,
                            client_sha256=digest.sha256,
                            error_message=err_msg,
                        )
                        self.event_bus.publish("client_transfer_done", res.to_dict())
                        return res

            # 4. Send FINISH frame
            finish_flags = FrameFlags.TAMPER_E2E_SIM if config.simulate_e2e_tamper else FrameFlags.NONE
            send_json_frame(
                sock,
                MsgType.FINISH,
                {
                    "total_chunks": total_chunks,
                    "corruptions_injected": corruptions_injected,
                    "retransmissions": retransmissions,
                },
                session_id=session_id,
                flags=finish_flags,
            )

            # 5. Receive VERIFY_RESULT
            verify_frame = recv_frame(sock)
            if verify_frame.header.msg_type != MsgType.VERIFY_RESULT:
                raise ProtocolError(f"Expected VERIFY_RESULT, got {verify_frame.header.msg_type.name}")

            server_report = verify_frame.payload_as_json()
            verified = bool(server_report.get("verified", False))
            elapsed = max(0.001, time.perf_counter() - started_at)
            throughput = round((digest.file_size / (1024 * 1024)) / elapsed, 3)

            result = TransferResult(
                success=verified,
                status=str(server_report.get("status", "UNKNOWN")),
                session_id=session_id,
                filename=path.name,
                file_size=digest.file_size,
                total_chunks=total_chunks,
                chunks_sent=chunks_sent,
                chunks_resumed=chunks_resumed,
                corruptions_injected=corruptions_injected,
                retransmissions=retransmissions,
                elapsed_sec=round(elapsed, 3),
                throughput_mb_s=throughput,
                avg_rtt_ms=round(sum(rtts_ms) / len(rtts_ms), 2) if rtts_ms else 0.0,
                client_sha256=digest.sha256,
                server_report=server_report,
            )
            self.event_bus.publish("client_transfer_done", result.to_dict())
            return result

        except Exception as exc:
            elapsed = max(0.001, time.perf_counter() - started_at)
            res = TransferResult(
                success=False,
                status="TRANSFER_ERROR",
                session_id=session_id,
                filename=path.name,
                file_size=digest.file_size,
                total_chunks=total_chunks,
                chunks_sent=chunks_sent,
                chunks_resumed=chunks_resumed,
                corruptions_injected=corruptions_injected,
                retransmissions=retransmissions,
                elapsed_sec=round(elapsed, 3),
                throughput_mb_s=0.0,
                avg_rtt_ms=round(sum(rtts_ms) / len(rtts_ms), 2) if rtts_ms else 0.0,
                client_sha256=digest.sha256,
                error_message=str(exc),
            )
            self.event_bus.publish("client_transfer_done", res.to_dict())
            return res
        finally:
            try:
                sock.close()
            except OSError:
                pass
