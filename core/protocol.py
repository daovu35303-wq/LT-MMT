"""
NGTP v1.0 — NetGuard Transfer Protocol (Binary Application-Layer Protocol over TCP)

Fixed 24-byte Binary Header (Network Byte Order / Big-Endian):
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Magic ("NGTP" - 4 bytes)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Version (1B)  | MsgType (1B)  |          Flags (2B)           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Session ID (4 bytes)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Sequence Number (4 bytes)                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Payload Length (4 bytes)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Payload CRC-32 Checksum (4 bytes)             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  Variable-Length Payload ...                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
"""

from __future__ import annotations

import json
import socket
import struct
import zlib
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from typing import Any, Dict, Tuple

PROTOCOL_MAGIC = b"NGTP"
PROTOCOL_VERSION = 1
HEADER_FORMAT = "!4sBBHIIII"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 24 bytes
MAX_PAYLOAD_SIZE = 16 * 1024 * 1024  # 16 MiB safety cap per frame
DEFAULT_CHUNK_SIZE = 64 * 1024  # 64 KiB


class MsgType(IntEnum):
    HELLO = 0x01          # Client -> Server: session metadata + expected SHA-256 + optional HMAC
    HELLO_ACK = 0x02      # Server -> Client: session_id + resume chunk bitmap / missing indices
    CHUNK_DATA = 0x03     # Client -> Server: raw chunk bytes
    CHUNK_ACK = 0x04      # Server -> Client: chunk verified (CRC-32 ok)
    CHUNK_NACK = 0x05     # Server -> Client: chunk corrupted/invalid -> request ARQ retransmit
    FINISH = 0x06         # Client -> Server: all chunks transmitted, trigger E2E verification
    VERIFY_RESULT = 0x07  # Server -> Client: E2E SHA-256 + HMAC verification report
    ERROR = 0x08          # Bidirectional: fatal protocol/session error


class FrameFlags(IntFlag):
    NONE = 0x0000
    RETRANSMIT = 0x0001       # Chunk is an ARQ retransmission
    CORRUPT_SIM = 0x0002      # Fault simulator intentionally injected bit-flip (telemetry hint)
    RESUME_REQ = 0x0004       # Client requests resuming an unfinished transfer
    HMAC_ENABLED = 0x0008     # Session uses HMAC-SHA256 authenticity verification
    TAMPER_E2E_SIM = 0x0010   # Fault simulator intentionally tampers E2E verification demo


class ProtocolError(Exception):
    """Raised when an invalid or malformed NGTP frame is received."""


@dataclass(frozen=True)
class FrameHeader:
    magic: bytes
    version: int
    msg_type: MsgType
    flags: FrameFlags
    session_id: int
    seq_num: int
    payload_len: int
    checksum: int

    def pack(self) -> bytes:
        return struct.pack(
            HEADER_FORMAT,
            self.magic,
            self.version,
            int(self.msg_type),
            int(self.flags),
            self.session_id,
            self.seq_num,
            self.payload_len,
            self.checksum,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> "FrameHeader":
        if len(raw) != HEADER_SIZE:
            raise ProtocolError(f"Invalid header length: expected {HEADER_SIZE}, got {len(raw)}")
        magic, version, msg_type_val, flags_val, session_id, seq_num, payload_len, checksum = struct.unpack(
            HEADER_FORMAT, raw
        )
        if magic != PROTOCOL_MAGIC:
            raise ProtocolError(f"Invalid protocol magic: {magic!r}")
        if version != PROTOCOL_VERSION:
            raise ProtocolError(f"Unsupported protocol version: {version}")
        try:
            msg_type = MsgType(msg_type_val)
        except ValueError as exc:
            raise ProtocolError(f"Unknown message type: 0x{msg_type_val:02x}") from exc
        if payload_len > MAX_PAYLOAD_SIZE:
            raise ProtocolError(f"Payload length {payload_len} exceeds limit {MAX_PAYLOAD_SIZE}")
        return cls(
            magic=magic,
            version=version,
            msg_type=msg_type,
            flags=FrameFlags(flags_val),
            session_id=session_id,
            seq_num=seq_num,
            payload_len=payload_len,
            checksum=checksum,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "magic": self.magic.decode("ascii", errors="replace"),
            "version": self.version,
            "msg_type": self.msg_type.name,
            "msg_type_code": f"0x{int(self.msg_type):02X}",
            "flags": flag_names(self.flags),
            "session_id": self.session_id,
            "seq_num": self.seq_num,
            "payload_len": self.payload_len,
            "checksum_hex": f"0x{self.checksum:08X}",
        }


@dataclass(frozen=True)
class Frame:
    header: FrameHeader
    payload: bytes
    computed_crc32: int

    @property
    def is_crc_valid(self) -> bool:
        return self.header.checksum == self.computed_crc32

    def payload_as_json(self) -> Dict[str, Any]:
        if not self.payload:
            return {}
        try:
            return json.loads(self.payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolError(f"Invalid JSON payload for {self.header.msg_type.name}: {exc}") from exc


def compute_crc32(data: bytes) -> int:
    """Compute unsigned 32-bit IEEE 802.3 CRC-32 checksum."""
    return zlib.crc32(data) & 0xFFFFFFFF


def flag_names(flags: FrameFlags) -> list[str]:
    names = []
    for member in FrameFlags:
        if member != FrameFlags.NONE and (flags & member):
            names.append(member.name)
    return names


def build_frame(
    msg_type: MsgType,
    payload: bytes = b"",
    *,
    session_id: int = 0,
    seq_num: int = 0,
    flags: FrameFlags = FrameFlags.NONE,
    checksum_override: int | None = None,
) -> Tuple[FrameHeader, bytes]:
    """Build an NGTP binary frame (24-byte header + payload)."""
    crc = compute_crc32(payload) if checksum_override is None else (checksum_override & 0xFFFFFFFF)
    header = FrameHeader(
        magic=PROTOCOL_MAGIC,
        version=PROTOCOL_VERSION,
        msg_type=msg_type,
        flags=flags,
        session_id=session_id,
        seq_num=seq_num,
        payload_len=len(payload),
        checksum=crc,
    )
    return header, header.pack() + payload


def build_json_frame(
    msg_type: MsgType,
    body: Dict[str, Any],
    *,
    session_id: int = 0,
    seq_num: int = 0,
    flags: FrameFlags = FrameFlags.NONE,
) -> Tuple[FrameHeader, bytes]:
    payload = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return build_frame(msg_type, payload, session_id=session_id, seq_num=seq_num, flags=flags)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """
    Read exactly `n` bytes from a TCP stream socket.
    Essential because TCP is a byte stream and a single recv() call may return
    fewer bytes than requested (partial read / packet fragmentation).
    """
    if n == 0:
        return b""
    buf = bytearray(n)
    view = memoryview(buf)
    received = 0
    while received < n:
        chunk_len = sock.recv_into(view[received:], n - received)
        if chunk_len == 0:
            raise ConnectionError(
                f"Socket closed prematurely while reading {n} bytes (received {received} bytes)"
            )
        received += chunk_len
    return bytes(buf)


def send_frame(
    sock: socket.socket,
    msg_type: MsgType,
    payload: bytes = b"",
    *,
    session_id: int = 0,
    seq_num: int = 0,
    flags: FrameFlags = FrameFlags.NONE,
    checksum_override: int | None = None,
) -> FrameHeader:
    header, raw = build_frame(
        msg_type,
        payload,
        session_id=session_id,
        seq_num=seq_num,
        flags=flags,
        checksum_override=checksum_override,
    )
    sock.sendall(raw)
    return header


def send_json_frame(
    sock: socket.socket,
    msg_type: MsgType,
    body: Dict[str, Any],
    *,
    session_id: int = 0,
    seq_num: int = 0,
    flags: FrameFlags = FrameFlags.NONE,
) -> FrameHeader:
    header, raw = build_json_frame(
        msg_type,
        body,
        session_id=session_id,
        seq_num=seq_num,
        flags=flags,
    )
    sock.sendall(raw)
    return header


def recv_frame(sock: socket.socket) -> Frame:
    """Receive one complete NGTP frame from a TCP stream and compute payload CRC-32."""
    raw_header = recv_exact(sock, HEADER_SIZE)
    header = FrameHeader.unpack(raw_header)
    payload = recv_exact(sock, header.payload_len) if header.payload_len > 0 else b""
    computed = compute_crc32(payload)
    return Frame(header=header, payload=payload, computed_crc32=computed)
