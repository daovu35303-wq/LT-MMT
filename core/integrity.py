"""
Multi-layer Data Integrity & Authenticity Verification Engine.
- Layer 1 (Chunk-level): CRC-32 (IEEE 802.3) for fast error detection & ARQ retransmission
- Layer 2 (End-to-End File-level): SHA-256 (primary cryptographic hash) + MD5 (reference)
- Layer 3 (Origin Authenticity): HMAC-SHA256 using an optional pre-shared secret key
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Any

from core.protocol import compute_crc32

HASH_READ_BUFFER = 256 * 1024  # 256 KiB streaming hash read buffer


@dataclass(frozen=True)
class FileDigest:
    file_size: int
    sha256: str
    md5: str
    crc32: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_size": self.file_size,
            "sha256": self.sha256,
            "md5": self.md5,
            "crc32_hex": f"0x{self.crc32:08X}",
        }


def compute_file_digest(file_path: str | Path) -> FileDigest:
    """Stream-compute SHA-256, MD5, and CRC-32 of a file without loading it all into RAM."""
    path = Path(file_path)
    sha256_hasher = hashlib.sha256()
    md5_hasher = hashlib.md5()
    crc_val = 0
    total_size = 0

    with path.open("rb") as f:
        while True:
            block = f.read(HASH_READ_BUFFER)
            if not block:
                break
            total_size += len(block)
            sha256_hasher.update(block)
            md5_hasher.update(block)
            crc_val = compute_crc32_incremental(block, crc_val)

    return FileDigest(
        file_size=total_size,
        sha256=sha256_hasher.hexdigest(),
        md5=md5_hasher.hexdigest(),
        crc32=crc_val,
    )


def compute_crc32_incremental(data: bytes, previous_crc: int = 0) -> int:
    import zlib
    return zlib.crc32(data, previous_crc) & 0xFFFFFFFF


def compute_bytes_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_session_hmac(secret_key: str, filename: str, file_size: int, sha256_hex: str) -> str:
    """
    Compute HMAC-SHA256 binding filename, file_size, and SHA-256 digest with a secret key.
    Protects against both accidental corruption and active tampering (MITM hash replacement).
    """
    message = f"{filename}|{file_size}|{sha256_hex}".encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_session_hmac(
    secret_key: str,
    filename: str,
    file_size: int,
    sha256_hex: str,
    expected_hmac: str,
) -> bool:
    computed = compute_session_hmac(secret_key, filename, file_size, sha256_hex)
    return hmac.compare_digest(computed, expected_hmac)


def flip_single_bit(data: bytes, byte_index: int | None = None, bit_position: int = 0) -> tuple[bytes, int, int]:
    """
    Corrupt exactly one bit inside `data` (used by the Fault Injection Simulator).
    Returns (corrupted_bytes, flipped_byte_index, flipped_bit_position).
    """
    if not data:
        return data, -1, -1
    buf = bytearray(data)
    idx = (len(buf) // 2) if byte_index is None else (byte_index % len(buf))
    bit = bit_position % 8
    buf[idx] ^= 1 << bit
    return bytes(buf), idx, bit


def tamper_file_one_byte(file_path: str | Path) -> Dict[str, Any]:
    """
    Flip 1 bit in an existing file on disk (for interactive post-transfer integrity audit demo).
    """
    path = Path(file_path)
    size = path.stat().st_size
    if size == 0:
        raise ValueError("Cannot tamper an empty file")
    offset = size // 2
    with path.open("r+b") as f:
        f.seek(offset)
        orig_byte = f.read(1)[0]
        new_byte = orig_byte ^ 0x01
        f.seek(offset)
        f.write(bytes([new_byte]))
    return {
        "file": path.name,
        "offset": offset,
        "original_byte": f"0x{orig_byte:02X}",
        "modified_byte": f"0x{new_byte:02X}",
    }


def sanitize_filename(filename: str) -> str:
    """Prevent path traversal by keeping only the safe base filename."""
    clean = os.path.basename(filename.replace("\\", "/")).strip()
    if not clean or clean in {".", ".."}:
        return "unnamed_transfer.bin"
    return clean
