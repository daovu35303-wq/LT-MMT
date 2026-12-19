"""
Comprehensive automated tests for NetGuard Transfer (NGTP v1.0):
1. Binary 24-byte header pack/unpack & malformed header rejection
2. TCP stream fragmentation handling via recv_exact()
3. Clean end-to-end file transfer (byte-for-byte + SHA-256 verification)
4. Empty file (0 bytes) transfer edge case
5. Layer-1 CRC-32 bit-flip detection + ARQ automatic retransmission recovery
6. Max-retries exceeded graceful abort
7. Layer-2 End-to-End SHA-256 tamper detection
8. Layer-3 HMAC-SHA256 origin authenticity (matching key vs wrong key)
9. Multi-threaded concurrent transfers (3 simultaneous clients)
10. Resumable transfer (disconnect at 50%, reconnect and skip verified chunks)
11. Post-transfer on-disk Re-Verify & 1-bit disk bit-rot detection
"""

from __future__ import annotations

import os
import tempfile
import threading
import unittest
from pathlib import Path

from client.tcp_client import NGTPTCPClient, TransferConfig
from core.events import EventBus
from core.protocol import (
    HEADER_SIZE,
    FrameFlags,
    FrameHeader,
    MsgType,
    ProtocolError,
    build_frame,
    recv_exact,
)
from server.tcp_server import NGTPTCPServer


class _FragmentedFakeSocket:
    """Simulates extreme TCP stream fragmentation (returns 1..5 bytes per recv_into)."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def recv_into(self, buffer, nbytes=0) -> int:
        if self._pos >= len(self._data):
            return 0
        step = min(3, nbytes or len(buffer), len(self._data) - self._pos)
        buffer[:step] = self._data[self._pos : self._pos + step]
        self._pos += step
        return step


class TestNGTPProtocolAndTransfer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp_dir.name)
        self.storage_dir = self.root / "server_storage"
        self.bus = EventBus()
        self.server = NGTPTCPServer(
            host="127.0.0.1",
            port=0,  # OS assigns a free ephemeral TCP port
            storage_dir=self.storage_dir,
            event_bus=self.bus,
        )
        self.server.start()
        self.port = self.server.bound_port

    def tearDown(self) -> None:
        self.server.stop()
        self.tmp_dir.cleanup()

    def _create_file(self, name: str, size: int) -> Path:
        path = self.root / name
        path.write_bytes(os.urandom(size))
        return path

    def test_01_binary_header_pack_unpack_and_validation(self) -> None:
        payload = b"NetGuard Binary Frame Test Payload"
        hdr, raw = build_frame(
            MsgType.CHUNK_DATA,
            payload,
            session_id=42,
            seq_num=7,
            flags=FrameFlags.RETRANSMIT | FrameFlags.HMAC_ENABLED,
        )
        self.assertEqual(HEADER_SIZE, 24)
        self.assertEqual(len(raw), HEADER_SIZE + len(payload))

        decoded = FrameHeader.unpack(raw[:HEADER_SIZE])
        self.assertEqual(decoded, hdr)
        self.assertEqual(decoded.msg_type, MsgType.CHUNK_DATA)
        self.assertEqual(decoded.session_id, 42)
        self.assertEqual(decoded.seq_num, 7)
        self.assertTrue(decoded.flags & FrameFlags.RETRANSMIT)

        # Bad magic must raise ProtocolError
        bad_raw = b"XXXX" + raw[4:HEADER_SIZE]
        with self.assertRaises(ProtocolError):
            FrameHeader.unpack(bad_raw)

    def test_02_tcp_stream_fragmentation_recv_exact(self) -> None:
        payload = os.urandom(200)
        _, raw = build_frame(MsgType.HELLO, payload, session_id=1)
        fake_sock = _FragmentedFakeSocket(raw)
        header_bytes = recv_exact(fake_sock, HEADER_SIZE)  # type: ignore[arg-type]
        body_bytes = recv_exact(fake_sock, len(payload))   # type: ignore[arg-type]
        self.assertEqual(header_bytes + body_bytes, raw)

    def test_03_clean_file_transfer_verified_byte_for_byte(self) -> None:
        src = self._create_file("clean_report.bin", 180_000)
        client = NGTPTCPClient(event_bus=self.bus)
        res = client.send_file(
            TransferConfig(
                host="127.0.0.1",
                port=self.port,
                file_path=src,
                chunk_size=16384,
            )
        )
        self.assertTrue(res.success, res.error_message)
        self.assertEqual(res.status, "INTEGRITY_VERIFIED")
        self.assertEqual(res.retransmissions, 0)
        self.assertEqual(res.client_sha256, res.server_report["server_sha256"])

        saved = Path(res.server_report["saved_path"])
        self.assertTrue(saved.exists())
        self.assertEqual(saved.read_bytes(), src.read_bytes())

    def test_04_empty_file_transfer(self) -> None:
        src = self._create_file("empty.txt", 0)
        client = NGTPTCPClient(event_bus=self.bus)
        res = client.send_file(
            TransferConfig(host="127.0.0.1", port=self.port, file_path=src)
        )
        self.assertTrue(res.success)
        self.assertEqual(res.total_chunks, 0)
        self.assertEqual(res.server_report["received_size"], 0)

    def test_05_crc_bit_flip_detected_and_recovered_via_arq(self) -> None:
        src = self._create_file("noisy_link.bin", 128_000)
        client = NGTPTCPClient(event_bus=self.bus)
        res = client.send_file(
            TransferConfig(
                host="127.0.0.1",
                port=self.port,
                file_path=src,
                chunk_size=16384,
                corrupt_probability=1.0,  # Every chunk corrupted on 1st attempt!
                corrupt_on_retry=False,   # ARQ retry sends clean chunk
                rng_seed=1234,
            )
        )
        self.assertTrue(res.success)
        self.assertEqual(res.status, "INTEGRITY_VERIFIED")
        self.assertEqual(res.corruptions_injected, res.total_chunks)
        self.assertEqual(res.retransmissions, res.total_chunks)
        self.assertEqual(res.server_report["nack_count"], res.total_chunks)
        self.assertEqual(Path(res.server_report["saved_path"]).read_bytes(), src.read_bytes())

    def test_06_max_retries_exceeded_aborts_cleanly(self) -> None:
        src = self._create_file("broken_link.bin", 32_768)
        client = NGTPTCPClient(event_bus=self.bus)
        res = client.send_file(
            TransferConfig(
                host="127.0.0.1",
                port=self.port,
                file_path=src,
                chunk_size=16384,
                max_retries=2,
                corrupt_probability=1.0,
                corrupt_on_retry=True,  # Always corrupted even on retries
            )
        )
        self.assertFalse(res.success)
        self.assertEqual(res.status, "MAX_RETRIES_EXCEEDED")
        self.assertEqual(res.retransmissions, 3)  # initial + 2 retries all NACKed

    def test_07_layer2_e2e_sha256_tamper_detection(self) -> None:
        src = self._create_file("e2e_tamper.bin", 65_536)
        client = NGTPTCPClient(event_bus=self.bus)
        res = client.send_file(
            TransferConfig(
                host="127.0.0.1",
                port=self.port,
                file_path=src,
                chunk_size=16384,
                simulate_e2e_tamper=True,
            )
        )
        self.assertFalse(res.success)
        self.assertEqual(res.status, "INTEGRITY_FAILED")
        self.assertFalse(res.server_report["sha256_match"])
        self.assertNotEqual(res.client_sha256, res.server_report["server_sha256"])

    def test_08_layer3_hmac_authenticity_valid_and_invalid(self) -> None:
        self.server.set_hmac_secret("SUPER-SECRET-KEY")
        src = self._create_file("signed_doc.bin", 48_000)
        client = NGTPTCPClient(event_bus=self.bus)

        # Valid HMAC key
        ok_res = client.send_file(
            TransferConfig(
                host="127.0.0.1",
                port=self.port,
                file_path=src,
                chunk_size=16384,
                hmac_secret="SUPER-SECRET-KEY",
            )
        )
        self.assertTrue(ok_res.success)
        self.assertEqual(ok_res.server_report["hmac_status"], "VERIFIED")

        # Wrong HMAC key (MITM / spoofed sender)
        bad_res = client.send_file(
            TransferConfig(
                host="127.0.0.1",
                port=self.port,
                file_path=src,
                chunk_size=16384,
                hmac_secret="WRONG-KEY",
            )
        )
        self.assertFalse(bad_res.success)
        self.assertEqual(bad_res.status, "INTEGRITY_FAILED")
        self.assertEqual(bad_res.server_report["hmac_status"], "FAILED")

    def test_09_concurrent_multi_client_transfers(self) -> None:
        files = [self._create_file(f"client_{i}.bin", 90_000 + i * 777) for i in range(3)]
        results = [None, None, None]

        def _worker(idx: int) -> None:
            cli = NGTPTCPClient(event_bus=self.bus)
            results[idx] = cli.send_file(
                TransferConfig(
                    host="127.0.0.1",
                    port=self.port,
                    file_path=files[idx],
                    chunk_size=8192,
                    corrupt_probability=0.2,
                    rng_seed=100 + idx,
                )
            )

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)

        for i, res in enumerate(results):
            self.assertIsNotNone(res)
            assert res is not None
            self.assertTrue(res.success, f"Client {i} failed: {res.error_message}")
            self.assertEqual(Path(res.server_report["saved_path"]).read_bytes(), files[i].read_bytes())

    def test_10_resume_transfer_skips_already_verified_chunks(self) -> None:
        src = self._create_file("resumable.bin", 160_000)  # 10 chunks @ 16KB
        client = NGTPTCPClient(event_bus=self.bus)

        # First connection drops after 4 chunks
        part1 = client.send_file(
            TransferConfig(
                host="127.0.0.1",
                port=self.port,
                file_path=src,
                chunk_size=16384,
                enable_resume=True,
                stop_after_chunks=4,
            )
        )
        self.assertFalse(part1.success)
        self.assertEqual(part1.status, "INTERRUPTED_FOR_RESUME")
        self.assertEqual(part1.chunks_sent, 4)

        # Second connection resumes and sends only the remaining 6 chunks
        part2 = client.send_file(
            TransferConfig(
                host="127.0.0.1",
                port=self.port,
                file_path=src,
                chunk_size=16384,
                enable_resume=True,
            )
        )
        self.assertTrue(part2.success)
        self.assertEqual(part2.chunks_resumed, 4)
        self.assertEqual(part2.chunks_sent, 6)
        self.assertTrue(part2.server_report["resumed"])
        self.assertEqual(Path(part2.server_report["saved_path"]).read_bytes(), src.read_bytes())

    def test_11_post_transfer_reverify_and_disk_bit_rot_detection(self) -> None:
        src = self._create_file("audit_doc.bin", 40_000)
        client = NGTPTCPClient(event_bus=self.bus)
        res = client.send_file(
            TransferConfig(host="127.0.0.1", port=self.port, file_path=src, chunk_size=8192)
        )
        self.assertTrue(res.success)
        record_id = res.server_report["record_id"]

        # Re-verify intact file
        check1 = self.server.reverify_saved_file(record_id)
        self.assertTrue(check1["intact"])

        # Flip 1 bit on disk and re-verify
        self.server.tamper_saved_file(record_id)
        check2 = self.server.reverify_saved_file(record_id)
        self.assertFalse(check2["intact"])
        self.assertNotEqual(check2["expected_sha256"], check2["current_sha256"])


if __name__ == "__main__":
    unittest.main()
