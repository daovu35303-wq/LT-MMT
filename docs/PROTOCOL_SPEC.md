# Đặc tả Kỹ thuật Giao thức NGTP v1.0 (NetGuard Transfer Protocol)

## 1. Mục tiêu Thiết kế
NGTP v1.0 là giao thức tầng ứng dụng dạng nhị phân (Application-Layer Binary Protocol) hoạt động trực tiếp trên **TCP Socket (`AF_INET`, `SOCK_STREAM`)**, giải quyết 4 bài toán cốt lõi của lập trình mạng máy tính:

1. **TCP Stream Framing:** TCP truyền dữ liệu theo luồng byte liên tục (không bảo toàn biên gói tin). NGTP định nghĩa khung tin (frame) gồm **Header cố định 24 byte** + **Payload độ dài biến thiên** được đọc chính xác bằng `recv_exact(sock, n)`.
2. **Kiểm định Toàn vẹn Tầng Gói tin & ARQ (Layer 1):** Phát hiện lỗi bit trên từng phân đoạn (chunk) bằng **CRC-32 (IEEE 802.3)** và tự động truyền lại phân đoạn hỏng qua cơ chế **Stop-and-Wait ARQ (`CHUNK_NACK`)**.
3. **Kiểm định Toàn vẹn Toàn Tập tin Đầu-Cuối (Layer 2):** Sau khi ghép hoàn chỉnh các phân đoạn trên đĩa, Server băm toàn bộ tập tin bằng **SHA-256** (kèm **MD5** tham chiếu) và đối chiếu từng ký tự với giá trị băm nguồn.
4. **Xác thực Nguồn gốc (Layer 3 — Tùy chọn) & Nối tiếp Truyền dở (Resume):** Dùng **HMAC-SHA256** với khóa bí mật chia sẻ trước để chống giả mạo MITM; lưu siêu dữ liệu `.meta.json` và ghi ngẫu nhiên theo `offset = seq_num * chunk_size` để truyền tiếp khi đứt kết nối.

---

## 2. Cấu trúc Khung tin Nhị phân (24-Byte Fixed Header)

Tất cả các trường số nguyên được mã hóa theo **Network Byte Order (Big-Endian)** với chuỗi định dạng Python `struct`: `!4sBBHIIII` (căn lề chuẩn 32-bit, tổng 24 bytes):

```text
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
|              Variable-Length Payload (0..16 MiB)              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Ý nghĩa từng trường
| Trường | Kích thước | Kiểu | Mô tả |
|---|---:|---|---|
| `magic` | 4 bytes | `4s` | Chuỗi nhận diện cố định `b"NGTP"` (`0x4E 0x47 0x54 0x50`) |
| `version` | 1 byte | `uint8` | Phiên bản giao thức (`0x01`) |
| `msg_type` | 1 byte | `uint8` | Mã loại bản tin (`0x01`..`0x08`) |
| `flags` | 2 bytes | `uint16` | Bitmask cờ điều khiển |
| `session_id` | 4 bytes | `uint32` | Mã định danh phiên truyền tải do Server cấp trong `HELLO_ACK` |
| `seq_num` | 4 bytes | `uint32` | Số thứ tự chunk (bắt đầu từ `0`) |
| `payload_len` | 4 bytes | `uint32` | Độ dài chính xác (byte) của phần Payload đi ngay sau Header |
| `checksum` | 4 bytes | `uint32` | Mã kiểm tra **CRC-32** tính trên phần Payload gốc |

---

## 3. Bảng Mã Bản tin (`MsgType`) & Cờ Điều khiển (`Flags`)

### MsgType
| Mã | Tên | Chiều | Nội dung Payload |
|---|---|---|---|
| `0x01` | `HELLO` | Client → Server | JSON: `filename`, `file_size`, `chunk_size`, `total_chunks`, `sha256`, `md5`, `hmac` |
| `0x02` | `HELLO_ACK` | Server → Client | JSON: `session_id`, `resumed`, `received_chunks[]`, `server_hmac_enabled` |
| `0x03` | `CHUNK_DATA` | Client → Server | Dữ liệu nhị phân thô (Raw Bytes) của phân đoạn thứ `seq_num` |
| `0x04` | `CHUNK_ACK` | Server → Client | JSON: `seq_num`, `crc32`, `received_count` |
| `0x05` | `CHUNK_NACK` | Server → Client | JSON: `seq_num`, `reason`, `expected_crc`, `actual_crc` |
| `0x06` | `FINISH` | Client → Server | JSON: `total_chunks`, `corruptions_injected`, `retransmissions` |
| `0x07` | `VERIFY_RESULT` | Server → Client | JSON báo cáo kiểm định cuối (SHA-256, MD5, HMAC, throughput, status) |
| `0x08` | `ERROR` | Hai chiều | JSON: `code`, `message` |

### Flags Bitmask
| Bitmask | Tên Cờ | Ý nghĩa |
|---|---|---|
| `0x0001` | `RETRANSMIT` | Đánh dấu khung `CHUNK_DATA` là bản truyền lại theo ARQ |
| `0x0002` | `CORRUPT_SIM` | Đánh dấu telemetry khi Bộ mô phỏng lỗi chủ động lật bit |
| `0x0004` | `RESUME_REQ` | Client đề nghị nối tiếp phiên truyền dở trước đó |
| `0x0008` | `HMAC_ENABLED` | Phiên có gắn chữ ký xác thực `HMAC-SHA256` |
| `0x0010` | `TAMPER_E2E_SIM` | Chế độ mô phỏng lỗi tầng 2 (sửa đổi file trước bước băm SHA-256) |

---

## 4. Lưu đồ Tương tác (Protocol Sequence Diagram)

```mermaid
sequenceDiagram
    participant C as TCP Client
    participant S as Multi-threaded TCP Server

    C->>S: [0x01] HELLO (filename, size, SHA-256, HMAC, RESUME_REQ)
    S-->>C: [0x02] HELLO_ACK (session_id, received_chunks[])

    loop Với từng chunk chưa có (seq = 0..N-1)
        C->>S: [0x03] CHUNK_DATA (seq, payload, CRC32)
        alt CRC32 Hợp lệ
            S->>S: Ghi vào .part tại offset = seq * chunk_size
            S-->>C: [0x04] CHUNK_ACK (seq, crc32)
        else CRC32 Sai lệch (Lỗi bit)
            S-->>C: [0x05] CHUNK_NACK (seq, expected_crc != actual_crc)
            C->>S: [0x03] CHUNK_DATA (seq, FLAG_RETRANSMIT, clean payload)
            S-->>C: [0x04] CHUNK_ACK (seq, crc32)
        end
    end

    C->>S: [0x06] FINISH
    S->>S: Tính SHA-256 + MD5 toàn file & Kiểm tra HMAC-SHA256
    S-->>C: [0x07] VERIFY_RESULT (INTEGRITY_VERIFIED / INTEGRITY_FAILED)
```

---

## 5. Tại sao cần Kiểm định 3 Tầng thay vì dựa vào TCP Checksum?
1. **TCP Checksum (16-bit one's complement)** rất yếu: có xác suất lọt lỗi khoảng $1/65536$ với nhiễu ngẫu nhiên và **không phát hiện** lỗi hoán đổi thứ tự 16-bit, lỗi bộ nhớ RAM/NIC trước khi đóng gói, lỗi ổ đĩa hay lỗi ghép mảnh ở tầng ứng dụng.
2. **CRC-32 trên từng chunk (Tầng 1):** Phát hiện lỗi cụm bit (burst error) cực nhanh ($O(n)$ phần cứng/C trong `zlib`), cho phép phát lại **chỉ 1 chunk hỏng** (ví dụ 16 KB) thay vì hủy cả file hàng trăm MB.
3. **SHA-256 toàn file (Tầng 2):** Hàm băm mật mã 256-bit với hiệu ứng thác đổ (Avalanche Effect) — thay đổi dù chỉ 1 bit trong toàn bộ file làm đổi ~50% số bit đầu ra, đảm bảo tính toàn vẹn tuyệt đối đầu-cuối (end-to-end).
4. **HMAC-SHA256 (Tầng 3):** Ngăn chặn kẻ tấn công xen giữa (MITM) cố tình sửa cả nội dung file lẫn mã SHA-256 gửi kèm trong `HELLO`.
