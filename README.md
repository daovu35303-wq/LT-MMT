# NetGuard Transfer (NGTP v1.0)
### Ứng dụng Truyền tải Dữ liệu Tin cậy và Kiểm định Tính Toàn vẹn Đa tầng trên TCP Socket

Dự án môn **Lập trình Mạng Máy tính (LT-MMT)** được xây dựng hoàn toàn bằng **Python Standard Library (0 thư viện ngoài)**, triển khai giao thức nhị phân tầng ứng dụng tự thiết kế (**NGTP v1.0**) trực tiếp trên **Raw TCP Socket**, đi kèm **Web Dashboard Giám sát Thời gian thực (SSE)**, **Bộ Mô phỏng Lỗi Đường truyền (Fault Injector)** và **Bộ Kiểm thử Tự động**.

---

## 1. Kiến trúc & Điểm nổi bật Kỹ thuật

- **Giao thức Nhị phân Chuẩn (NGTP v1.0):** Khung tin gồm **Fixed 24-Byte Header** (Network Byte Order `!4sBBHIIII`) + Payload biến thiên, xử lý triệt để *TCP Stream Framing* qua hàm `recv_exact()`. Xem chi tiết tại [docs/PROTOCOL_SPEC.md](docs/PROTOCOL_SPEC.md).
- **Kiểm định Tính Toàn vẹn 3 Tầng (Multi-Layer Integrity):**
  1. **Tầng 1 (Chunk-level):** Kiểm tra **CRC-32 (IEEE 802.3)** trên từng chunk dữ liệu; khi phát hiện sai lệch dù chỉ 1 bit, Server lập tức phản hồi `CHUNK_NACK` để Client tự động truyền lại theo cơ chế **Stop-and-Wait ARQ**.
  2. **Tầng 2 (End-to-End File-level):** Sau khi ghép đủ file trên đĩa, Server tính **SHA-256** (và **MD5** tham chiếu) toàn file rồi đối chiếu từng ký tự với SHA-256 gốc.
  3. **Tầng 3 (Origin Authenticity — Tùy chọn):** Hỗ trợ chữ ký **HMAC-SHA256** theo khóa chia sẻ trước (Pre-Shared Key) để chống giả mạo MITM.
- **TCP Server Đa luồng (Multi-threaded):** Xử lý đồng thời nhiều Client kết nối song song, ghi nhận lịch sử kiểm định (`storage/audit_log.json`).
- **Nối tiếp Truyền dở (Resume Transfer):** Lưu file tạm `.part` theo offset xác định (`seq_num * chunk_size`) kèm `.meta.json`. Khi đứt mạng giữa chừng và kết nối lại, Server báo các chunk đã xác thực trong `HELLO_ACK` để Client chỉ gửi phần còn thiếu.
- **Web Dashboard Trực quan & Bộ Mô phỏng Lỗi:**
  - Bản đồ ma trận từng chunk chạy thời gian thực (`Pending` / `In-Flight` / `CRC Error` / `ARQ Retry` / `Verified` / `Resumed`).
  - Bộ giám sát gói tin NGTP (`Packet Inspector`) hiển thị trực tiếp `HELLO`, `CHUNK_DATA`, `CHUNK_ACK`, `CHUNK_NACK`, `VERIFY_RESULT`.
  - Kiểm định hậu kỳ trên đĩa (**Re-Verify**) và nút **Phá hoại 1 bit (Bit-Rot Demo)** chứng minh hiệu ứng thác đổ của SHA-256.

---

## 2. Cấu trúc Thư mục

```text
LT-MMT/
├── main.py                    # Điểm khởi chạy (Dashboard / CLI Server / CLI Client / Hash)
├── core/
│   ├── protocol.py            # Giao thức nhị phân NGTP v1.0 (24-byte header, recv_exact)
│   ├── integrity.py           # CRC-32, SHA-256, MD5, HMAC-SHA256, bộ lật bit mô phỏng
│   └── events.py              # Event Bus (Pub/Sub thread-safe) cho realtime telemetry
├── server/
│   └── tcp_server.py          # Multi-threaded TCP Server (ARQ NACK, Resume, Audit Log)
├── client/
│   └── tcp_client.py          # TCP Client (Chunking, ARQ Retransmit, Fault Simulator)
├── web/
│   ├── app.py                 # HTTP + Server-Sent Events (SSE) Backend (stdlib thuần)
│   └── static/                # Giao diện Web Dashboard (HTML/CSS/JS)
├── tests/
│   └── test_ngtp.py           # 10 test case tự động (Framing, ARQ, Resume, HMAC, Multi-client)
├── docs/
│   └── PROTOCOL_SPEC.md       # Đặc tả giao thức NGTP v1.0 (dùng viết báo cáo & slide)
└── storage/                   # Dữ liệu file nhận được, file tạm resume và audit_log.json
```

---

## 3. Hướng dẫn Chạy Ứng dụng

Yêu cầu: **Python 3.10+** (không cần `pip install` bất kỳ gói nào).

### Cách 1: Chạy Chế độ Đầy đủ (TCP Server + Web Dashboard) — *Khuyên dùng khi Demo*
```powershell
python main.py
```
Sau đó mở trình duyệt tại: **http://127.0.0.1:8080**
- Raw TCP Server mặc định lắng nghe tại `0.0.0.0:9000` (các máy khác trong cùng mạng LAN có thể kết nối trực tiếp qua địa chỉ IP hiển thị ở góc trên Dashboard).

### Cách 2: Chạy Riêng TCP Server và TCP Client trên 2 Terminal (hoặc 2 máy LAN)
Terminal 1 (Máy Server):
```powershell
python main.py server --host 0.0.0.0 --port 9000
```
Terminal 2 (Máy Client — truyền file thật có mô phỏng 20% lỗi bit):
```powershell
python main.py client README.md --host 127.0.0.1 --port 9000 --corrupt-rate 20 --latency-ms 20
```

### Cách 3: Chạy Bộ Kiểm thử Tự động (Automated Tests)
```powershell
python -m unittest discover -s tests -v
```

---

## 4. Kịch bản Demo Bảo vệ Đồ án (5 Kịch bản Ăn điểm)

1. **Kịch bản 1 — Truyền tải chuẩn & Kiểm định 2 cấp:** Chọn preset **Truyền sạch** → nhấn **Bắt đầu truyền TCP** → Quan sát các khung `HELLO` → `CHUNK_DATA` / `CHUNK_ACK` → `FINISH` → `VERIFY_RESULT` và đối chiếu `Client SHA-256 == Server SHA-256`.
2. **Kịch bản 2 — Phát hiện lỗi bit & Tự động khôi phục ARQ:** Chọn preset **Nhiễu 20% (ARQ)** → nhấn **Bắt đầu truyền TCP** → Các chunk bị lật 1 bit sẽ chớp đỏ (`CHUNK_NACK`), Client tự động phát lại (màu cam `FLAG_RETRANSMIT`) và khôi phục xanh lá; kết quả cuối vẫn `TOÀN VẸN 100%`.
3. **Kịch bản 3 — Chứng minh vai trò Tầng 2 (SHA-256):** Chọn preset **Lỗi SHA-256** → Toàn bộ chunk đều pass CRC-32, nhưng file bị sửa đổi trước bước kiểm định cuối → Tầng 2 lập tức báo `INTEGRITY_FAILED` và hiển thị 2 chuỗi SHA-256 khác biệt hoàn toàn.
4. **Kịch bản 4 — Nối tiếp truyền dở (Resume Transfer):** Chọn preset **Truyền sạch** → nhấn **Ngắt giữa chừng (50%)** → Sau khi dừng ở 50%, nhấn **Bắt đầu truyền TCP** → Các chunk đã có chuyển sang màu tím `Resume` (không truyền lại) và chỉ gửi nốt 50% còn lại, vẫn toàn vẹn 100%.
5. **Kịch bản 5 — Xác thực nguồn gốc HMAC-SHA256 & Kiểm định hậu kỳ trên đĩa:**
   - Chọn preset **Xác thực HMAC** (đồng bộ khóa) → chạy thành công `HMAC-SHA256 HỢP LỆ`. Sau đó sửa 1 ký tự ở ô khóa Client (không đồng bộ Server) → gửi lại để thấy Server từ chối giả mạo!
   - Chuyển sang tab **Lịch sử & Kiểm định hậu kỳ** → bấm **Phá hoại 1 bit** trên 1 file đã nhận → bấm **Kiểm định lại** để thấy SHA-256 lập tức phát hiện dữ liệu trên đĩa đã bị thay đổi.
