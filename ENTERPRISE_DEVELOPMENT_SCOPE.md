# ĐẶC TẢ PHẠM VI PHÁT TRIỂN & LỘ TRÌNH CHUẨN HÓA DOANH NGHIỆP (ENTERPRISE SCOPE & ROADMAP)
**Dự án:** Coraza WAF SPOA HAProxy Enterprise Suite (aaWAF Enterprise)  
**Mục tiêu tối thượng:** Nâng cấp hệ thống từ mức độ Demo/Đồ án (5.8/10) lên Cấp độ Sẵn sàng Sản xuất Chuẩn Doanh nghiệp (Enterprise Production Grade 9.5+/10).

---

## 1. TỔNG QUAN CÁC GIAI ĐOẠN PHÁT TRIỂN (PHASED MILESTONES)

```mermaid
graph LR
    P0["Giai đoạn 1: Vá Bảo Mật & Định Danh<br/>(COMPLETED)"] --> P1["Giai đoạn 2: Khả Năng Chống Chịu & Tối Ưu Hóa<br/>(IN PROGRESS)"]
    P1 --> P2["Giai đoạn 3: Cluster HA & Đồng Bộ Đa Node"]
    P2 --> P3["Giai đoạn 4: Chống Bot & Phân Tích Hành Vi AI"]
    P3 --> P4["Giai đoạn 5: Tuân Thủ ISO 27001 & Bàn Giao"]
```

---

## 2. CHI TIẾT CÁC GIAI ĐOẠN PHÁT TRIỂN (WORK BREAKDOWN STRUCTURE)

### 🟢 Giai đoạn 1: Vá Bảo Mật Nội Tại & Định Danh Đại Biểu (ĐÃ HOÀN TẤT 100%)
* [x] **Zero-Touch Provisioning:** Cấp phát tài khoản SuperAdmin ngẫu nhiên khi `git clone` lần đầu với độ phức tạp cao, hiển thị banner trực quan và ghi file credentials phục vụ container daemon.
* [x] **Chuẩn hóa BCrypt Cost 12:** Loại bỏ băm SHA-256 thô trong `users` table; triển khai cơ chế in-flight auto-migration khi người dùng đăng nhập.
* [x] **Dynamic Cryptographic HMAC Secret:** Thay thế hoàn toàn hardcoded secret key bằng khóa nạp từ biến môi trường hoặc tự sinh 64-byte duy nhất cho từng máy chủ và lưu trữ trong bảng `settings`.
* [x] **Khắc phục Rò rỉ Bộ nhớ (Zero Memory Leak):** Goroutine nền định kỳ quét và giải phóng các địa chỉ IP nhàn rỗi trong Map rate-limiting.
* [x] **Bảo lưu Trạng thái Thu hồi Token (Session Revocation Persistence):** Tạo bảng `revoked_tokens` trong SQLite để đảm bảo token bị thu hồi không thể tái sử dụng khi server khởi động lại.
* [x] **Kiểm soát CORS Chuẩn W3C:** Thay thế cấu hình nguy hiểm `AllowAllOrigins = true` bằng hàm thẩm định Origin động hỗ trợ credentials và bảo vệ chống CSRF.
* [x] **Mở rộng Vành đai IP Quản trị (Perimeter Fence):** Siết chặt kiểm tra `authorized_ips` đối với các API hủy diệt (`/api/users`, `/api/logs/clear-all`, `/api/logs/prune`).

---

### 🟡 Giai đoạn 2: Tối Ưu Khả Năng Chống Chịu Lỗi & SQLite Concurrency (TIẾP THEO)
* **Mục tiêu:** Đảm bảo WAF không bao giờ bị nghẽn I/O khi hứng chịu lưu lượng tấn công lớn (>10.000 req/s).
* **Các hạng mục kỹ thuật:**
  1. **SQLite Write-Queue (Buffer Layer):**
     * Tách luồng ghi nhật ký `attack_logs` qua Go Channel có buffer (ví dụ: buffer 10.000 events) và thực hiện Bulk Insert theo batch (100 events/lần) thay vì ghi từng dòng gây lock database.
  2. **Graceful Shutdown & Signal Handling:**
     * Lắng nghe tín hiệu `os.Interrupt`, `syscall.SIGTERM` trong `main.go`.
     * Khi nhận lệnh tắt: Đóng WebSocket Hub an toàn, flush toàn bộ log trong queue vào SQLite, hoàn tất các transaction dở dang trước khi thoát.
  3. **Tách File Nguyên Khối (Monolith Refactoring):**
     * Tách `backend/handlers/api.go` (1381 dòng) thành các module chuyên biệt: `handlers/stats.go`, `handlers/rules.go`, `handlers/storage.go`.
     * Tách `frontend/src/pages/InterceptionLogs.jsx` (145KB) thành các sub-components: `LogFilterBar.jsx`, `LogDetailsModal.jsx`, `LogExportWizard.jsx`.

---

### 🔵 Giai đoạn 3: Khả Năng Sẵn Sàng Cao & Đồng Bộ Cluster Đa Node (HIGH AVAILABILITY)
* **Mục tiêu:** Hỗ trợ chạy cụm nhiều WAF Appliance đằng sau Load Balancer tổng (DNS Round-Robin hoặc Keepalived/VRRP).
* **Các hạng mục kỹ thuật:**
  1. **State Replication qua SQLite / PostgreSQL Connector:**
     * Cung cấp tùy chọn cấu hình `DB_ENGINE=postgres` cho môi trường phân tán doanh nghiệp, giữ `sqlite3` cho môi trường standalone gọn nhẹ.
  2. **Centralized Configuration Sync:**
     * Cơ chế đồng bộ Rule Exclusions, Custom Rules và IP Blacklist/Whitelist tức thì giữa các nodes qua Redis Pub/Sub hoặc gRPC stream.
  3. **Master-Worker Unix Socket Reload cho HAProxy:**
     * Chuyển đổi từ Docker CLI restart sang tương tác trực tiếp qua `/var/run/haproxy/master.sock` để đạt reload không rớt kết nối (Hitless Reloads).

---

### 🟣 Giai đoạn 4: Chống Bot Tinh Vi & Phân Tích Hành Vi AI (SMART MITIGATION)
* **Mục tiêu:** Nhận diện các cuộc tấn công Layer 7 tinh vi mà CRS Regex truyền thống bỏ sót.
* **Các hạng mục kỹ thuật:**
  1. **Proof-of-Work / JS Challenge:**
     * Tích hợp cơ chế thử thách JavaScript nhẹ (giống Cloudflare Under Attack Mode) khi phát hiện IP gửi request vượt ngưỡng bất thường.
  2. **Anomaly Scoring Aggregation:**
     * Tổng hợp điểm rủi ro (Risk Score) theo từng phiên người dùng dựa trên hành vi duyệt trang thay vì chặn cứng ngay từ request đầu tiên.
  3. **Tích hợp Tự động Threat Intelligence Feed:**
     * Tự động kéo danh sách IP botnet/Tor Exit Nodes từ các nguồn uy tín (AlienVault OTX, AbuseIPDB) định kỳ vào danh sách Blacklist với TTL.

---

### 🏆 Giai đoạn 5: Tiêu Chuẩn Nghiệm Thu & Diễn Tập Báo Cáo Đồ Án (THESIS READY)
* [x] Xây dựng bộ kịch bản tấn công OWASP Top 10 kèm quick-probe chips trên ứng dụng `protected-app`.
* [ ] Hoàn thiện bộ slide thuyết trình cấu trúc WAF: SPOA Protocol, Coraza Engine, Zero-Touch Provisioning, RBAC 3 cấp độ.
* [ ] Soạn sẵn bộ tài liệu phản biện kỹ thuật (FAQ) trả lời các câu hỏi hóc búa của Hội đồng Giám khảo về tính đồng thời, an toàn mật mã và phân tán tải.
