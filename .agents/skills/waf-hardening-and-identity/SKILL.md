---
name: waf-hardening-and-identity
description: Quy chuẩn kiến trúc bảo mật nội tại (Internal Security Hardening), định danh & phân quyền RBAC, cấp phát tài khoản tự động (Zero-Touch Bootstrap) và chống rò rỉ bộ nhớ cho hệ thống aaWAF Enterprise.
---

# Quy Chuẩn Kiến Trúc Bảo Mật Nội Tại & Cấp Phát Định Danh (aaWAF Hardening & Identity)

Tài liệu này đặc tả các nguyên tắc bắt buộc khi phát triển, vận hành và kiểm toán phân hệ Bảo mật Nội tại (Internal Security), Cấp phát Tài khoản Ban đầu (First-time Bootstrap Provisioning), và Cơ chế Quản lý Phiên làm việc (Session Lifecycle) trong hệ thống aaWAF Enterprise.

---

## 1. NGUYÊN TẮC CẤP PHÁT TÀI KHOẢN KHỞI TẠO (FIRST-BOOT BOOTSTRAP)

Khi hệ thống vừa được clone từ repository (`git clone`) và khởi chạy lần đầu:
1. **Tuyệt đối không sử dụng mật khẩu mặc định tĩnh** (Không dùng `admin123`, `admin`, hay các chuỗi băm SHA256 tĩnh trong mã nguồn).
2. **Quy trình Zero-Touch Provisioning:**
   - Hệ thống kiểm tra số lượng tài khoản trong bảng `users`:
     ```sql
     SELECT COUNT(*) FROM users WHERE role = 'superadmin'
     ```
   - Nếu bằng `0`:
     - Kiểm tra biến môi trường `INITIAL_ADMIN_PASSWORD`. Nếu không có, hàm `GenerateSecureRandomPassword(14)` sử dụng `crypto/rand` để sinh chuỗi ngẫu nhiên 14 ký tự (chữ hoa, chữ thường, số và ký tự đặc biệt an toàn).
     - Băm mật khẩu bằng chuẩn công nghiệp `bcrypt.GenerateFromPassword([]byte(pass), 12)` (Work Factor / Cost = 12).
     - Lưu tài khoản `admin` với vai trò `superadmin` và trạng thái `active`.
     - In **Banner Trực Quan** nổi bật ra `stdout` để người vận hành nhìn thấy ngay trong terminal.
     - Đồng thời ghi thông tin vào tệp tin bảo mật `INITIAL_ADMIN_CREDENTIALS.txt` (phân quyền `0600`) trong thư mục dữ liệu nhằm phục vụ các môi trường chạy ngầm (`docker compose up -d`).
3. **Mô hình Phân quyền Đại biểu (Delegated RBAC):**
   - Tài khoản `superadmin` khởi tạo là tài khoản tối cao duy nhất ban đầu.
   - Sau khi đăng nhập vào Dashboard, Quản trị viên sử dụng trang **Quản Lý Người Dùng (`/users`)** để tạo và phân quyền cho các thành viên khác theo 3 tầng:
     * **SuperAdmin:** Toàn quyền quản trị hệ thống, cấp phát tài khoản, đổi cấu hình mạng và khởi động lại dịch vụ.
     * **SecOps Analyst:** Điều tra pháp chứng log, thêm/bớt rule WAF, cấu hình Blacklist/Whitelist IP, xử lý sự cố an ninh.
     * **Security Auditor:** Chỉ xem (Read-only) dashboard, tra cứu nhật ký audit trail, xuất báo cáo tuân thủ (ISO 27001 / SOC 2).

---

## 2. CHUẨN MÃ HÓA & QUẢN LÝ KHÓA MẬT (CRYPTOGRAPHIC STANDARD)

### 2.1. Quản lý Khóa Ký Phiên HMAC-SHA256 (JWT Secret Key)
- **Cấm triệt để:** Hardcode khóa ký bí mật trong mã nguồn Go.
- **Thứ tự ưu tiên nạp khóa (`GetSigningKey()`):**
  1. Biến môi trường hệ thống: `AAWAF_JWT_SECRET` hoặc `JWT_SECRET`.
  2. Khóa ngẫu nhiên 64-byte độc bản được sinh tự động khi khởi tạo database lần đầu và lưu trong bảng `settings` (`key = 'jwt_secret'`).
  3. Mỗi máy chủ hoặc môi trường cài đặt aaWAF sẽ có một khóa bí mật độc lập hoàn toàn, ngăn chặn tấn công giả mạo token chéo (Cross-App Token Forgery).

### 2.2. Cơ chế Nâng cấp Mật khẩu Tự động (In-Flight BCrypt Migration)
- Nhằm tương thích ngược với các cơ sở dữ liệu cũ sử dụng SHA-256:
  - Khi người dùng đăng nhập (`AdminLogin` / `ApproveQRTicket`):
    - Nếu hash trong cơ sở dữ liệu bắt đầu bằng `$2a$` hoặc `$2b$` (chuẩn BCrypt): xác thực trực tiếp qua `bcrypt.CompareHashAndPassword`.
    - Nếu hash là chuỗi SHA-256 cũ (64 ký tự hex): kiểm tra SHA-256. Nếu khớp, xác thực thành công VÀ ngay lập tức kích hoạt goroutine băm lại mật khẩu sang BCrypt (Cost: 12) và cập nhật đè vào bảng `users`.
  - Toàn bộ thao tác tạo mới (`CreateUser`) hoặc cập nhật mật khẩu (`UpdateUser`) bắt buộc phải băm bằng BCrypt Cost 12.

---

## 3. CHỐNG RÒ RỈ BỘ NHỚ & BẢO VỆ PHIÊN (RELIABILITY & ZERO-LEAK)

### 3.1. Chống Rò rỉ Bộ nhớ trong Rate Limiter (Memory Leak Elimination)
- Biến toàn cục `ipRequestCounts = make(map[string][]time.Time)` theo dõi sliding window rate limiting.
- **Cơ chế thu dọn rác (Background Memory Sweeper):**
  - Khởi chạy một goroutine nền trong `init()` định kỳ mỗi 3 phút:
    ```go
    ticker := time.NewTicker(3 * time.Minute)
    // Duyệt qua ipRequestCounts, xóa hẳn (delete) các IP không có request trong 30s qua
    ```
  - Khi xử lý từng request: Nếu mảng thời gian rỗng, khởi tạo slice mới thay vì append vô hạn vào slice cũ.

### 3.2. Thu hồi Phiên Bền vững qua Cơ sở Dữ liệu (Persistent Session Revocation)
- Tránh việc token bị thu hồi (đăng xuất) hợp lệ trở lại khi container Backend khởi động lại:
  - Bảng SQLite `revoked_tokens (token_id TEXT PRIMARY KEY, expires_at DATETIME)` lưu trữ danh sách đen token.
  - Khi người dùng bấm "Đăng xuất" (`AdminLogout`): token JTI được ghi đồng thời vào Memory Map và SQLite.
  - Khi Backend khởi động: Hàm `InitAuthSecurity()` quét sạch các token đã hết hạn (`DELETE FROM revoked_tokens WHERE expires_at < CURRENT_TIMESTAMP`) và nạp các token đang bị thu hồi vào RAM để đối soát với tốc độ O(1).

---

## 4. CHUẨN KIỂM SOÁT BIÊN GIỚI API (PERIMETER DEFENSE)

### 4.1. Chuẩn CORS Tương thích RFC 6454 / W3C
- **Nghiêm cấm:** Đặt đồng thời `AllowAllOrigins = true` và `AllowCredentials = true`.
- **Triển khai chuẩn:**
  - Sử dụng hàm callback `AllowOriginFunc` của Gin CORS.
  - Cho phép các Origin hợp lệ: `http://localhost:*`, `http://127.0.0.1:*`, các dải mạng nội bộ (`192.168.x.x`, `10.x.x.x`, `172.x.x.x`), và danh sách tên miền khai báo trong biến môi trường `ALLOWED_ORIGINS`.

### 4.2. Hàng rào Bảo vệ IP Quản trị (Authorized Management IPs)
- Khi tính năng `authorized_ips` được kích hoạt trong cài đặt hệ thống:
  - Tất cả các endpoint nhạy cảm sau đây sẽ bị từ chối ngay lập tức (HTTP 403 Forbidden) nếu IP client không nằm trong whitelist:
    * `/api/settings/*` (Thay đổi cấu hình hệ thống, ngưỡng WAF)
    * `/api/system/*` (Khởi động lại, backup, nâng cấp)
    * `/api/users/*` (Tạo, sửa, xóa tài khoản quản trị)
    * `/api/logs/clear-all` và `/api/logs/prune` (Xóa nhật ký kiểm toán)
