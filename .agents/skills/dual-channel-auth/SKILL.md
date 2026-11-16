---
name: dual-channel-auth
description: Quy chuẩn kiến trúc Xác thực Đa tầng Không rò rỉ (Dual-Channel Zero-Trust Auth), kết hợp Khớp số đối chiếu Telegram (Google-Style Number Matching), chuẩn mã hóa TOTP RFC 6238 và kịch bản bảo vệ hội đồng NCKH / Đồ án tốt nghiệp cho hệ thống aaWAF Enterprise.
---

# Quy Chuẩn Kiến Trúc Xác Thực Đa Tầng Không Rò Rỉ (Dual-Channel Zero-Trust Authentication)

Tài liệu này đặc tả toàn diện phạm vi (Scope), đặc tả kỹ thuật (Technical Specification), mô hình mối đe dọa (Threat Model) và quy trình phát triển tính năng **Xác thực Đa kênh Kết hợp Khớp số Đối chiếu (Google-Style Number Matching via Telegram) & Thuật toán TOTP Offline (RFC 6238)** cho hệ thống aaWAF Enterprise.

---

## 1. PHẠM VI DỰ ÁN & TÍNH CẤP THIẾT (SCOPE & RATIONALE)

### 1.1. Hiện Trạng & Rủi Ro An Ninh của MFA Truyền Thống
1. **SMS OTP / Email OTP:** Dễ bị tấn công SIM Swap, chặn bắt SS7 hoặc xâm nhập hộp thư điện tử.
2. **Push Notification đơn giản (Chỉ có nút "Approve" / "Chấp nhận"):** Rất dễ bị tấn công **MFA Fatigue (Push Bombing)** — Hacker spam hàng loạt thông báo khiến quản trị viên bấm nhầm "Yes" để dứt cơn làm phiền.
3. **Gửi mã OTP qua Telegram Bot thông thường:** Nếu lộ `Bot Token` (commit nhầm, leak log), kẻ tấn công gọi API `getUpdates` của Telegram là có thể đọc trộm mã OTP ngay trên máy chủ đám mây của bên thứ ba.

### 1.2. Mục Tiêu của Kiến Trúc Dual-Channel Zero-Trust
* **Zero-Knowledge on Third-Party:** Máy chủ Telegram không bao giờ nắm giữ Mật khẩu, JWT Token hay Khóa bí mật của Quản trị viên.
* **Visual Number Matching:** Người dùng phải trực tiếp nhìn thấy màn hình máy tính thì mới biết bấm con số nào trên Telegram (loại bỏ hoàn toàn tấn công từ xa).
* **Off-Grid Cryptographic Validation:** Mã PIN 6 số được sinh ra từ thuật toán băm thời gian thực **TOTP (RFC 6238)** chạy Offline 100% trong ứng dụng Google Authenticator trên thiết bị cầm tay.

---

## 2. MÔ HÌNH MỐI ĐE DỌA (THREAT MODELING & MITIGATION)

| Kịch Bản Tấn Công | Nguy Cơ Thực Tế | Cơ Chế Phòng Ngự Của aaWAF |
| :--- | :--- | :--- |
| **Leak Telegram Bot Token** | Kẻ xấu nghe lén toàn bộ tin nhắn Bot qua API Telegram. | Tin nhắn Telegram **không chứa mã đăng nhập**, chỉ chứa 3 nút số ngẫu nhiên. Số đúng chỉ hiện trên màn hình máy tính vật lý. |
| **MFA Fatigue / Push Bombing** | Kẻ xấu spam thông báo đăng nhập lúc nửa đêm. | Yêu cầu khớp đúng số (tỷ lệ đoán mò sai $66.7\%$). Bấm sai 1 lần hủy ngay phiên và khóa IP 15 phút. |
| **Man-in-the-Middle (MitM)** | Kẻ xấu nghe lén đường truyền giữa Client và Gateway. | Phiên đăng nhập được gắn chặt với `Client IP Fingerprint` + `Session Ticket ID` độc bản một lần (One-Time Nonce, TTL 60s). |
| **Mất Điện Thoại (Stolen Device)** | Kẻ khác cầm điện thoại của Quản trị viên. | Vẫn cần lớp mã hóa thứ hai: Mã **TOTP 6 số** hoặc Sinh trắc học (FaceID/Vân tay) trên ứng dụng Authenticator. |

---

## 3. SƠ ĐỒ TUẦN TỰ HOẠT ĐỘNG (SEQUENCE DIAGRAM)

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Quản Trị Viên (PC)
    participant Web as Dashboard (React)
    participant API as Backend Core (Golang)
    participant TG as Telegram Bot Cloud
    actor Phone as Điện Thoại Admin (Telegram + Google Auth)

    Admin->>Web: Nhập Username/Password hợp lệ
    Web->>API: POST /api/auth/login (Xác thực mật khẩu BCrypt)
    API->>API: Sinh Ephemeral Match Code (e.g. 58) & 2 số ngẫu nhiên (18, 72)
    API->>TG: Gửi Inline Keyboard: [18] [58] [72] tới Admin ChatID
    API-->>Web: Trả về TicketID + Hiển thị số [58] trên màn hình PC
    TG-->>Phone: 🔔 "Có yêu cầu đăng nhập từ IP 192.168.246.1. Hãy chọn số đối chiếu:"
    Admin->>Phone: Nhìn màn hình PC thấy số [58], bấm nút [58] trên Telegram
    Phone->>TG: Bấm CallbackQuery [num_58]
    TG->>API: Webhook/Long-polling Callback: MatchCode = 58
    API->>API: Kiểm tra MatchCode khớp với TicketID
    alt Chọn đúng số
        API->>Web: WebSocket Broadcast: Ticket Approved
        Web->>Admin: Chuyển sang màn hình "Nhập mã TOTP Google Authenticator"
        Admin->>Web: Nhập mã 6 số (sinh Offline trên Google Auth)
        Web->>API: POST /api/auth/totp/verify (Validate RFC 6238)
        API-->>Web: Cấp phát JWT HttpOnly Cookie & Đăng nhập thành công!
    else Chọn sai số
        API->>TG: Trả lời: "❌ Xác thực thất bại! Đã khóa phiên bảo mật."
        API->>Web: WebSocket Broadcast: Ticket Rejected
        Web-->>Admin: Hủy phiên và hiển thị cảnh báo vi phạm an ninh
    end
```

---

## 4. ĐẶC TẢ KỸ THUẬT & API CONTRACTS (TECHNICAL SPECIFICATION)

### 4.1. Cấu Trúc Dữ Liệu Bộ Nhớ (Memory Ticket Structure)
```go
type DualAuthTicket struct {
    TicketID     string    `json:"ticket_id"`      // UUIDv4 ngẫu nhiên
    Username     string    `json:"username"`       // Tài khoản yêu cầu đăng nhập
    ClientIP     string    `json:"client_ip"`      // IP gửi yêu cầu
    UserAgent    string    `json:"user_agent"`     // Trình duyệt của client
    MatchCode    int       `json:"match_code"`     // Số đối chiếu thực tế (e.g. 58)
    Options      []int     `json:"options"`        // Danh sách 3 số (e.g. [18, 58, 72])
    ExpiresAt    time.Time `json:"expires_at"`     // TTL đúng 60 giây
    IsApproved   bool      `json:"is_approved"`    // Trạng thái đã khớp số
    TOTPRequired bool      `json:"totp_required"`  // Bắt buộc xác thực thêm TOTP
}
```

### 4.2. Danh Sách Endpoint Cần Triển Khai
1. **`POST /api/auth/telegram/trigger`**
   * *Mô tả:* Kích hoạt gửi thông báo khớp số về Telegram của Quản trị viên khi mật khẩu cấp 1 đã đúng.
   * *Payload:* `{ "username": "admin" }`
   * *Response:* `{ "ticket_id": "uuid", "display_code": 58, "timeout": 60 }`

2. **`POST /api/auth/telegram/callback` (Xử lý nội bộ từ Telegram Bot)**
   * *Mô tả:* Lắng nghe sự kiện Admin bấm nút số trên Telegram Inline Keyboard (`CallbackData: "auth_match:ticket_id:selected_number"`).
   * *Xử lý:* Nếu đúng `selected_number == ticket.MatchCode` $\rightarrow$ Đánh dấu `ticket.IsApproved = true` và bắn WebSocket event `auth_ticket_approved`.

3. **`POST /api/auth/totp/verify`**
   * *Mô tả:* Xác thực mã 6 số TOTP Offline do người dùng nhập.
   * *Payload:* `{ "ticket_id": "uuid", "totp_code": "123456" }`
   * *Thuật toán:* Gọi `services.ValidateTOTP(user.TOTPSecret, code)` (chấp nhận bước nhảy $\pm 1$ time-step chống lệch xung nhịp).

---

## 5. THIẾT KẾ GIAO DIỆN NGƯỜI DÙNG (UI/UX SPECIFICATION)

### 5.1. Màn Hình Desktop (PC Dashboard)
* **Vùng hiển thị trực quan:** Hộp số trung tâm viền Neon xanh Cyan hiển thị nổi bật con số đối chiếu kích thước lớn (`font-size: 56px`, `font-family: monospace`, viền Glow phát sáng).
* **Thanh đếm ngược Circular Countdown:** Đếm ngược từ 60 giây về 0 giây.
* **Chỉ dẫn người dùng:** *"Mở Telegram trên điện thoại của bạn và chạm vào con số đang hiển thị ở trên để phê duyệt truy cập."*

### 5.2. Màn Hình Tin Nhắn Telegram
* Tiêu đề: `🛡️ aaWAF Enterprise — Yêu Cầu Phê Duyệt An Ninh`
* Thân tin:
  * 👤 **Tài khoản:** `admin` (SuperAdmin)
  * 🌐 **Địa chỉ IP:** `192.168.246.1` (TP. Hồ Chí Minh, Việt Nam 🇻🇳)
  * 🖥️ **Nền tảng:** `Chrome on Windows 11`
  * ⏱️ **Thời hạn hiệu lực:** `60 giây`
* Bàn phím số tương tác (Inline Keyboard 3 cột):
  ```
  ┌──────────┬──────────┬──────────┐
  │   [18]   │   [58]   │   [72]   │
  └──────────┴──────────┴──────────┘
  ┌────────────────────────────────┐
  │  🚫 TỪ CHỐI & KHÓA IP TỨC THÌ  │
  └────────────────────────────────┘
  ```

---

## 6. KỊCH BẢN BẢO VỆ ĐỒ ÁN / HỘI ĐỒNG NCKH (DEFENSE SCRIPT)

### Câu Hỏi 1: Tại sao không dùng SMS OTP hoặc gửi thẳng mã qua Telegram?
* **Đáp:** *"Dạ thưa Thầy/Cô, SMS OTP có chi phí viễn thông cao và dễ bị tấn công SIM-Swap. Việc gửi thẳng mã OTP qua Telegram tiềm ẩn rủi ro nếu rò rỉ Bot Token thì bên thứ ba đọc được toàn bộ. Hệ thống của em áp dụng mô hình Zero-Knowledge: Telegram chỉ là kênh khớp số đối chiếu thị giác (Visual Number Matching), còn mã xác thực bảo mật tối hậu là TOTP Offline (RFC 6238) sinh cục bộ trên thiết bị của Admin, triệt tiêu hoàn toàn nguy cơ rò rỉ trên hạ tầng Cloud."*

### Câu Hỏi 2: Làm sao chống lại việc kẻ xấu đứng sau lưng nhìn trộm màn hình máy tính rồi bấm số trên điện thoại?
* **Đáp:** *"Dạ thưa Thầy/Cô, hệ thống được thiết kế theo nguyên lý Phòng thủ đa tầng (Defense-in-Depth): Khớp số trên Telegram mới chỉ là Tầng 1 (xác nhận Quản trị viên đang có mặt trước máy tính). Sau khi bấm đúng số, hệ thống lập tức yêu cầu Tầng 2: Mã TOTP 6 số hoặc Sinh trắc học (Vân tay/FaceID) từ ứng dụng Google Authenticator trên điện thoại chính chủ. Kẻ nhìn trộm không có ứng dụng Authenticator thì vẫn không thể nào đăng nhập được."*
