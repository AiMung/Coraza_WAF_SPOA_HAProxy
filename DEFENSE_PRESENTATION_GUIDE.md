# CẨM NANG TOÀN DIỆN: BẢO VỆ ĐỒ ÁN TỐT NGHIỆP & NCKH DLU-WAF ENTERPRISE

---

## PHẦN 1: BÍ QUYẾT CẤU HÌNH CARD MẠNG MÁY ẢO KHI ĐI BẢO VỆ

Một trong những "tai nạn" phổ biến nhất của sinh viên khi đi bảo vệ đồ án là **mạng phòng hội đồng bị chập chờn, có Captive Portal đăng nhập hoặc bật tính năng AP Isolation (chặn các máy nói chuyện với nhau)**.

### 1. Chiến Lược Mạng Bất Tử (Bulletproof Setup): DÙNG CARD NAT
👉 **Lời khuyên từ chuyên gia:** Giữ nguyên card **NAT (VMnet8)** với IP tĩnh **`192.168.246.100`** như bạn đang dùng hiện tại!

* **Lý do sống còn:** 
  * Đường mạng giữa máy thật (Windows) và máy ảo (Linux) là đường truyền ảo nội bộ qua vSwitch của VMware.
  * Kể cả khi bước vào phòng hội đồng **MẤT MẠNG HOÀN TOÀN, KHÔNG BẬT WI-FI**, kết nối giữa trình duyệt Windows và máy ảo Linux **VẪN CHẠY MƯỢT MÀ 100%**, không bao giờ bị đổi IP hay gián đoạn!
* **Nếu muốn dùng điện thoại thật quét QR Code / Nhận Telegram:**
  * **Cách làm:** Trước giờ lên bục, bạn lấy điện thoại cá nhân **Bật phát Wi-Fi (Personal Hotspot)** rồi cho laptop kết nối vào mạng Wi-Fi của điện thoại. Khi đó, cả laptop và máy ảo đều có Internet riêng độc lập, không sợ bị phụ thuộc vào Wi-Fi của trường!

### 2. Thiết Lập File `hosts` Trên Máy Windows Thật
Để gõ được tên miền `shop.aimung.com` thay vì gõ IP số:
Mở Notepad bằng quyền Administrator $\rightarrow$ Mở file `C:\Windows\System32\drivers\etc\hosts` và thêm dòng:
```text
192.168.246.100  shop.aimung.com portal.aimung.com api.aimung.com
```

---

## PHẦN 2: QUY TRÌNH THÊM WEBSITE BẢO VỆ (ADD PROTECTED SITE)

Hệ thống DLU-WAF hoạt động như một Reverse Proxy Gateway bảo vệ tập trung cho hàng trăm website nội bộ hoặc đám mây.

```
[ Kẻ Tấn Công / Khách Hàng ]
             │ (HTTPS: shop.aimung.com)
             ▼
   ┌──────────────────────────────────────────────┐
   │ DLU-WAF Gateway (HAProxy :80/:443)             │
   │  └── Chuyển luồng qua Coraza SPOA kiểm tra   │
   └──────────────────────┬───────────────────────┘
                          │ (Chỉ cho phép nếu An Toàn)
                          ▼
            [ Web Gốc (Origin Server) ]
             (shop.html / WordPress / API)
```

### Các Bước Thực Hiện Trên Giao Diện:
1. Đăng nhập vào Dashboard $\rightarrow$ Chọn mục **`Protected Sites`** trên thanh menu trái.
2. Bấm nút **`+ Thêm Website Mới` (Add Protected Site)**.
3. Điền các tham số:
   * **Tên gợi nhớ:** `Cổng Mua Sắm Trực Tuyến Doanh Nghiệp`
   * **Tên miền (Domain):** `shop.aimung.com`
   * **Cổng dịch vụ Gateway:** `80` (HTTP) hoặc `443` (HTTPS - tích hợp SSL)
   * **Địa chỉ máy chủ gốc (Origin Backend IP:Port):** `172.18.0.2:80` (hoặc IP máy chủ web thật)
   * **Chế độ bảo vệ (Protection Mode):**
     * `Prevention`: Chặn đứng và trả về HTTP 403 Forbidden ngay khi vi phạm.
     * `Detection`: Cho phép gói tin đi tiếp nhưng ghi log cảnh báo và bắn tin nhắn Telegram.
     * `Bypass`: Tạm tắt WAF để bảo trì web.
4. Bấm **`Lưu & Kích Hoạt`**: Backend tự động cập nhật cấu hình HAProxy Map và kích hoạt cơ chế **Zero-Downtime Reload** chỉ trong $0.2$ giây mà không làm gián đoạn các kết nối đang chạy.

---

## PHẦN 3: KỊCH BẢN LIVE DEMO 1-CHẠM TRƯỚC HỘI ĐỒNG (RUNBOOK)

Thời gian thuyết trình và demo thực tế thường chỉ kéo dài từ **7 - 10 phút**. Đừng gõ lệnh dài dòng mà hãy dùng kịch bản trực quan 1-chạm sau:

### Phút 01 - 02: Khởi Động & Giới Thiệu Hạ Tầng
* Mở trang **Overview Dashboard**:
  > *"Kính thưa Thầy Cô, đây là Trung tâm Điều hành An ninh DLU-WAF SOC Center. Hệ thống hiện đang bảo vệ 6 website phân tán, giám sát thông lượng QPS thời gian thực, độ trễ xử lý cực thấp chỉ 1.0ms nhờ công nghệ SPOP tách rời."*

### Phút 03 - 04: Demo Tấn Công SQL Injection (SQLi) & Chặn Bắt L7
* Mở tab website demo `https://shop.aimung.com`.
* Thử đăng nhập bằng payload kinh điển: `' OR '1'='1' --` hoặc gõ trên thanh URL:
  ```
  https://shop.aimung.com/?id=1' UNION SELECT null,username,password FROM users--
  ```
* **Kết quả:** Màn hình trả về ngay lập tức trang lỗi **HTTP 403 Forbidden** viền đỏ của DLU-WAF.
* Quay lại Dashboard: Âm thanh cảnh báo vang lên (*Chime sound*), biểu đồ nhảy số, bản đồ Threat Actor hiện vị trí TP.HCM.

### Phút 05 - 06: Demo Điều Tra Pháp Chứng (Threat Forensics)
* Vào mục **`Interception Logs`**:
  * Nhấn vào bản ghi vừa tấn công: Mở Modal **Threat Forensics Ultra**.
  * Chỉ cho Thầy Cô thấy:
    1. Mã CRS Rule vi phạm (`Rule 942190 - MSSQL/MySQL Injection`).
    2. Điểm dị thường Anomaly Score: `Total Score: 18` (Vượt ngưỡng 5).
    3. Bộ phân tích Payload 4 định dạng: **Decoded Text**, **Raw String**, **Hex Dump**, và **Bộ tô màu cú pháp Highlighter**.
  * Bấm nút **1-chạm Blacklist IP**: IP kẻ tấn công lập tức bị khóa tại Tầng 1 (HAProxy L4 Wire-speed).

### Phút 07 - 08: Demo Dual-Channel Auth (Google Number Matching & Telegram)
* Bấm Đăng xuất $\rightarrow$ Chuyển sang màn hình Đăng nhập.
* Biểu diễn cơ chế **Khớp số đối chiếu**:
  * Màn hình máy tính hiện con số ngẫu nhiên: **`58`**.
  * Cầm điện thoại mở Telegram lên: Bot vừa bắn thông báo kèm 3 nút số `[ 18 ] [ 58 ] [ 72 ]`.
  * Bấm chọn số `[ 58 ]` trên điện thoại $\rightarrow$ Màn hình Desktop tự động mở khóa vào Dashboard trong sự kinh ngạc của Hội đồng!

---

## PHẦN 4: TOÀN BỘ NỘI DUNG 16 SLIDE BÁO CÁO ĐỒ ÁN / NCKH CHUẨN MỰC

```
┌────────────────────────────────────────────────────────────────────────┐
│                   BỘ SLIDE THUYẾT TRÌNH KHOA HỌC                       │
│    NGHIÊN CỨU & TRIỂN KHAI HỆ THỐNG DLU-WAF ENTERPRISE HIỆU NĂNG CAO     │
└────────────────────────────────────────────────────────────────────────┘
```

### SLIDE 1: TRANG TIÊU ĐỀ
* **Tiêu đề:** NGHIÊN CỨU, THIẾT KẾ VÀ TRIỂN KHAI HỆ THỐNG TƯỜNG LỬA ỨNG DỤNG WEB PHÂN TÁN HIỆU NĂNG CAO TRÊN NỀN TẢNG HAPROXY VÀ CORAZA SPOA
* **Chuyên ngành:** Kỹ thuật Phần mềm / An toàn Thông tin
* **Sinh viên:** [Họ và tên bạn]
* **Giảng viên hướng dẫn:** [Tên Giảng viên]
* *Lời thoại mở đầu:* "Kính thưa Thầy/Cô trong Hội đồng chấm thi, hôm nay em xin đại diện báo cáo đề tài tốt nghiệp về giải pháp xây dựng Tường lửa Ứng dụng Web tự chủ, hiệu năng cao phục vụ bảo vệ hạ tầng số doanh nghiệp."

### SLIDE 2: TÍNH CẤP THIẾT CỦA ĐỀ TÀI
* **Bối cảnh:** Các cuộc tấn công ứng dụng Web (OWASP Top 10) chiếm hơn 70% các vụ rò rỉ dữ liệu doanh nghiệp trong năm qua.
* **Vấn đề của WAF truyền thống:**
  * WAF phần cứng thương mại (F5, Cloudflare Enterprise) có chi phí bản quyền cực kỳ đắt đỏ (hàng chục ngàn USD/năm).
  * WAF nhúng truyền thống (như Nginx-ModSecurity) xử lý đồng bộ trong cùng tiến trình máy chủ web, gây nghẽn CPU và suy giảm 30-50% hiệu năng khi lưu lượng truy cập cao.
* **Mục tiêu nghiên cứu:** Xây dựng một WAF mã nguồn mở, chi phí 0 đồng nhưng đạt hiệu năng và độ ổn định tương đương giải pháp doanh nghiệp.

### SLIDE 3: GIẢI PHÁP ĐỀ XUẤT - KIẾN TRÚC TÁCH RỜI SPOP
* Giới thiệu giao thức **SPOP (Stream Processing Offloading Protocol)**.
* Nguyên lý hoạt động: Tách rời hoàn toàn Gateway định tuyến (HAProxy) và Động cơ thanh tra an ninh (Coraza WAF).
* Gateway chạy ở chế độ Non-blocking, đẩy metadata sang cụm Coraza SPOA qua TCP Socket nội bộ $\rightarrow$ Triệt tiêu nguy cơ nghẽn hàng đợi (Queue Saturation).

### SLIDE 4: SƠ ĐỒ HỆ SINH THÁI DLU-WAF (ARCHITECTURE OVERVIEW)
* Trình bày sơ đồ 4 khối:
  1. **L4 Gateway (HAProxy 2.8):** Wire-speed routing, SSL Termination, IP Rate Limiter.
  2. **L7 Security Engine (Coraza SPOA v3):** Phân tích luật OWASP CRS v4.9.0.
  3. **Backend Core (Golang Gin):** Quản trị vòng đời log, Dynamic Rule Engine, SIEM Forwarder.
  4. **Frontend Command Center (React 18):** Dashboard giám sát thời gian thực qua WebSocket.

### SLIDE 5: ĐỘNG CƠ LUẬT WAF & OWASP CRS v4.9.0
* Tích hợp bộ luật phòng thủ tiêu chuẩn toàn cầu CRS v4.9.0:
  * SQL Injection (942xxx), XSS (941xxx), Remote Code Execution (932xxx), Path Traversal (930xxx).
* Cơ chế tính điểm dị thường (**Anomaly Scoring**): Không chặn bừa bãi mà cộng dồn điểm vi phạm, triệt tiêu báo động giả (False Positives).

### SLIDE 6: TÙY BIẾN LUẬT VÀ VÁ LỖ HỔNG ẢO (VIRTUAL PATCHING)
* Khái niệm Virtual Patching: Khắc phục lỗ hổng phần mềm ngay tại Gateway trong khi ứng dụng gốc chưa kịp sửa code.
* Tính năng **Zero-Downtime Hot Reload**: Biên dịch luật ModSecurity SecRule chuẩn RFC và nạp vào bộ nhớ Coraza mà không làm ngắt quãng phiên người dùng.

### SLIDE 7: PHÒNG THỦ 2 TẦNG (TWO-TIER DEFENSE) & GEO-FENCING
* **Tầng 1 (HAProxy ACL Map):** Lọc danh sách Blacklist IP ở tầng hạt nhân trong thời gian vài nano-giây.
* **Tầng 2 (Coraza L7 Engine):** Phân tích sâu hành vi và payload.
* **Geo-Fencing:** Tích hợp cơ sở dữ liệu MaxMind GeoLite2, hỗ trợ 2 chế độ: Chặn quốc gia có nguy cơ cao hoặc Chế độ chỉ mở cho Việt Nam (Default-Deny VN Only).

### SLIDE 8: BẢO MẬT NỘI TẠI & PHÂN HỆ ĐỊNH DANH (ZERO-TRUST AUTH)
* Mã hóa mật khẩu chuẩn **BCrypt Cost 12** kèm Transparent Auto-Migration.
* **Chống Brute-Force:** Khóa sau 5 lần sai, chèn độ trễ 800ms, Adaptive CAPTCHA (Cloudflare Turnstile + Math Puzzle).
* **Quản lý Phiên:** Token JWT HMAC-SHA256 kèm cơ chế Blacklist token (JTI Revocation) lưu đồng thời trên RAM và SQLite để chống Replay Attack.

### SLIDE 9: ĐỔI MỚI SÁNG TẠO: DUAL-CHANNEL AUTHENTICATION
* Mô hình xác thực đa kênh độc lập không rò rỉ:
  * **Kênh 1:** Khớp số đối chiếu thị giác (Visual Number Matching) qua Telegram Bot (mô hình tương tự Google Prompt).
  * **Kênh 2:** Thuật toán TOTP Offline (RFC 6238) sinh mã 6 số trên chip điện thoại, không truyền qua mạng Internet.
* *Điểm nhấn khoa học:* Triệt tiêu 100% rủi ro khi bị rò rỉ Telegram Bot API.

### SLIDE 10: TRUNG TÂM GIÁM SÁT ĐIỀU HÀNH AN NINH (SOC DASHBOARD)
* Giao diện phong cách Cyberpunk Dark Mode trực quan.
* Telemetry trực tiếp: Thông lượng QPS, Độ trễ (Latency P95 < 2.4ms), Bản đồ vị trí kẻ tấn công qua tọa độ GeoIP.
* Đẩy sự kiện tức thời qua kết nối WebSocket song công (Full-duplex).

### SLIDE 11: ĐIỀU TRA PHÁP CHỨNG SỐ (THREAT FORENSICS ULTRA)
* Hồ sơ chi tiết từng vụ việc (Incident Dossier): IP, Quốc gia, User-Agent, URI, Mã luật, Anomaly Score.
* Đa chế độ hiển thị Payload: Raw, Decoded, Hex Dump, và Syntax Highlighter.
* Phân loại tấn công tự động và công cụ 1-chạm: Chặn IP hoặc Bỏ qua cảnh báo giả.

### SLIDE 12: QUẢN TRỊ VÒNG ĐỜI LOG & CHỐNG PHÌNH ĐĨA (LOG RETENTION)
* Thách thức: Tệp `audit.log` và SQLite dễ phình to gây tràn đĩa cứng máy chủ sau thời gian dài vận hành.
* Giải pháp kỹ thuật: **Log Retention Daemon** chạy nền:
  * Tự động cắt tỉa an toàn (Safe Tail Truncation) tệp `audit.log` khi vượt ngưỡng 50MB.
  * Tự động xoay vòng và dọn dẹp các bản ghi quá hạn trong SQLite, tối ưu hóa không gian lưu trữ 24/7.

### SLIDE 13: ĐÁNH GIÁ THỰC NGHIỆM TẢI & HIỆU NĂNG (BENCHMARKING)
* Công cụ đo kiểm: Sử dụng `k6` và `wrk` giả lập 10.000 requests đồng thời.
* Kết quả đo lường:
  * Thông lượng tối đa: Đạt $> 2.500$ QPS trên máy ảo cấu hình khiêm tốn (4 Cores, 4GB RAM).
  * Độ trễ gia tăng do WAF thanh tra: Chỉ từ $1.0\text{ms} - 2.4\text{ms}$.
  * Mức độ tiêu thụ RAM của Coraza SPOA ổn định, không xảy ra hiện tượng rò rỉ bộ nhớ (Zero Memory Leak).

### SLIDE 14: BÁO CÁO AN NINH & CHUẨN TUÂN THỦ (ISO 27001 / SOC 2)
* Nhật ký kiểm toán quản trị viên (**Admin Audit Trail**): Ghi nhận toàn bộ hành vi cấu hình, đăng nhập/đăng xuất để đảm bảo tính bất biến và không thể chối bỏ (Non-repudiation).
* Xuất báo cáo an ninh tổng kết (**Executive Security Report**): Định dạng báo cáo PDF/HTML chuyên nghiệp phục vụ kiểm toán an toàn thông tin định kỳ.

### SLIDE 15: HẠN CHẾ & HƯỚNG PHÁT TRIỂN TƯƠNG LAI
* **Hạn chế hiện tại:**
  * Chưa hỗ trợ thanh tra sâu các giao thức mã hóa đặc thù như gRPC hoặc WebSocket Payload.
  * Chưa ứng dụng Học máy (Machine Learning) để phát hiện hành vi bất thường tự động.
* **Hướng phát triển:**
  * Tích hợp mô hình AI Isolation Forest để chấm điểm rủi ro người dùng.
  * Xây dựng cụm High Availability đa vùng (Multi-cluster HAProxy) với Keepalived/VRRP.

### SLIDE 16: KẾT LUẬN & PHIÊN HỎI ĐÁP (Q&A)
* **Tổng kết đóng góp:** Hoàn thành xuất sắc mục tiêu nghiên cứu và phát triển một hệ thống WAF doanh nghiệp toàn diện, mã nguồn mở, chi phí thấp nhưng đạt hiệu quả bảo vệ và độ tin cậy thực tế rất cao.
* Em xin chân thành cảm ơn Quý Thầy/Cô trong Hội đồng đã lắng nghe!
* Kính mời Quý Thầy/Cô đặt câu hỏi và đóng góp ý kiến.
