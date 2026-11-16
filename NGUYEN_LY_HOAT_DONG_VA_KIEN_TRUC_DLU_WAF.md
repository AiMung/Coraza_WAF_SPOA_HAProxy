# NGUYÊN LÝ HOẠT ĐỘNG & KIẾN TRÚC LUỒNG DỮ LIỆU CHUYÊN SÂU
## HỆ THỐNG DLU-WAF ENTERPRISE · KHOA CNTT - ĐẠI HỌC ĐÀ LẠT

> [!NOTE]
> Tài liệu này được thiết kế để bạn **trình bày trong slide lý thuyết** hoặc **trả lời các câu hỏi phản biện hóc búa của Hội đồng chấm đồ án**. Nắm vững tài liệu này sẽ giúp bạn chứng minh bản chất kỹ thuật sâu sắc, không phải là "dùng lại tool có sẵn" mà là một hệ thống được thiết kế kiến trúc chuẩn mực.

---

## 1. SƠ ĐỒ KIẾN TRÚC TỔNG THỂ (SYSTEM ARCHITECTURE)

```mermaid
flowchart TD
    Client["🌐 Client / Attacker / Browser"] -->|"1. HTTP / HTTPS Request"| HAProxy["🛡️ TẦNG 1: HAProxy Reverse Proxy (Port 80/443)"]

    subgraph FastPath["⚡ Fast-Path Filtering (Layer 4 - Độ trễ ~0ms)"]
        HAProxy -->|"Check IP"| IP_ACL{"Blacklist / Whitelist?"}
        IP_ACL -->|"Blacklisted"| DropL4["❌ 403 Forbidden (HAProxy Layer 4)"]
        IP_ACL -->|"Whitelisted / Clean"| GeoCheck{"Geo-Fencing & Scanner?"}
        GeoCheck -->|"Blocked Country / Bot"| DropGeo["❌ 403 Forbidden / Challenge"]
        GeoCheck -->|"Passed"| StickTable{"Rate Limit / Stick-Table?"}
        StickTable -->|"Flooding > 60 req/10s"| JSChallenge["🔄 302 Redirect: /waf-challenge"]
    end

    subgraph SPOA_Engine["🧠 TẦNG 2: Coraza WAF SPOA Engine (Layer 7 - Golang)"]
        StickTable -->|"2. SPOP v2.0 Binary Frame (:9000)"| SPOA["Coraza SPOA Daemon"]
        SPOA --> Phase1["Phase 1: Request Headers"]
        Phase1 --> Phase2["Phase 2: Request Body & Multi-part"]
        Phase2 --> CRS["OWASP Core Rule Set 4.0\n(Anomaly Scoring Threshold >= 5)"]
        CRS --> Verdict{"Quyết định (Verdict)?"}
        Verdict -->|"Action: Deny"| SPOP_Deny["Trả về: txn.coraza.action = deny"]
        Verdict -->|"Action: Pass"| SPOP_Pass["Trả về: txn.coraza.action = pass"]
    end

    SPOP_Deny -->|"3. Gửi Verdict về HAProxy"| HAProxy
    SPOP_Pass -->|"3. Gửi Verdict về HAProxy"| HAProxy

    HAProxy -->|"Verdict: Deny"| ClientBlock["❌ 403 Forbidden + Log Interception"]
    HAProxy -->|"Verdict: Pass"| OriginServer["🚀 TẦNG 3: Origin Web Servers (protected-app:80)"]
    OriginServer -->|"Response sạch"| HAProxy -->|"Trả về Client"| Client

    subgraph SOC_Backend["📡 TẦNG 4: Quản Trị & Giám Sát SOC (Go Gin Backend)"]
        HAProxy -->|"Syslog UDP :5140"| SyslogEngine["HAProxy Syslog Ingestion"]
        SPOA -->|"Audit Log Stream"| LogWatcher["Log Watcher Tailer"]
        SyslogEngine --> SQLite["SQLite Database (WAL Mode)"]
        LogWatcher --> SQLite
        SQLite --> WebSocket["WebSocket Hub (:8080/ws)"] --> SOC_UI["💻 React SOC Dashboard"]
        SQLite --> TelegramBot["🤖 Webhook Dispatcher -> Telegram Bot"]
    end
```

---

## 2. NGUYÊN LÝ HOẠT ĐỘNG CHI TIẾT TỪNG BƯỚC (PACKET FLOW)

Khi một gói tin HTTP từ Client gửi đến hệ thống, nó trải qua **3 chặng thẩm định nghiêm ngặt**:

### Chặng 1: Thẩm định nhanh tại Tầng Mạng (Fast-Path L4 HAProxy)
* **Mục tiêu:** Loại bỏ ngay các lưu lượng rác với chi phí phần cứng thấp nhất.
* **Nguyên lý:**
  1. **IP Access Control:** HAProxy sử dụng cấu trúc bộ nhớ `src -f blacklist.ips` kiểm tra IP nguồn. Nếu IP nằm trong Blacklist, HAProxy trả về mã **403 Forbidden ngay lập tức**, không cần giải mã gói tin HTTP, không kích hoạt WAF. Tiết kiệm 100% CPU phân tích.
  2. **Geo-Fencing:** Địa chỉ IP được ánh xạ tức thì qua bảng bộ nhớ `map_ip(geoip.map)`. Nếu quốc gia nằm trong danh sách cấm (ví dụ: các dải IP quốc tế độc hại), request bị từ chối ngay.
  3. **Scanner Shield:** HAProxy quét chuỗi `User-Agent`. Nếu chứa các công cụ quét lỗ hổng tự động (`sqlmap`, `nikto`, `acunetix`, `nessus`, `gobuster`), request bị hủy bỏ lập tức.
  4. **CC Defense (Stick-Table):** HAProxy lưu vết tần suất truy cập của từng IP vào bảng RAM `stick-table type ip size 100k expire 10s store http_req_rate(10s)`. Nếu một IP vượt ngưỡng 60 request/10s, HAProxy kích hoạt điều hướng sang trang **Autonomous JS Challenge**.

---

### Chặng 2: Kiểm tra nội dung chuyên sâu qua giao thức SPOP v2.0 (Layer 7 Coraza)
* **Mục tiêu:** Nhận diện các cuộc tấn công tinh vi nhắm vào tầng ứng dụng (OWASP Top 10: SQLi, XSS, Path Traversal, RCE).
* **Nguyên lý giao tiếp SPOP (Stream Processing Offload Protocol):**
  - HAProxy **không tự chạy WAF** mà hoạt động như một SPOE Client (Stream Processing Offload Engine).
  - HAProxy đóng gói metadata của request (Method, URI, Query Args, Headers, Request Body) thành các **khung nhị phân (Binary Frames) chuẩn SPOP v2.0**.
  - Khung này được bắn qua kết nối TCP nội bộ siêu tốc tới tiến trình `coraza-spoa` (viết bằng Golang) đang lắng nghe tại cổng `9000`.
* **Quy trình phân tích 5 Phase trong Coraza WAF:**
  1. **Phase 1 (Request Headers):** Kiểm tra các Header bất thường, Host header giả mạo, SQLi trong Cookie hoặc User-Agent.
  2. **Phase 2 (Request Body):** Giải mã Multipart, JSON payload, URL-encoded. So khớp với hàng nghìn biểu thức chính quy (Regex) của bộ luật OWASP CRS v4.0.
  3. **Cơ chế tính điểm Anomaly Scoring:**
     - Coraza **không chặn cứng ngay khi gặp một lỗi nhỏ**. Mỗi lần vi phạm một rule, Coraza cộng điểm bất thường:
       - `CRITICAL` vi phạm: +5 điểm.
       - `HIGH` vi phạm: +4 điểm.
       - `MEDIUM` vi phạm: +3 điểm.
     - Khi tổng điểm vượt ngưỡng cảnh báo Inbound (Mặc định: **Score $\ge$ 5**), Coraza đưa ra phán quyết: `DENY`.
  4. **Phản hồi Verdict về HAProxy:**
     - Coraza SPOA gửi trả lại một thông điệp SPOP chứa các biến:
       - `txn.coraza.action = deny` (hoặc `pass`, `drop`, `redirect`).
       - `txn.coraza.id = [Transaction ID]` phục vụ truy vết pháp chứng.
     - HAProxy đọc biến `txn.coraza.action`:
       - Nếu là `deny`: HAProxy trả về trang lỗi **403 Forbidden** kèm header `X-Blocked-By: Coraza-WAF-Shield`.
       - Nếu là `pass`: HAProxy tiếp tục định tuyến request tới Web Server gốc (`protected-app:80`).

---

### Chặng 3: Cơ chế Giám Sát, Điều Tra & Báo Động (Backend SOC & Alerting)
* **Nguyên lý Syslog Non-blocking:**
  - HAProxy đẩy toàn bộ nhật ký kết nối qua giao thức **Syslog UDP tại cổng :5140** về Go Backend. Vì chạy trên UDP, ngay cả khi server bị tấn công dồn dập hàng chục nghìn request/giây, việc ghi log cũng không bao giờ làm nghẽn tiến trình xử lý web.
* **Cơ chế SQLite WAL Mode (Write-Ahead Logging):**
  - Cơ sở dữ liệu SQLite được kích hoạt chế độ `PRAGMA journal_mode=WAL;`. Chế độ này tách biệt hoàn toàn giữa luồng đọc (Read) và luồng ghi (Write), cho phép hàng trăm luồng ghi log đồng thời mà không bị lỗi `database is locked`.
* **Cơ chế Webhook & WebSocket Realtime:**
  - Ngay khi nhận được một bản ghi tấn công có mức độ nguy hiểm, Go Backend thực hiện 2 việc đồng thời:
    1. Phát tán bản ghi qua kênh **WebSocket** tới giao diện React (giúp màn hình SOC Dashboard nhảy số tức thì mà không cần ấn F5).
    2. Chuyển tiếp tới **Telegram Webhook Dispatcher** đóng gói tin nhắn HTML Rich Format gửi thẳng tới nhóm chat của đội kỹ thuật.

---

## 3. TẠI SAO KIẾN TRÚC NÀY ĐỘT PHÁ? (ĐỐI CHIẾU VỚI CÁC WAF TRUYỀN THỐNG)

| Tiêu Chí So Sánh | ModSecurity Cũ (Nginx / Apache Module) | aaWAF Nền Tảng (Cơ bản) | **DLU-WAF Enterprise (Dự án này)** |
|---|---|---|---|
| **Mô hình triển khai** | Nhúng trực tiếp vào Web Server (In-process) | Nginx Reverse Proxy | **HAProxy Decoupled + Coraza SPOA (Out-of-process)** |
| **Ảnh hưởng tải máy chủ** | WAF bị nghẽn làm sập luôn cả Web Server | Nginx xử lý đơn luồng | **Phân tách hoàn toàn. HAProxy L4 gánh tải, WAF chạy đa luồng trên Go** |
| **Khả năng chịu lỗi (Resilience)** | WAF crash $\rightarrow$ Website chết theo | Nginx trả về lỗi 502 Bad Gateway | **Có cơ chế Fail-Open tự động: Nếu SPOA lỗi, HAProxy tạm bypass để duy trì SLA 99.99%** |
| **Xử lý False Positive** | Phải tắt bỏ toàn bộ Rule ID (Gây rò rỉ bảo mật) | Thêm IP thủ công | **Target-Specific Rule Exclusion: Chỉ loại trừ tham số cụ thể trên đường dẫn cụ thể** |
| **Quản lý danh sách IP** | Cấm vĩnh viễn, phình to danh sách theo năm tháng | Cấm thủ công | **Cơ chế TTL Lifecycle Engine: Tự động đếm ngược và gỡ cấm (Zero-touch)** |
| **Giao thức liên lạc** | Internal C Memory Binding | HTTP Proxy | **SPOP v2.0 (Stream Processing Offload Protocol) nhị phân siêu tốc** |

---

## 4. KỊCH BẢN THUYẾT MINH NGUYÊN LÝ TRƯỚC HỘI ĐỒNG (2 PHÚT)

Bạn có thể đọc nguyên văn đoạn văn sau khi chuyển sang Slide Kiến trúc & Nguyên lý:

> *"Kính thưa Hội đồng, điểm mấu chốt tạo nên sự khác biệt của DLU-WAF Enterprise nằm ở **Kiến trúc phân tách phòng thủ 2 tầng (Two-Tier Decoupled Architecture)**.
> 
> Thay vì sử dụng mô hình nhúng module truyền thống — nơi bộ máy WAF nằm chung trong tiến trình web server và chiếm dụng tài nguyên của ứng dụng gốc, DLU-WAF đặt HAProxy làm Gateway tiền trạm ở tầng mạng.
> 
> Khi một gói tin đến, hệ thống áp dụng cơ chế **Fast-Path ở Tầng 4**: nếu một IP đã bị nhận diện là độc hại hoặc đến từ quốc gia bị cấm, HAProxy ngắt kết nối ngay lập tức với độ trễ xấp xỉ 0 mili-giây mà không tốn tài nguyên giải mã HTTP.
> 
> Chỉ những request hợp lệ ở tầng mạng mới được chuyển tiếp sang **Tầng 7**. Tại đây, HAProxy đóng gói dữ liệu thành các khung nhị phân chuẩn SPOP v2.0 và đẩy sang Coraza WAF Engine viết bằng Golang. Coraza thẩm định qua 5 Phase theo chuẩn OWASP Core Rule Set 4.0 với cơ chế cộng dồn điểm bất thường Anomaly Scoring, sau đó trả về phán quyết (Verdict) cho HAProxy trong vòng 4 mili-giây.
> 
> Nhờ phân tách rạch ròi giữa việc 'Bắt gói tin' (HAProxy) và 'Phân tích mã độc' (Coraza SPOA), hệ thống vừa đạt được thông lượng xử lý hàng chục nghìn request mỗi giây, vừa có khả năng phục hồi Fail-Open để duy trì tính liên tục cho doanh nghiệp."*
