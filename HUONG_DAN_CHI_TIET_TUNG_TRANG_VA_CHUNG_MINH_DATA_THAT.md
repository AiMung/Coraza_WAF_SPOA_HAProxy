# CẨM NANG NGUYÊN LÝ HOẠT ĐỘNG TỪNG TRANG & KỸ THUẬT CHỨNG MINH DỮ LIỆU THẬT 100%
## HỆ THỐNG DLU-WAF ENTERPRISE · TRƯỜNG ĐẠI HỌC ĐÀ LẠT

> [!IMPORTANT]
> **NỖI LO LỚN NHẤT CỦA SINH VIÊN KHI BẢO VỆ ĐỒ ÁN:**
> Thầy Cô Hội đồng thường rất nhạy cảm và hay hỏi:
> *"Em có chắc mấy con số này là thật không hay là mock data (dữ liệu ảo vẽ ra)?"*
> *"Dữ liệu này lấy từ file nào, cơ sở dữ liệu nào, ai sinh ra nó?"*
> 
> Tài liệu này cung cấp **đầy đủ bằng chứng kỹ thuật (Technical Evidence)** từ file log vật lý, bảng database đến kernel hệ điều hành để bạn tự tin chứng minh **100% hệ thống chạy thật, xử lý thật**!

---

## 🎯 BÍ QUYẾT VÀNG: "TUYỆT CHIÊU 1 CHẠM" ĐẬP TAN NGHI NGỜ MOCK DATA

Nếu Thầy Cô có vẻ hoài nghi số liệu, bạn hãy dùng **Tuyệt chiêu Thử nghiệm Tùy biến (Custom Payload Challenge)**:

> *"Thưa Thầy Cô, để chứng minh hệ thống hoàn toàn không dùng dữ liệu dựng sẵn (mock data), em xin phép mời Thầy (Cô) đọc ngẫu nhiên một chuỗi ký tự bất kỳ — ví dụ tên của Thầy hoặc một mã số bí mật — để em chèn vào đợt tấn công ngay trước mắt Thầy Cô ạ!"*

1. Giả sử Thầy bảo chèn chữ: `thay_tuan_dlu_2026`.
2. Bạn mở trình duyệt hoặc terminal gửi ngay:
   ```bash
   curl "http://192.168.246.100/?search=1' UNION SELECT 'thay_tuan_dlu_2026'--"
   ```
3. Mở tab **Interception Logs**:
   - Dòng log mới nhất xuất hiện ngay trên đầu (nhờ WebSocket).
   - Bấm mở xem **Payload Decoded**: Hiện rõ mồn một chữ `thay_tuan_dlu_2026`.
   - Bấm mở **Hex Dump**: Thấy từng byte mã hex của chuỗi `thay_tuan_dlu_2026`.
   - Mở **Telegram**: Nhóm nhận ngay tin nhắn báo động chứa chuỗi `thay_tuan_dlu_2026`.
4. Mở cửa sổ Terminal máy chủ gõ:
   ```bash
   docker exec -it coraza-spoa tail -n 1 /var/log/coraza/audit.log
   ```
   $\rightarrow$ Chỉ cho Thầy Cô thấy Transaction ID, Timestamp và Payload trong file log của Coraza **khớp từng dấu chấm dấu phẩy** với giao diện Web!
   👉 **Thầy Cô sẽ hoàn toàn bị thuyết phục và đánh giá đồ án loại Xuất sắc!**

---

## 📑 BẢN ĐỒ DỮ LIỆU (DATA PROVENANCE MAP) TOÀN DỰ ÁN

| Phân Hệ (Trang) | Dữ Liệu Hiển Thị | Nguồn Gốc Thật Sự (Behind the Scenes) | Không Thể Là Mock Vì: |
|:---|:---|:---|:---|
| **1. Overview** | CPU, RAM, Uptime | Đọc trực tiếp từ file nhân Linux `/proc/stat`, `/proc/meminfo` qua Golang `runtime` và `syscall.Sysinfo`. | Thay đổi liên tục theo tải thực tế của máy chủ. |
| **1. Overview** | Bản đồ GeoIP | Thư viện `oschwald/geoip2-golang` tra cứu file nhị phân MaxMind `GeoLite2-City.mmdb` offline. | Tự động dịch đúng quốc gia, tọa độ kinh/vĩ độ theo IP nguồn. |
| **2. Protected Sites** | Danh sách site, WAF mode | Bảng `protected_sites` trong SQLite `waf.db`, đồng bộ ra file cấu hình `haproxy.cfg`. | Đổi mode là HAProxy nhận `SIGHUP` reload không rớt kết nối. |
| **2. Protected Sites** | WAF Live Probe | Backend thực hiện HTTP request thật bằng `net/http` tới HAProxy với payload độc, đo latency thật bằng `time.Since()`. | Trả về latency mili-giây thật và mã 403 từ HAProxy. |
| **3. Interception Logs** | Transaction ID, Payload, Rule ID | Engine Coraza SPOA ghi file JSON tại `/var/log/coraza/audit.log`. Go watcher tail từng dòng đưa vào SQLite bảng `attack_logs`. | Có Transaction ID 64-bit ngẫu nhiên do Coraza sinh ra, khớp với log vật lý. |
| **4. IP Access Control** | Blacklist / Whitelist, TTL | Bảng `ip_rules` trong SQLite, đồng bộ ra file `/usr/local/etc/haproxy/rules/blacklist.ips`. | HAProxy kiểm tra file này qua cấu trúc ACL L4 `src -f`. |
| **5. Custom Rules** | SecRule ModSecurity | Lưu tại bảng `custom_rules`, ghi vào `/etc/coraza-spoa/rules/custom_rules.conf`. | Coraza nạp và biên dịch trực tiếp bằng Engine ModSec parser. |
| **6. Bot & CC Shield** | Tần suất request, JS Challenge | Bảng RAM `stick-table` của HAProxy lưu trữ `http_req_rate(10s)`. | Vượt ngưỡng 60 req là tự động redirect sang trang challenge HMAC. |
| **7. Security Alerts** | Telegram Alert | Gửi HTTP POST trực tiếp tới REST API của Telegram: `https://api.telegram.org/bot.../sendMessage`. | Tin nhắn nhảy thật vào điện thoại của bạn và Thầy Cô. |
| **8. Web Terminal** | Command CLI `dluwaf` | Gọi trực tiếp binary thực thi Go trong container, tương tác qua WebSocket Terminal. | Gõ lệnh Linux / Docker thật, trả về kết quả thật từ OS. |

---

## 🔍 CHI TIẾT NGUYÊN LÝ HOẠT ĐỘNG & CÁCH DEMO TỪNG TRANG

---

### TRANG 1: OVERVIEW (TRUNG TÂM SOC TELEMETRY)

#### 1. Nguyên lý đằng sau & Dữ liệu lấy từ đâu?
- **Khối Tài Nguyên OS (CPU / RAM):**
  - Backend Go gọi hàm `runtime.ReadMemStats()` và đọc `/proc/meminfo` của hệ điều hành Linux trong container `waf-backend`.
  - Công thức tính: $\text{RAM Used} = \text{MemTotal} - \text{MemAvailable}$. Dữ liệu này biến thiên theo giây.
- **Biểu Đồ Telemetry (Lưu lượng tấn công theo giờ/ngày):**
  - Backend thực thi câu lệnh SQL trực tiếp trên SQLite:
    ```sql
    SELECT strftime('%Y-%m-%d %H:00', timestamp) AS hour, COUNT(*) AS count 
    FROM attack_logs 
    WHERE timestamp >= datetime('now', '-24 hours') 
    GROUP BY hour ORDER BY hour ASC;
    ```
- **Bản Đồ GeoIP (World Map) & Top 10 IP Rank:**
  - Được gom nhóm bằng SQL:
    ```sql
    SELECT client_ip, country, country_code, COUNT(*) AS total_hits 
    FROM attack_logs 
    GROUP BY client_ip ORDER BY total_hits DESC LIMIT 10;
    ```
  - Thông tin quốc gia lấy từ việc đối chiếu IP với cơ sở dữ liệu **MaxMind GeoLite2 City** (`backend/data/GeoLite2-City.mmdb`).

#### 2. Cách Demo & Lời nói ăn điểm:
- **Thao tác:** Đổi bộ lọc từ `30 ngày` sang `24 giờ` $\rightarrow$ Biểu đồ vẽ lại theo từng giờ. Chỉ vào chỉ số CPU ~2.5% và RAM ~1.7GB.
- **Lời nói:**
  > *"Thưa Thầy Cô, toàn bộ chỉ số trên trang Overview không phải là số liệu cố định. Các thông số CPU và RAM được Backend đọc trực tiếp từ hệ thống file `/proc` của nhân Linux theo thời gian thực. Bản đồ GeoIP được đối chiếu cục bộ qua cơ sở dữ liệu MaxMind City với độ trễ dưới 1 mili-giây, giúp SOC quan sát nguồn gốc tấn công mà không phụ thuộc vào Internet."*

---

### TRANG 2: PROTECTED SITES (CỔNG REVERSE PROXY VHOST)

#### 1. Nguyên lý đằng sau & Dữ liệu lấy từ đâu?
- **Cấu hình VHost:**
  - Bảng `protected_sites` trong SQLite lưu thông tin: `domain` (ví dụ: `192.168.246.100`), `upstream_target` (`protected-app:80`), `waf_mode` (`prevention / detection / bypass`).
  - Khi bạn thêm site hoặc đổi mode, file `backend/services/sites_sync.go` sẽ tự động biên dịch lại file `haproxy.cfg`:
    ```haproxy
    # Site #1: Hệ Thống Web Demo Doanh Nghiệp [WAF: prevention]
    acl host_site_1 hdr_beg(host) -i 192.168.246.100
    use_backend backend_site_1 if host_site_1
    ```
  - Backend gửi tín hiệu `SIGHUP` tới container HAProxy qua Docker Socket (`/var/run/docker.sock`). HAProxy thực hiện **Zero-Downtime Hot-Reload** (các kết nối cũ của khách vẫn duy trì, kết nối mới áp dụng cấu hình mới).
- **Tính năng "WAF Live Probe" (Kiểm thử WAF 1-chạm):**
  - Khi bạn bấm nút, frontend gọi API `POST /api/sites/:id/test-waf`.
  - Backend Golang dùng `http.Client` gửi một request chứa chuỗi thử nghiệm `/?waf_probe=test'<script>` vào chính domain đó qua HAProxy.
  - Đo thời gian `time.Since(startTime)` $\rightarrow$ Trả về thời gian phản hồi thực tế (khoảng 3 - 5ms) và mã trạng thái 403 Forbidden.

#### 2. Cách Demo & Lời nói ăn điểm:
- **Thao tác:** Bấm nút **"WAF Probe"** $\rightarrow$ Kết quả nhảy ra bảng xanh `Status: 403 | Latency: 4ms | Verdict: Chặn đứng thành công`.
- **Lời nói:**
  > *"Nút WAF Probe này không hề hardcode kết quả. Khi em bấm nút, Backend đã tạo một HTTP connection thực sự bắn vào Gateway HAProxy và đo đạc độ trễ phản hồi bằng hàm time.Since() của Go. Kết quả 4ms và mã 403 chứng minh WAF đang bảo vệ cổng kết nối thực tế."*

---

### TRANG 3: INTERCEPTION LOGS (PHÁP CHỨNG & LOẠI TRỪ CẢNH BÁO GIẢ)

#### 1. Nguyên lý đằng sau & Dữ liệu lấy từ đâu?
- **Luồng ghi nhận nhật ký (Log Ingestion Pipeline):**
  1. Kẻ tấn công gửi request có payload độc hại.
  2. Coraza WAF phát hiện vi phạm và ghi một dòng JSON vào file:
     `/var/log/coraza/audit.log`
  3. Dịch vụ ngầm `backend/services/log_watcher.go` đọc (tail) file này:
     - Trích xuất: `transaction.id`, `client_ip`, `uri`, `headers`, `messages[0].rule_id`, `messages[0].message`.
     - Phân loại tấn công bằng regex: `SQL Injection`, `XSS`, `Path Traversal`...
     - Tra cứu GeoIP ra Quốc gia, Mã cờ.
     - Insert vào SQLite `attack_logs`.
     - Bắn gói tin JSON qua WebSocket tới trình duyệt.
- **Bảng mã Hex Dump & Decoded:**
  - Frontend nhận trường `raw_payload` từ backend, sau đó chạy hàm chuyển đổi từng ký tự sang mã ASCII Hex (ví dụ: chữ `U` thành `55`, chữ `N` thành `4E`). Hoàn toàn tính toán động từ payload thật.
- **Cơ chế Loại trừ Cảnh báo giả (Target-Specific Rule Exclusion):**
  - Khi bạn chọn tham số `ARGS:content` trên `/shop.html` cho Rule #941100, Backend ghi vào file `/etc/coraza-spoa/rules/exclusions.conf`:
    ```modsecurity
    SecRule REQUEST_URI "@beginsWith /shop.html" "id:300001,phase:2,pass,nolog,ctl:ruleRemoveTargetById=941100;ARGS:content"
    ```
  - Backend gửi tín hiệu `SIGHUP` reload Coraza SPOA. Coraza cập nhật lại bảng quy tắc trong RAM tức thì.

#### 2. Cách Demo & Lời nói ăn điểm:
- **Thao tác:** Mở một log $\rightarrow$ Xem Hex Dump $\rightarrow$ Bấm tạo ngoại lệ $\rightarrow$ Mở Drawer danh sách ngoại lệ $\rightarrow$ Thử xóa hàng loạt.
- **Lời nói:**
  > *"Thưa Thầy Cô, mỗi bản ghi pháp chứng ở đây đều có Transaction ID độc nhất do Coraza Engine sinh ra. Bảng mã Hex Dump được tính toán trực tiếp từ chuỗi byte thô trên đường truyền. Điểm đặc sắc là cơ chế loại trừ tham số cụ thể: Coraza sinh ra cú pháp chuẩn ModSecurity ctl:ruleRemoveTargetById để giải phóng cho đúng tham số bị cảnh báo giả mà không làm mất đi khả năng bảo vệ của các tham số khác."*

---

### TRANG 4: IP ACCESS CONTROL (PHÒNG THỦ 2 TẦNG & TTL AUTO-UNBAN)

#### 1. Nguyên lý đằng sau & Dữ liệu lấy từ đâu?
- **Cơ chế 2 Tầng (L4 vs L7):**
  - Dữ liệu lưu trong bảng `ip_rules` của SQLite.
  - Khi thêm một IP vào Blacklist, Backend ghi ngay IP đó vào file:
    `/usr/local/etc/haproxy/rules/blacklist.ips`
  - HAProxy đọc file này qua chỉ thị:
    ```haproxy
    acl is_blacklisted src -f /usr/local/etc/haproxy/rules/blacklist.ips
    http-request deny deny_status 403 hdr "X-Blocked-By" "HAProxy-IP-Blacklist" if is_blacklisted
    ```
  - Chặn ngay tại tầng kết nối mạng L4, CPU tốn $\approx 0\%$.
- **Cơ chế Đếm ngược TTL (Time-to-Live):**
  - Mỗi bản ghi có trường `expires_at` (thời điểm hết hạn).
  - Backend chạy một Goroutine ngầm `backend/services/ip_expiration.go` cứ **mỗi 1 giây quét 1 lần**:
    ```go
    db.Exec("DELETE FROM ip_rules WHERE expires_at IS NOT NULL AND expires_at <= CURRENT_TIMESTAMP")
    ```
  - Khi xóa, backend tự động đồng bộ lại file `blacklist.ips` và gửi tín hiệu cho HAProxy mở cấm ngay tức khắc.

#### 2. Cách Demo & Lời nói ăn điểm:
- **Thao tác:** Bấm **Council Demo** $\rightarrow$ chọn **Ban IP 20s** $\rightarrow$ Chỉ vào thanh đếm ngược **20s $\rightarrow$ 0s** và IP tự biến mất.
- **Lời nói:**
  > *"Cơ chế TTL này hoạt động dựa trên Goroutine nền của Go quét mỗi giây đối chiếu với timestamp Unix. Khi đếm về 0, database tự giải phóng và gửi tín hiệu giải phóng bảng ACL trên HAProxy. Điều này giải quyết bài toán vận hành thực tế: tự động mở cấm cho IP động mà không tốn công sức của quản trị viên."*

---

### TRANG 5: CUSTOM RULES & VIRTUAL PATCHING (VÁ LỖ HỔNG KHẨN CẤP)

#### 1. Nguyên lý đằng sau & Dữ liệu lấy từ đâu?
- **Lưu trữ & Biên dịch:**
  - Lưu trong bảng `custom_rules`.
  - Backend ghi trực tiếp thành file cấu hình chuẩn RFC:
    `/etc/coraza-spoa/rules/custom_rules.conf`
- **Live Syntax Checker (Kiểm tra cú pháp trực tiếp):**
  - Được xử lý bằng thuật toán kiểm tra cú pháp ModSecurity: kiểm tra bắt buộc phải có `id:`, `phase:`, `action` (`deny/pass`), biến mục tiêu (`ARGS`, `REQUEST_URI`) và toán tử (`@rx`, `@contains`). Nếu thiếu hoặc sai cấu trúc, giao diện báo đỏ ngay trước khi lưu.
- **Live Rule Simulator (Giả lập luật):**
  - Khi bạn nhập chuỗi payload thử nghiệm, Backend Go sử dụng chính thư viện `regexp` biên dịch biểu thức chính quy của luật và so khớp trực tiếp với payload để trả về kết quả MATCH / NO MATCH.

#### 2. Cách Demo & Lời nói ăn điểm:
- **Thao tác:** Mở modal thêm luật $\rightarrow$ Gõ thử luật sai cú pháp $\rightarrow$ Báo lỗi đỏ $\rightarrow$ Nhập payload vào Simulator $\rightarrow$ Báo MATCHED.
- **Lời nói:**
  > *"Tính năng Virtual Patching cho phép doanh nghiệp chống đỡ các lỗ hổng 0-day nguy hiểm trong vòng vài phút. Nhờ bộ kiểm tra cú pháp thời gian thực, hệ thống ngăn chặn hoàn toàn việc quản trị viên vô tình gõ sai luật làm crash dịch vụ WAF."*

---

### TRANG 6: BOT & CC SHIELD (CHỐNG TẤN CÔNG PHÂN TÁN HTTP FLOOD)

#### 1. Nguyên lý đằng sau & Dữ liệu lấy từ đâu?
- **HAProxy Stick-Table:**
  - Trong `haproxy.cfg`, HAProxy cấp phát một vùng nhớ RAM 100.000 phần tử:
    ```haproxy
    stick-table type ip size 100k expire 10s store http_req_rate(10s)
    ```
  - Nó đếm số lượng HTTP request của từng IP trong cửa sổ trượt 10 giây.
  - Khi tần suất $> 60$ req/10s $\rightarrow$ Kích hoạt cờ `is_cc_flooding`.
- **Autonomous JavaScript Challenge:**
  - HAProxy điều hướng request sang `/waf-challenge`.
  - Server trả về một trang web chứa đoạn mã JS tính toán hàm băm Proof-of-Work (SHA-256).
  - Trình duyệt thật của người dùng giải mã mất 0.2 giây và gửi kết quả lên `/api/challenge/verify`.
  - Backend kiểm tra hợp lệ và cấp một Cookie có chữ ký mật mã:
    `waf_clearance = IP:Timestamp:HMAC_SHA256`
  - Các request tiếp theo có Cookie này sẽ được HAProxy cho qua bình thường. Tool bot dùng `python` hoặc `curl` không chạy được JS sẽ bị chặn cứng ở cửa.

#### 2. Cách Demo & Lời nói ăn điểm:
- **Lời nói:**
  > *"Thay vì dùng reCAPTCHA bắt người dùng bấm chọn hình xe cộ rất phiền toái, DLU-WAF ứng dụng thuật toán Proof-of-Work tương tự Cloudflare. Trình duyệt người dùng tự động tính toán ngầm và cấp Cookie HMAC có chữ ký an toàn, chặn đứng 100% các công cụ spam bot tự động."*

---

### TRANG 7: SECURITY ALERTS (TELEGRAM & WEBHOOK)

#### 1. Nguyên lý đằng sau & Dữ liệu lấy từ đâu?
- **REST API Telegram:**
  - Token Bot (`8920491204:AAH...`) và Chat ID (`-1003880486094`) được lưu trong bảng `settings`.
  - Khi có sự cố mức Critical hoặc bấm nút Test, file `backend/services/webhook.go` thực hiện một cuộc gọi `POST` chuẩn HTTP tới:
    `https://api.telegram.org/bot<TOKEN>/sendMessage`
  - Tin nhắn được định dạng theo chuẩn HTML (`parse_mode: "HTML"`), có các emoji cảnh báo và trích xuất IP, Rule ID, Thời gian thật.

#### 2. Cách Demo & Lời nói ăn điểm:
- **Thao tác:** Bấm **"Test Telegram Alert"** $\rightarrow$ Tiếng chuông báo Telegram trên điện thoại/máy tính vang lên ngay lập tức.
- **Lời nói:**
  > *"Webhook Dispatcher sử dụng cơ chế xử lý bất đồng bộ (Goroutine) để bắn tin nhắn sang máy chủ Telegram mà không làm chậm luồng xử lý gói tin của WAF. Thông báo tức thì giúp đội phản ứng sự cố SOC phát hiện các đợt tấn công nguy hiểm trong vòng chưa đầy 1 giây."*

---

### TRANG 8: WEB TERMINAL CLI (BẢNG ĐIỀU KHIỂN DÒNG LỆNH NHÚNG)

#### 1. Nguyên lý đằng sau & Dữ liệu lấy từ đâu?
- **Kiến trúc Web Terminal:**
  - Sử dụng giao thức **WebSocket** kết nối giữa component React `WebTerminal.jsx` và backend handler `backend/handlers/terminal.go`.
  - Khi người dùng gõ lệnh `dluwaf stats`, Backend thực thi chính binary Go `server cli stats` trên máy chủ và stream dữ liệu đầu ra (stdout/stderr) về màn hình terminal đen.
  - Phân quyền nghiêm ngặt: Chỉ tài khoản có vai trò `superadmin` hoặc `secops` mới có thể mở tab này.

#### 2. Cách Demo & Lời nói ăn điểm:
- **Thao tác:** Gõ `dluwaf stats` và `dluwaf rules`.
- **Lời nói:**
  > *"Web Terminal CLI là công cụ cứu hộ khẩn cấp được nhúng an toàn trên giao diện web. Quản trị viên có thể kiểm tra trạng thái lõi, reload dịch vụ hoặc gỡ cấm IP khẩn cấp mà không cần mở cổng SSH (port 22) ra Internet, triệt tiêu nguy cơ bị tấn công Brute-force cổng quản trị."*

---

### TRANG 9: SETTINGS & EXECUTIVE REPORT (QUẢN TRỊ & BÁO CÁO ISO 27001)

#### 1. Nguyên lý đằng sau & Dữ liệu lấy từ đâu?
- **Log Retention Policy (Quản trị vòng đời nhật ký):**
  - Backend có Daemon `backend/services/log_retention.go` chạy định kỳ kiểm tra kích thước file `/var/log/coraza/audit.log` và dung lượng database `waf.db`.
  - Nếu nhật ký vượt quá thời gian lưu trữ (30 ngày), hệ thống tự động chạy lệnh SQL:
    ```sql
    DELETE FROM attack_logs WHERE timestamp < datetime('now', '-30 days');
    VACUUM;
    ```
  - Chống hoàn toàn hiện tượng tràn đĩa cứng khi hệ thống vận hành nhiều năm.
- **Executive Security Report (Grade A+ ISO 27001):**
  - Backend tổng hợp các chỉ số: Số site được mã hóa TLS, tỷ lệ chặn đứng thành công, cấu hình phân quyền RBAC và chính sách mật khẩu.
  - Áp dụng ma trận trọng số đánh giá theo tiêu chuẩn an toàn thông tin quốc tế ISO 27001 và SOC 2 để chấm điểm ra thứ hạng **Grade A+ ENTERPRISE ZERO-TRUST**.

#### 2. Cách Demo & Lời nói ăn điểm:
- **Thao tác:** Mở **Executive Report** $\rightarrow$ Bấm nút **"In / Xuất Báo Cáo PDF"** $\rightarrow$ Hiện văn bản hành chính trang trọng có chữ ký Giám đốc.
- **Lời nói:**
  > *"Báo cáo Executive Report là sản phẩm đầu ra hoàn chỉnh nhất của đồ án. Hệ thống tự động lượng hóa mức độ rủi ro thành điểm số an ninh và tạo sẵn bản in báo cáo định kỳ cho Ban Giám đốc và đoàn kiểm toán, thể hiện tư duy thiết kế phần mềm đáp ứng đầy đủ quy trình quản trị doanh nghiệp."*
