# CẨM NANG DIỄN TẬP & QUAY VIDEO DEMO CHI TIẾT TỪNG TAB
## HỆ THỐNG DLU-WAF ENTERPRISE · TRƯỜNG ĐẠI HỌC ĐÀ LẠT

> [!IMPORTANT]
> **Chuẩn bị trước khi quay / diễn tập:**
> 1. Mở sẵn 1 tab Dashboard WAF: `http://192.168.246.100:8080` (nhấn **F11** để vào chế độ Toàn màn hình).
> 2. Mở sẵn ứng dụng **Telegram** hiển thị nhóm `CORAZA WAF SPOA`.
> 3. Mở sẵn 1 tab web mục tiêu demo (ví dụ: `http://192.168.246.100/`).

---

## 📑 MỤC LỤC DANH SÁCH CÁC TAB DEMO

| STT | Tên Phân Hệ (Tab) | Trọng Tâm Kỹ Thuật Trình Diễn | Thời Lượng |
|:---:|:---|:---|:---:|
| 1 | **Overview (Tổng Quan SOC)** | Telemetry thời gian thực, Bản đồ GeoIP, Tài nguyên OS | 45s |
| 2 | **Protected Sites (Cổng Website)** | Reverse Proxy Gateway, WAF 3 chế độ, WAF Live Probe 1-chạm | 60s |
| 3 | **Interception Logs (Pháp Chứng)** | Deep Forensics (Hex/Decoded), Attacker Dossier, Suppress False Positive | 90s |
| 4 | **IP Access Control (Kiểm Soát IP)** | Phòng thủ 2 tầng L4/L7, Đếm ngược TTL Auto-Unban, CIDR Subnet | 45s |
| 5 | **Custom Rules (Tùy Biến Luật)** | Virtual Patching SecRule RFC, Wizard vs Raw, Live Simulator | 60s |
| 6 | **Bot & CC Shield (Chống Bot/DDoS)** | Browser Challenge không CAPTCHA, Rate Limiting ngưỡng hẹp | 45s |
| 7 | **Security Alerts (Telegram & Webhook)** | Thông báo tức thì Telegram Bot, Auto-Detect Chat ID | 30s |
| 8 | **Web Terminal CLI (Console Nhúng)** | Bộ lệnh `dluwaf` chuyên dụng, Quản trị không cần SSH | 45s |
| 9 | **Settings & Governance (Quản Trị)** | RBAC, 2FA TOTP RFC 6238, Vòng đời Log Retention, Backup JSON | 45s |
| ⭐ | **Executive Report (Báo Cáo An Ninh)** | Báo cáo kiểm toán Grade A+ ISO 27001 / SOC 2, Xuất PDF | 30s |

---

## CHI TIẾT KỊCH BẢN THAO TÁC TỪNG TAB

---

### TAB 1: OVERVIEW (TRUNG TÂM ĐIỀU HÀNH AN NINH SOC)

* **Mục tiêu:** Chứng minh hệ thống giám sát lưu lượng tập trung, tải CPU/RAM siêu thấp trên nền tảng Alpine Linux và bản đồ hóa mối đe dọa toàn cầu.
* **Các bước thao tác:**
  1. Mở trang **Overview**. Rê chuột qua 4 thẻ chỉ số trên cùng:
     - **Tổng lượt chặn (Total Blocked Requests)**.
     - **Website đang bảo vệ (Protected Domains)**.
     - **Quy tắc IP kích hoạt (Active IP Rules)**.
     - **Tài nguyên hệ thống (CPU / RAM)**: Chỉ ra CPU chỉ ~2.5%, RAM chỉ ~1.7GB nhờ kiến trúc biên dịch mã nguồn Go tối ưu.
  2. Cuộn chuột xuống biểu đồ **Telemetry Charts**:
     - Đổi bộ lọc từ `30 ngày` sang `24 giờ` hoặc `7 ngày` để thấy biểu đồ đường phản ánh tức thì.
  3. Rê chuột lên **Bản đồ tấn công thế giới (World Map)**:
     - Trỏ vào các quốc gia có chấm đỏ (Mỹ, Việt Nam, Trung Quốc) để hiển thị Popup số lượt request độc hại.
  4. Bật biểu tượng **Live Stream** ở thanh Header (đèn xanh nhấp nháy): Chứng minh kết nối WebSocket hai chiều cập nhật log 0-latency.
* **Câu nói chốt hạ:**
  > *"Hệ thống sử dụng hạ tầng thu thập log bất đồng bộ, nạp dữ liệu GeoIP cục bộ từ cơ sở dữ liệu MaxMind City với độ trễ dưới 1 mili-giây, giúp điều hành SOC nắm bắt bức tranh toàn cảnh mà không gây tải cho máy chủ."*

---

### TAB 2: PROTECTED SITES (ĐIỀU PHỐI CỔNG REVERSE PROXY)

* **Mục tiêu:** Minh họa kiến trúc Reverse Proxy Gateway độc lập: 1 WAF bảo vệ đồng thời nhiều website với 3 trạng thái phòng vệ khác nhau.
* **Các bước thao tác:**
  1. Vào menu **Protected Sites**. Giới thiệu danh sách các website đang đứng sau WAF.
  2. Bấm vào nút chuyển đổi trạng thái WAF của một site:
     - **Prevention (Chặn đứng):** Trả về HTTP 403 Forbidden khi phát hiện tấn công.
     - **Detection (Giám sát ngầm):** Cho request đi qua nhưng vẫn ghi log và bắn cảnh báo về SOC.
     - **Bypass (Bỏ qua tạm thời):** Cho phép bảo trì website mà không cần gỡ WAF.
  3. Bấm vào nút **"Kiểm Thử WAF Trực Tiếp" (WAF Probe)** trên thẻ website:
     - Một modal hiện ra tự động bắn payload kiểm thử an toàn vào website.
     - Kết quả trả về ngay: *Trạng thái 403 Forbidden, Độ trễ 4ms, Đánh giá: Chặn đứng thành công*.
  4. Mở nút **Quản lý SSL/TLS**: Chỉ ra khả năng gỡ tải mã hóa (TLS Termination) tại HAProxy trước khi chuyển traffic sạch về backend.
* **Câu nói chốt hạ:**
  > *"Thay vì cài đặt module WAF trực tiếp lên từng web server gây xung đột môi trường, DLU-WAF đóng vai trò Gateway tiền trạm. Cơ chế Tri-State cho phép linh hoạt diễn tập giám sát trước khi áp dụng chính sách chặn thực tế."*

---

### TAB 3: INTERCEPTION LOGS (NHẬT KÝ PHÁP CHỨNG & TRIỆT TIÊU FALSE POSITIVE)
*(Đây là phân hệ cốt lõi và quan trọng nhất của buổi báo cáo!)*

* **Mục tiêu:** Thể hiện năng lực điều tra chuyên sâu (Forensics), hỗ trợ trích xuất Payload đa định dạng và giải quyết triệt để vấn đề cảnh báo giả (False Positive) bằng công nghệ loại trừ tham số.
* **Các bước thao tác:**
  1. Vào menu **Interception Logs**. Chỉ ra thanh bộ lọc chuyên sâu (Lọc theo Loại tấn công, IP, Method HTTP, Severity Critical/High/Medium, Khoảng ngày).
  2. Bấm chọn **1 bản ghi tấn công SQLi hoặc XSS** để mở hộp thoại **Deep Forensic Inspector**:
     - Tab **Overview**: Hiển thị Transaction ID, Client IP, Quốc gia, Rule ID CRS kích hoạt, Target Path.
     - Rê chuột vào phần **Payload**: Bấm chuyển đổi giữa 4 chế độ xem:
       - **Decoded:** Hiển thị mã độc đã giải mã dễ đọc.
       - **Raw:** Payload nguyên bản trên đường truyền mạng.
       - **Hex Dump:** Bảng mã Hex phục vụ điều tra chuyên sâu của chuyên gia an ninh mạng.
       - **Base64:** Định dạng đóng gói.
  3. Bấm nút **"Xem Hồ Sơ Kẻ Tấn Công" (Attacker Dossier)**:
     - Hiển thị toàn bộ lịch sử vi phạm của IP này: Số lần vi phạm, các mục tiêu nhắm tới, vector tấn công ưa thích, thời điểm phát hiện đầu tiên và gần nhất.
  4. **KỊCH BẢN ĐỈNH CAO - LOẠI TRỪ CẢNH BÁO GIẢ (FALSE POSITIVE):**
     - Bấm nút **"Tạo Ngoại Lệ (Rule Exclusion)"**.
     - Chọn chế độ: **Theo Tham Số Cụ Thể (Target-Specific)**.
     - Chọn tham số: `ARGS:content` trên đường dẫn `/shop.html`.
     - Nhấn **"Kích Hoạt Ngoại Lệ"**: Hệ thống thông báo *Đã nạp quy tắc loại trừ và Hot-Reload Coraza tức thì*.
     - Mở Drawer **"Danh Sách Ngoại Lệ Đang Hoạt Động"**: Hiển thị bảng các Rule đang được bỏ qua. Thử chọn checkbox để trình diễn tính năng **Xóa hàng loạt ngoại lệ (Bulk Delete)** vừa mới phát triển.
* **Câu nói chốt hạ:**
  > *"Điểm vượt trội của DLU-WAF so với các giải pháp mã nguồn mở thông thường là khả năng tinh chỉnh luật sâu đến từng tham số (Target-Specific Exclusion) qua cú pháp SecRule ctl:ruleRemoveTargetById, triệt tiêu 100% cảnh báo giả cho nghiệp vụ người dùng mà không bao giờ phải vô hiệu hóa toàn bộ Rule CRS."*

---

### TAB 4: IP ACCESS CONTROL (PHÒNG THỦ 2 TẦNG & TỰ ĐỘNG GỠ CẤM TTL)

* **Mục tiêu:** Trình diễn năng lực ngăn chặn tại tầng 4 (L4 HAProxy Network Layer) giúp máy chủ không tốn CPU phân tích L7 cho các IP đã xác định là độc hại.
* **Các bước thao tác:**
  1. Vào menu **IP Access Control**. Giới thiệu 2 bảng: **Blacklist (Chặn)** và **Whitelist (Cho phép ưu tiên)**.
  2. Bấm nút **"Khai Báo Quy Tắc Kiểm Soát IP"**:
     - Nhập IP: `192.168.246.222`.
     - Loại: `Blacklist`.
     - Thời gian hiệu lực: Chọn **Thời lượng ngắn (15 phút hoặc Tùy chỉnh)**.
     - Nhập lý do: `Phát hiện Brute-force mật khẩu`. Bấm **Áp Dụng Quy Tắc**.
  3. **DEMO ĐẾM NGƯỢC THỜI GIAN THẬT (TTL COUNTDOWN):**
     - Mở nút **Council Demo** trên Header $\rightarrow$ Bấm kịch bản **"Ban IP 20s"** $\rightarrow$ Bấm **Kích hoạt cấm IP**.
     - Quay lại bảng IP: Chỉ cho Hội đồng thấy thanh trạng thái đếm ngược trực quan: **20s $\rightarrow$ 19s $\rightarrow$ 18s...**
     - Khi hết 20 giây: Quy tắc tự động biến mất và địa chỉ IP được giải phóng hoàn toàn trên bảng ACL của HAProxy mà không cần con người can thiệp.
* **Câu nói chốt hạ:**
  > *"Kiến trúc phòng vệ 2 tầng cho phép chặn IP tại HAProxy với chi phí CPU gần như bằng 0. Điểm đặc sắc là cơ chế TTL Auto-unban, ngăn ngừa hiện tượng phình to danh sách Blacklist và tránh việc cấm nhầm IP động của người dùng hợp lệ."*

---

### TAB 5: CUSTOM RULES & VIRTUAL PATCHING (VÁ LỖ HỔNG KHẨN CẤP)

* **Mục tiêu:** Thể hiện khả năng viết luật an ninh mới (Virtual Patching) để chặn ngay các lỗ hổng 0-day (như Log4j, Spring4Shell) khi ứng dụng gốc chưa kịp sửa code.
* **Các bước thao tác:**
  1. Vào menu **Custom Rules**.
  2. Giới thiệu 2 chế độ viết luật:
     - **Trợ Lý Trực Quan (Rule Wizard):** Giúp nhân viên SecOps chọn biến (`ARGS`, `REQUEST_URI`), toán tử (`@rx`, `@contains`) và hành động (`DENY 403`, `LOG`) mà không cần thuộc lòng cú pháp.
     - **Chế Độ Chuyên Gia (Raw SecRule ModSecurity):** Cho phép dán trực tiếp luật chuẩn RFC.
  3. Trình diễn **Live Syntax Checker**: Gõ thử 1 luật bị sai cú pháp để thấy hệ thống bắt lỗi cú pháp đỏ ngay lập tức, ngăn ngừa việc nạp luật lỗi làm dừng dịch vụ WAF.
  4. Trình diễn **Live Rule Simulator**:
     - Nhập Payload thử nghiệm vào ô Simulator: `payload: <script>alert(1)</script>`.
     - Nhấn nút **"Kiểm Thử Luật Nhanh"**: Hệ thống giả lập phân tích và báo kết quả *MATCHED: Rule kích hoạt thành công*.
* **Câu nói chốt hạ:**
  > *"Hệ thống cho phép vá lỗ hổng ảo (Virtual Patching) trong vòng dưới 30 giây ngay khi có thông tin CVE mới, được bảo vệ bằng bộ kiểm tra cú pháp nghiêm ngặt trước khi đồng bộ Zero-Downtime vào Engine Coraza."*

---

### TAB 6: BOT & CC SHIELD (PHÒNG THỦ BOT & TẤN CÔNG TỪ CHỐI DỊCH VỤ HTTP FLOOD)

* **Mục tiêu:** Chứng minh khả năng ngăn chặn Crawlers/Spam Bot bằng phương pháp xác thực không gây phiền (Non-intrusive Browser Verification).
* **Các bước thao tác:**
  1. Vào menu **Bot & CC Shield**.
  2. Giới thiệu cơ chế **Autonomous JavaScript Challenge**:
     - Giải thích: Khi nghi ngờ Bot, hệ thống gửi một thuật toán Proof-of-Work nhỏ về trình duyệt. Trình duyệt thật của con người sẽ tự giải mã trong 0.2 giây và nhận Cookie xác thực (HMAC Clearance Token) để vào web. Bot tự động dùng `curl` hoặc `python-requests` không có engine JS sẽ bị chặn đứng ngay ngoài cửa.
  3. Giới thiệu phần **Target Scope**: Cho phép kích hoạt bảo vệ Bot toàn cục hoặc chỉ áp dụng riêng cho các trang nhạy cảm như `/login`, `/register`, `/api/payment`.
* **Câu nói chốt hạ:**
  > *"Giải pháp JS Challenge tự động này giải quyết bài toán chống Bot mà không bắt người dùng phải giải các bài toán chọn hình CAPTCHA phiền toái, đảm bảo trải nghiệm người dùng tối đa."*

---

### TAB 7: SECURITY ALERTS (TELEGRAM & MULTI-CHANNEL WEBHOOK)

* **Mục tiêu:** Chứng minh khả năng tích hợp cảnh báo tức thời vào các kênh trao đổi nội bộ của doanh nghiệp.
* **Các bước thao tác:**
  1. Vào menu **Security Alerts & Telegram**.
  2. Hiển thị thông số cấu hình: Bot `@ITDLUPanel_alert_bot`, Supergroup Chat ID `-1003880486094`.
  3. Bấm nút **"Kiểm Tra Kết Nối Bot" (Test Telegram Alert)**:
     - Hệ thống báo: *Đã gửi cảnh báo thử nghiệm thành công!*
     - Mở màn hình ứng dụng **Telegram**: Chỉ vào tin nhắn vừa nhảy vào nhóm với định dạng HTML rich format, có gắn nhãn mức độ rủi ro màu sắc bắt mắt.
  4. Cuộn xuống phần **Discord & Slack Webhooks**: Cho thấy khả năng mở rộng tích hợp đa nền tảng cho các nhóm vận hành DevOps.
* **Câu nói chốt hạ:**
  > *"Tất cả các sự cố an ninh nghiêm trọng (Critical / High) đều được điều hướng cảnh báo đa kênh thời gian thực, rút ngắn thời gian phản ứng sự cố (Mean Time to Respond) của đội ngũ kỹ thuật xuống mức vài giây."*

---

### TAB 8: WEB TERMINAL CLI (BẢNG ĐIỀU KHIỂN DÒNG LỆNH NHÚNG)

* **Mục tiêu:** Chứng minh năng lực vận hành chuyên nghiệp (DevSecOps) dành cho Quản trị viên cấp cao (SuperAdmin).
* **Các bước thao tác:**
  1. Vào menu **Web Terminal CLI**. Giao diện Terminal màu đen chuẩn Hacker/SysAdmin xuất hiện.
  2. Gõ lệnh:
     ```bash
     dluwaf stats
     ```
     $\rightarrow$ Hệ thống hiển thị bảng tóm tắt chỉ số an ninh ngay trên terminal.
  3. Gõ lệnh:
     ```bash
     dluwaf telegram
     ```
     $\rightarrow$ Hiển thị tình trạng kết nối Bot Telegram và ID nhóm trực thuộc.
  4. Gõ lệnh:
     ```bash
     dluwaf rules
     ```
     $\rightarrow$ Liệt kê các bộ luật ModSecurity đang nạp trong Engine Coraza.
* **Câu nói chốt hạ:**
  > *"Web Terminal CLI cho phép quản trị viên vận hành khẩn cấp ngay trên trình duyệt web có xác thực bảo mật mà không cần mở cổng SSH ra môi trường Internet, hạn chế nguy cơ bị rò rỉ cổng quản trị từ xa."*

---

### TAB 9: SETTINGS & GOVERNANCE (QUẢN TRỊ VÒNG ĐỜI & KIỂM SOÁT HỆ THỐNG)

* **Mục tiêu:** Thể hiện tính bền vững, chống đầy đĩa cứng khi chạy sản xuất lâu năm và phân quyền RBAC chặt chẽ.
* **Các bước thao tác:**
  1. Vào menu **Settings**.
  2. Rê chuột vào mục **Log Lifecycle & Storage Management**:
     - Chỉ ra dung lượng DB SQLite và dung lượng file `audit.log`.
     - Giới thiệu chính sách **Tự động dọn dẹp log (Retention Policy: 30 ngày)**: Hệ thống có Daemon chạy định kỳ dọn các bản ghi cũ, giữ cho đĩa cứng luôn trong trạng thái an toàn.
     - Bấm thử nút **"Dọn dẹp log ngay" (Manual Prune)**.
  3. Rê chuột vào mục **Phân Quyền Người Dùng (RBAC)**:
     - Giới thiệu 3 cấp độ tài khoản chuẩn ISO:
       - **SuperAdmin:** Toàn quyền hệ thống.
       - **SecOps:** Quản lý luật WAF, IP, xem log và điều tra pháp chứng.
       - **Auditor:** Chỉ đọc, phục vụ đoàn thanh tra kiểm toán an ninh mạng.
  4. Rê chuột vào mục **Bảo Mật 2 Lớp (2FA TOTP RFC 6238)**:
     - Giới thiệu cơ chế bảo vệ tài khoản bằng Google Authenticator và khớp số đối chiếu qua Telegram.
  5. Bấm nút **"Sao Lưu Cấu Hình Hệ Thống" (Export JSON Backup)**:
     - Trình duyệt tải ngay về 1 file backup JSON đầy đủ toàn bộ website và luật của WAF.
* **Câu nói chốt hạ:**
  > *"DLU-WAF được đóng gói theo triết lý 'Production-Ready': có quản lý vòng đời nhật ký tránh phình đĩa, phân định trách nhiệm rõ ràng theo RBAC và có giải pháp sao lưu - khôi phục cấu hình tức thời."*

---

### ⭐ ĐIỂM NHẤN CUỐI CÙNG: EXECUTIVE SECURITY REPORT (BÁO CÁO GIÁM ĐỐC)

* **Mục tiêu:** Kết thúc buổi demo bằng một sản phẩm đầu ra hữu hình, chuyên nghiệp, gây ấn tượng mạnh nhất với Hội đồng.
* **Các bước thao tác:**
  1. Nhìn lên thanh Header, bấm vào nút **"Executive Report"** (hoặc biểu tượng văn bản có khiên bảo vệ).
  2. Modal Báo cáo An ninh Tổng hợp xuất hiện:
     - Xếp hạng an ninh: **Grade A+ ENTERPRISE ZERO-TRUST**.
     - Tổng số sự cố bị chặn đứng, tỷ lệ giảm thiểu rủi ro, phân loại ma trận các cuộc tấn công theo OWASP Top 10.
     - Danh sách các website và trạng thái tuân thủ chính sách an toàn thông tin ISO 27001 / SOC 2 Type II.
  3. Bấm vào nút **"In / Xuất PDF Báo Cáo" (Print / Export PDF)**:
     - Cửa sổ xem trước bản in xuất hiện với layout trắng chuẩn văn bản hành chính doanh nghiệp, có logo DLU WAF, dấu xác nhận và khu vực ký tên của Trưởng phòng SOC và Giám đốc CNTT.
* **Câu nói chốt hạ kết thúc:**
  > *"Thưa Thầy Cô, một hệ thống an ninh mạng doanh nghiệp không chỉ dừng lại ở việc chặn request, mà còn phải cung cấp được báo cáo trực quan cho Ban Giám đốc và đoàn kiểm toán. Phân hệ Executive Report của DLU-WAF chính là chiếc cầu nối giữa công nghệ kỹ thuật và quản trị chiến lược an toàn thông tin. Em xin cảm ơn Hội đồng đã theo dõi phần demo toàn diện của hệ thống!"*

---

## 🎯 BẢNG CHECKLIST 1 PHÚT TRƯỚC KHI BẮT ĐẦU QUAY VIDEO
- [ ] Trình duyệt nhấn **F11** toàn màn hình.
- [ ] Thu nhỏ thanh Bookmark và thanh Taskbar Windows.
- [ ] Đặt độ phân giải màn hình chuẩn **1920x1080 (1080p)**.
- [ ] Bật micro kiểm tra âm lượng rõ ràng, không bị rè hoặc vang.
- [ ] Giữ nhịp rê chuột thong thả, dứt khoát; tránh vội vàng lia chuột loạn xạ.
- [ ] Tự tin, nở nụ cười và nói rõ ràng theo đúng kịch bản trên! Chúc bạn đạt điểm tối đa!
