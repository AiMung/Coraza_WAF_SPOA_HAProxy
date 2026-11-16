# KỊCH BẢN THUYẾT MINH TOÀN DIỆN DỰ ÁN DLU-WAF ENTERPRISE
## BẢN ĐỌC LIÊN TỤC TỪ A ĐẾN Z · TRƯỜNG ĐẠI HỌC ĐÀ LẠT

> [!TIP]
> **HƯỚNG DẪN SỬ DỤNG KỊCH BẢN NÀY:**
> - Đây là bản kịch bản thuyết minh **hoàn chỉnh từng câu từng chữ**, được biên soạn theo đúng tiến trình tâm lý của Hội đồng chấm thi: Đi từ **Đặt vấn đề $\rightarrow$ Kiến trúc nền tảng $\rightarrow$ Trình diễn chi tiết từng trang $\rightarrow$ Giả lập tấn công thực tế $\rightarrow$ Báo cáo tổng kết**.
> - Bạn có thể dùng kịch bản này để **đọc khi quay video demo** hoặc **cầm trên tay thuyết trình trực tiếp**. Lời văn tự nhiên, đĩnh đạc, mang đậm chất kỹ sư an toàn thông tin chuyên nghiệp!

---

## 🎬 PHẦN 1: MỞ ĐẦU & BỐI CẢNH ĐỀ TÀI (00:00 - 02:00)

**[Thao tác màn hình]:** Mở sẵn trang Overview tại `http://192.168.246.100:8080`, nhấn **F11** vào chế độ toàn màn hình, rê chuột vào Logo **DLU WAF Enterprise**.

**[Lời nói thuyết minh]:**
> *"Kính thưa quý Thầy Cô trong Hội đồng chấm đồ án tốt nghiệp! Em xin phép được đại diện nhóm trình bày đề tài: **'Nghiên cứu và Triển khai Hệ thống Tường lửa Ứng dụng Web DLU-WAF Enterprise dựa trên kiến trúc phân tách HAProxy và Coraza SPOA'**.
> 
> Thưa Thầy Cô, trong kỷ nguyên số hóa, các cuộc tấn công mạng nhằm vào cổng thông tin điện tử của trường học, bệnh viện và doanh nghiệp diễn ra ngày càng tinh vi. 
> 
> Một quan niệm rất phổ biến là: Chỉ cần cài Tường lửa mạng (Network Firewall Layer 3/4) là hệ thống đã an toàn. Nhưng thực tế, **tường lửa mạng hoàn toàn 'bất lực' trước các cuộc tấn công Tầng 7 (Application Layer)**. Kẻ tấn công gửi mã độc SQL Injection để đánh cắp cơ sở dữ liệu, gửi script XSS để chiếm quyền tài khoản, hay gửi lệnh Path Traversal để đọc trộm file hệ thống qua chính cổng 80 và 443 hợp lệ.
> 
> Để ngăn chặn, chúng ta cần một **WAF (Web Application Firewall)** chuyên dụng. Tuy nhiên, các giải pháp WAF truyền thống (như ModSecurity cài nhúng trực tiếp trong Apache hay Nginx) lại bộc lộ hạn chế chí mạng: WAF dùng chung CPU và RAM của web server. Khi bị tấn công dồn dập, việc phân tích biểu thức chính quy (Regex) làm cạn kiệt tài nguyên máy chủ và kéo sập luôn cả trang web!
> 
> Để giải quyết triệt để vấn đề này, nhóm chúng em đã nghiên cứu và phát triển **DLU-WAF Enterprise** dựa trên **Kiến trúc phân tách Decoupled Architecture**: 
> - Sử dụng **HAProxy** làm Gateway tiền trạm chịu tải hàng triệu kết nối mạng.
> - Sử dụng **Coraza WAF** (viết bằng Golang đa luồng) làm Engine phân tích mã độc chuyên sâu độc lập.
> - Hai bên giao tiếp với nhau qua giao thức nhị phân **SPOP v2.0 (Stream Processing Offload Protocol)** với độ trễ chỉ **4 mili-giây**, đảm bảo an ninh tối đa mà không gây suy giảm hiệu năng của ứng dụng gốc.
> 
> Ngay sau đây, em xin phép đi vào trình diễn chi tiết từng phân hệ của hệ thống!"*

---

## 🖥️ PHẦN 2: TRÌNH DIỄN CHI TIẾT TỪNG PHÂN HỆ (02:00 - 13:00)

---

### TRANG 1: OVERVIEW — TRUNG TÂM ĐIỀU HÀNH AN NINH SOC (02:00 - 03:30)

**[Thao tác màn hình]:** Rê chuột chỉ vào thanh thời gian, 4 khối card chỉ số, quả địa cầu World Map và bảng Top 10 IP.

**[Lời nói thuyết minh]:**
> *"Trước mắt Thầy Cô là phân hệ **Overview — Trung tâm Giám sát và Điều hành An ninh SOC**.
> 
> Nhìn lên trên cùng là thanh bộ lọc thời gian: Quản trị viên có thể chuyển đổi nhanh giữa `1 giờ`, `24 giờ`, `7 ngày` hoặc `30 ngày`.
> 
> Tiếp theo là 4 khối thẻ đo lường trung tâm:
> 1. **Khối Lưu lượng HTTP (Total HTTP Requests):** Thể hiện tổng số yêu cầu gửi đến cổng Gateway, đi kèm chỉ số QPS thời gian thực.
> 2. **Khối Mối đe dọa bị Chặn đứng (Total Incidents Blocked):** Ghi nhận hơn 54.000 cuộc tấn công độc hại đã bị WAF bẻ gãy, đi kèm tỷ lệ ngăn chặn (Block Ratio).
> 3. **Khối Tài nguyên Hệ thống (OS Health):** Chỉ số CPU chỉ **2.5%** và RAM chỉ **1.7 GB** trên nền tảng Alpine Linux. Dữ liệu này được Backend đọc trực tiếp từ hệ thống file `/proc/stat` và `/proc/meminfo` của nhân Linux theo thời gian thực, biến thiên liên tục theo tải thật của máy chủ.
> 4. **Khối Trạng thái Cluster Ops:** Hiển thị kết nối đồng bộ giữa HAProxy Gateway và Coraza Engine.
> 
> Cuộn chuột xuống dưới, Thầy Cô sẽ thấy **Biểu đồ Telemetry:** Biểu đồ đường phân tích lưu lượng tấn công theo từng khung giờ và biểu đồ tròn phân loại cơ cấu tấn công (SQLi, XSS, Scanner, CC Flood...). Dữ liệu này được truy vấn trực tiếp từ bảng cơ sở dữ liệu `attack_logs` qua câu lệnh SQL gom nhóm.
> 
> Bên cạnh là quả địa cầu **Bản đồ Tấn công Thế giới (World Map GeoIP):** Hệ thống tích hợp cơ sở dữ liệu MaxMind City cục bộ. Khi có IP độc hại tới từ Mỹ, Việt Nam hay Trung Quốc, hệ thống tự động phân giải tọa độ kinh/vĩ độ và gắn cờ quốc gia với độ trễ dưới 1 mili-giây mà hoàn toàn không cần kết nối Internet ra bên ngoài.
> 
> Phía dưới là **Bảng xếp hạng Top 10 IP độc hại vi phạm nhiều nhất** và **Dòng sự kiện nóng (Live Threat Feed)** được cập nhật tự động nhờ kết nối WebSocket thời gian thực."*

---

### TRANG 2: PROTECTED SITES — CỔNG REVERSE PROXY VHOST (03:30 - 05:00)

**[Thao tác màn hình]:** Nhấp menu **Protected Sites** bên Sidebar trái. Rê chuột vào thẻ site `Demo Web Application`. Bấm nút **WAF Probe**. Bấm nút **Quản lý SSL**.

**[Lời nói thuyết minh]:**
> *"Em xin chuyển sang phân hệ thứ hai: **Protected Sites — Cổng Gateway điều phối VHost**.
> 
> Tại đây, hệ thống đóng vai trò là một Reverse Proxy Gateway tập trung, có thể bảo vệ đồng thời hàng chục website khác nhau trên cùng một hạ tầng máy chủ mà không cần cài thêm bất kỳ module nào vào web server gốc.
> 
> Trên thẻ website `Demo Web Application` (tên miền `192.168.246.100`, chuyển tiếp về upstream `protected-app:80`), Thầy Cô có thể thấy 3 nút chuyển trạng thái WAF tức thì:
> - **Chế độ Chặn (Prevention):** Ngắt kết nối và trả về lỗi 403 Forbidden ngay khi phát hiện tấn công.
> - **Chế độ Giám sát (Detection):** Cho request đi qua bình thường nhưng vẫn ghi log và gửi cảnh báo về Telegram để chuyên viên an ninh đánh giá rủi ro.
> - **Chế độ Bỏ qua (Bypass):** Tạm thời vô hiệu hóa kiểm tra khi đội ngũ phát triển cần bảo trì hệ thống.
> 
> Mỗi khi chuyển chế độ, Backend Go tự động biên dịch lại file cấu hình `haproxy.cfg` và gửi tín hiệu `SIGHUP` reload mềm, không làm rớt bất kỳ kết nối nào của khách hàng.
> 
> Bây giờ, em xin bấm nút **'Kiểm Thử WAF Trực Tiếp' (WAF Probe)**: 
> *(Bấm nút, popup mở ra)* 
> Đây là một tính năng kiểm thử mạng thực tế: Backend Golang tạo một HTTP client bắn một payload thử nghiệm vào cổng HAProxy và bấm giờ. Kết quả trả về ngay: **Trạng thái 403 Forbidden, Độ trễ phản hồi chỉ 4ms, Đánh giá: Chặn đứng thành công!**
> 
> Ngoài ra, hệ thống tích hợp sẵn tính năng **Gỡ tải mã hóa SSL/TLS (TLS Termination):** HAProxy đảm nhiệm việc giải mã chứng chỉ HTTPS tại cửa ngõ, giúp máy chủ web ứng dụng phía sau nhẹ tải hơn 40%."*

---

### TRANG 3: KỊCH BẢN TẤN CÔNG THỰC TẾ & BÁO ĐỘNG TELEGRAM (05:00 - 06:30)

**[Thao tác màn hình]:** Mở nút **Council Demo** $\rightarrow$ chọn tab **OWASP Top 10 Attack** $\rightarrow$ Bấm **SQL Injection** $\rightarrow$ Hiện thông báo bị chặn 403 $\rightarrow$ Chuyển sang cửa sổ **Telegram** đặt cạnh màn hình.

**[Lời nói thuyết minh]:**
> *"Bây giờ, để chứng minh khả năng phòng thủ trong thực chiến, em xin thực hiện một cuộc tấn công giả lập:
> - Em sử dụng một câu lệnh khai thác SQL Injection kinh điển: `id=1' UNION SELECT 1,2,table_name FROM information_schema.tables--`.
> - Kẻ tấn công nhằm mục đích trích xuất danh sách bảng dữ liệu trong database.
> 
> Em bấm **'Bắn Thử Nghiệm Payload'**:
> *(Bấm nút)* 
> Màn hình ngay lập tức trả về **HTTP 403 Forbidden** kèm thông báo giao dịch bị chặn đứng bởi quy tắc **OWASP CRS Rule #942100**.
> 
> Cùng thời điểm đó, kính mời Thầy Cô quan sát cửa sổ ứng dụng **Telegram** bên cạnh:
> Bot an ninh `@ITDLUPanel_alert_bot` vừa bắn một tin nhắn báo động màu đỏ rực vào nhóm điều hành `CORAZA WAF SPOA`. 
> Tin nhắn chứa đầy đủ: Địa chỉ IP của kẻ tấn công, Quốc gia Việt Nam, Mã quy tắc vi phạm #942100, Mức độ rủi ro CRITICAL và trích xuất nguyên văn payload độc hại. Tất cả diễn ra tự động chỉ trong vòng chưa đầy 1 giây!"*

---

### TRANG 4: INTERCEPTION LOGS — ĐIỀU TRA PHÁP CHỨNG & TRIỆT TIÊU FALSE POSITIVE (06:30 - 08:30)
*(Phần tinh hoa và đắt giá nhất của đồ án)*

**[Thao tác màn hình]:** Vào menu **Interception Logs** $\rightarrow$ Bấm bản ghi tấn công SQLi đầu tiên $\rightarrow$ Mở popup Deep Forensic $\rightarrow$ Đổi 4 tab Hex/Raw $\rightarrow$ Mở Attacker Dossier $\rightarrow$ Bấm Tạo ngoại lệ $\rightarrow$ Mở Drawer ngoại lệ $\rightarrow$ Thử Xóa hàng loạt.

**[Lời nói thuyết minh]:**
> *"Em xin chuyển sang phân hệ **Interception Logs — Nhật ký Ngăn chặn và Điều tra Pháp chứng**.
> 
> Dòng log tấn công vừa rồi đã lập tức nhảy lên đầu bảng nhờ kết nối WebSocket mà không cần tải lại trang. Mỗi bản ghi đều được cấp một **Transaction ID** độc nhất vô nhị do chính Coraza WAF sinh ra, trùng khớp 100% với file log vật lý `/var/log/coraza/audit.log` trên máy chủ.
> 
> Em xin bấm mở bản ghi để kích hoạt công cụ **Deep Forensic Inspector**:
> - Bên trái là tóm tắt nguồn gốc cuộc tấn công và danh sách HTTP Request Headers.
> - Bên phải là khung trích xuất Payload đa định dạng:
>   - **Decoded:** Hiển thị rõ câu lệnh độc hại đã được giải mã.
>   - **Raw:** Chuỗi byte nguyên bản trên đường truyền mạng.
>   - **Hex Dump:** Bảng mã Hex chia 16 cột chuẩn điều tra tội phạm mạng, giúp chuyên gia phân tích các kỹ thuật mã hóa né tránh WAF (WAF Evasion).
>   - **Base64:** Định dạng đóng gói payload.
> - Bấm nút **'Xem Hồ Sơ Kẻ Tấn Công' (Attacker Dossier):** Hệ thống thống kê ngay IP này đã vi phạm bao nhiêu lần, nhắm vào những mục tiêu nào và thời điểm vi phạm gần nhất.
> 
> **ĐẶC BIỆT — GIẢI PHÁP ĐỘT PHÁ TRIỆT TIÊU CẢNH BÁO GIẢ (FALSE POSITIVE):**
> Thưa Thầy Cô, nỗi đau lớn nhất của các WAF thương mại là cảnh báo giả (chặn nhầm nghiệp vụ của khách hàng). Ví dụ một người dùng gửi bài viết có ký tự lạ thì bị WAF coi là SQLi và chặn đứng. Các WAF thông thường bắt buộc phải tắt bỏ cả Rule ID đó, vô tình mở toang cánh cửa cho hacker tấn công vào các trang khác.
> 
> DLU-WAF giải quyết triệt để bài toán này bằng **Cơ chế Loại trừ Tham số Cụ thể (Target-Specific Rule Exclusion)**:
> - Em bấm **'Tạo Ngoại Lệ'**: Hệ thống tự động điền sẵn Rule ID #942100.
> - Em chọn loại trừ chính xác tham số `ARGS:content` trên đường dẫn `/shop.html`.
> - Nhấn **'Kích Hoạt Ngoại Lệ'**: Coraza tự động biên dịch cú pháp ModSecurity `ctl:ruleRemoveTargetById=942100;ARGS:content` và nạp lại cấu hình tức thì. Từ nay, tham số `content` trên trang shop sẽ được đi qua bình thường, nhưng Rule #942100 vẫn bảo vệ an toàn 100% cho tất cả các trang web và tham số còn lại!
> - Em mở Drawer **'Danh sách ngoại lệ đang hoạt động'**: Quản trị viên có thể theo dõi và sử dụng tính năng **Xóa hàng loạt (Bulk Delete)** để phục hồi luật an ninh chỉ bằng một cú nhấp chuột."*

---

### TRANG 5: IP ACCESS CONTROL — PHÒNG THỦ 2 TẦNG & ĐẾM NGƯỢC TTL (08:30 - 09:45)

**[Thao tác màn hình]:** Vào menu **IP Access Control** $\rightarrow$ Bấm nút **Council Demo** $\rightarrow$ Chọn **Ban IP 20s** $\rightarrow$ Chỉ vào thanh đếm ngược **20s... 0s** $\rightarrow$ IP tự động được gỡ.

**[Lời nói thuyết minh]:**
> *"Em xin chuyển sang phân hệ **IP Access Control — Kiểm soát Truy cập Tầng Mạng**.
> 
> Tại đây, hệ thống áp dụng **Mô hình phòng ngự 2 tầng độc đáo**:
> - **Tầng 1 (Fast-Path Layer 4):** Danh sách IP cấm được lưu thẳng vào bộ nhớ RAM của HAProxy (`blacklist.ips`). Khi IP xấu gửi gói tin tới, HAProxy từ chối kết nối ngay từ cổng mạng với **độ trễ xấp xỉ 0 mili-giây**, không tốn CPU giải mã HTTP và không cần gọi Coraza WAF.
> - Hệ thống hỗ trợ chặn cả IP đơn lẻ lẫn **Dải mạng Subnet CIDR (ví dụ: `192.168.1.0/24`)** để ngăn chặn cả một cụm máy tính độc hại.
> 
> **ĐIỂM SÁNG TẠO — BỘ ĐIỀU PHỐI VÒNG ĐỜI TTL (TIME-TO-LIVE):**
> Hầu hết WAF hiện nay đều cấm IP vĩnh viễn, dẫn đến việc cấm nhầm IP động của khách hàng sau khi khởi động lại modem. DLU-WAF tích hợp bộ đếm thời gian sống TTL:
> - Em bấm **Council Demo** $\rightarrow$ chọn kịch bản **Ban IP 20s** $\rightarrow$ Kích hoạt cấm IP `192.168.246.100`.
> - Kính mời Thầy Cô quan sát: Dòng IP xuất hiện trong Blacklist với thanh **đồng hồ đếm ngược trực tiếp 20s... 15s... 5s... 0s**.
> - Backend Go có một Goroutine quét mỗi giây 1 lần. Đúng 0 giây, hệ thống tự động xóa bản ghi trong database và gửi tín hiệu giải phóng bảng ACL trên HAProxy. IP được mở cấm tức thì mà không cần sự can thiệp thủ công của con người!"*

---

### TRANG 6: CUSTOM RULES & VÁ LỖ HỔNG KHẨN CẤP VIRTUAL PATCHING (09:45 - 10:45)

**[Thao tác màn hình]:** Vào menu **Custom Rules** $\rightarrow$ Bấm **Thêm luật mới** $\rightarrow$ Rê chuột vào Wizard và Raw ModSecurity $\rightarrow$ Gõ thử luật sai cú pháp $\rightarrow$ Báo lỗi đỏ $\rightarrow$ Nhập payload vào Rule Simulator.

**[Lời nói thuyết minh]:**
> *"Tiếp theo là phân hệ **Custom Rules — Tùy biến Luật và Vá Lỗ hổng Khẩn cấp (Virtual Patching)**.
> 
> Khi một lỗ hổng 0-day mới (như Log4j hay Spring4Shell) được công bố trên thế giới mà đội ngũ lập trình viên chưa kịp sửa mã nguồn website, quản trị viên có thể viết luật WAF để ngăn chặn ngay ngoài cổng trong vòng chưa đầy 30 giây:
> - Hệ thống hỗ trợ 2 chế độ: **Trợ Lý Trực Quan (Rule Wizard)** giúp chọn biến `REQUEST_URI`, toán tử `@contains` một cách trực quan; và **Chế độ Chuyên gia (Raw ModSecurity SecRule)** chuẩn RFC.
> - Hệ thống tích hợp sẵn **Live Syntax Checker:** Nếu gõ thiếu tham số hoặc sai regex, hệ thống cảnh báo đỏ ngay trên giao diện, ngăn ngừa việc nạp luật lỗi làm dừng dịch vụ WAF.
> - Điểm đặc sắc là **Live Rule Simulator:** Quản trị viên có thể nhập thử payload vào ô kiểm thử để xác minh luật có bắt trúng mã độc hay không trước khi bấm lưu vào hệ thống sản xuất."*

---

### TRANG 7: BOT & CC SHIELD — PHÒNG THỦ BOTNET & HTTP FLOOD (10:45 - 11:30)

**[Thao tác màn hình]:** Vào menu **Bot & CC Shield** $\rightarrow$ Chỉ vào cấu hình Autonomous JS Challenge, ngưỡng Rate Limiting và Target Scope.

**[Lời nói thuyết minh]:**
> *"Em xin chuyển sang phân hệ **Bot & CC Shield — Phòng chống Botnet và Tấn công Từ chối Dịch vụ Tầng Ứng dụng**.
> 
> Để chống lại các công cụ dò quét mật khẩu và cào dữ liệu tự động, thay vì dùng Google reCAPTCHA bắt người dùng bấm chọn hình xe cộ rất phiền toái, DLU-WAF ứng dụng thuật toán **Autonomous JavaScript Challenge** tương tự công nghệ của Cloudflare:
> - HAProxy duy trì bảng RAM `stick-table` đếm tần suất truy cập của từng IP.
> - Khi phát hiện một IP gửi quá 60 request trong 10 giây, HAProxy tự chuyển hướng sang trang thử thách.
> - Trình duyệt của con người tự động giải bài toán băm Proof-of-Work ngầm trong 0.2 giây và nhận Cookie xác thực mật mã HMAC `waf_clearance` để vào web mượt mà.
> - Các công cụ bot tự động dùng script (như `curl` hay `python`) không có engine JavaScript sẽ bị chặn cứng ngay ngoài cửa. Quản trị viên có thể giới hạn phạm vi bảo vệ chỉ riêng cho các trang nhạy cảm như `/login` hay `/api/payment`."*

---

### TRANG 8: SECURITY ALERTS & WEB TERMINAL CLI (11:30 - 12:15)

**[Thao tác màn hình]:** Vào menu **Security Alerts** bấm **Test Telegram** $\rightarrow$ Vào menu **Web Terminal CLI** gõ lệnh `dluwaf stats` và `dluwaf rules`.

**[Lời nói thuyết minh]:**
> *"Ở phân hệ **Security Alerts**, hệ thống hỗ trợ kết nối đa kênh: từ Telegram Bot nội bộ đến Webhook của Slack và Discord, có tính năng tự động nhận diện Chat ID của nhóm trực ban.
> 
> Kế bên là phân hệ **Web Terminal CLI — Console Dòng lệnh Nhúng**:
> - Đây là công cụ đặc quyền dành cho Quản trị viên cấp cao (SuperAdmin).
> - Em gõ lệnh `dluwaf stats`: Màn hình terminal đen hiển thị ngay các chỉ số kỹ thuật của hệ thống.
> - Em gõ lệnh `dluwaf rules`: Liệt kê các tệp luật ModSecurity đang được nạp trong Coraza Engine.
> - Tính năng này cho phép quản trị viên điều hành cứu hộ hệ thống khẩn cấp ngay trên trình duyệt mà không cần mở cổng SSH (port 22) ra Internet, loại trừ triệt để nguy cơ bị dò quét mật khẩu máy chủ từ xa."*

---

### TRANG 9: SETTINGS & QUẢN TRỊ DOANH NGHIỆP (12:15 - 13:00)

**[Thao tác màn hình]:** Vào menu **Settings** $\rightarrow$ Chỉ vào Log Retention Policy $\rightarrow$ Chỉ vào 3 cấp RBAC $\rightarrow$ Bấm nút Export Backup JSON.

**[Lời nói thuyết minh]:**
> *"Phân hệ **Settings — Quản trị Hệ thống** thể hiện tính hoàn thiện ở cấp độ doanh nghiệp:
> 1. **Chính sách Vòng đời Nhật ký (Log Retention Policy):** Để tránh nguy cơ phình to đĩa cứng khi chạy nhiều năm, hệ thống tích hợp Daemon tự động cắt tỉa các bản ghi cũ hơn 30 ngày và tối ưu lại cơ sở dữ liệu SQLite, đảm bảo dung lượng ổ đĩa luôn ổn định.
> 2. **Phân quyền RBAC 3 cấp độ:** Gồm **SuperAdmin** (toàn quyền), **SecOps** (vận hành luật WAF, xem log) và **Auditor** (chỉ đọc dành cho đoàn kiểm toán).
> 3. **Xác thực Đa yếu tố 2FA:** Tích hợp chuẩn mã hóa TOTP RFC 6238 (Google Authenticator) và khớp số đối chiếu qua Telegram.
> 4. **Sao lưu & Phục hồi:** Cho phép xuất toàn bộ cấu hình WAF ra một file JSON duy nhất để phục hồi thảm họa chỉ trong 10 giây."*

---

## 🏆 PHẦN 3: ĐIỂM NHẤN CUỐI CÙNG & TỔNG KẾT BẢO VỆ (13:00 - 15:00)

**[Thao tác màn hình]:** Nhìn lên thanh Header, bấm vào nút **Executive Report** $\rightarrow$ Modal hiện ra bảng điểm **Grade A+ Zero-Trust** $\rightarrow$ Bấm nút **In / Xuất Báo Cáo PDF** $\rightarrow$ Cửa sổ xem trước bản in trang trọng có đầy đủ chữ ký Giám đốc xuất hiện.

**[Lời nói thuyết minh]:**
> *"Kính thưa quý Thầy Cô trong Hội đồng!
> 
> Để khép lại buổi trình diễn, em xin được giới thiệu phân hệ **Báo cáo An ninh Quản trị (Executive Security Report)**:
> - Một hệ thống an ninh mạng thực thụ không thể chỉ có những dòng log kỹ thuật phức tạp, mà phải có khả năng lượng hóa rủi ro thành báo cáo chiến lược cho Ban Giám đốc và cơ quan quản lý.
> - Hệ thống tự động phân tích và chấm điểm an toàn thông tin của đơn vị đạt **Grade A+ ENTERPRISE ZERO-TRUST** dựa trên ma trận đánh giá của tiêu chuẩn quốc tế **ISO 27001 và SOC 2 Type II**.
> - Em xin bấm nút **'In / Xuất Báo Cáo PDF'**: Trình duyệt lập tức hiển thị một bản báo cáo kiểm toán trang trọng theo quy chuẩn văn bản hành chính, có sẵn logo Đại học Đà Lạt, dấu mộc xác nhận và khu vực ký tên của Trưởng phòng SOC và Giám đốc CNTT.
> 
> ---
> 
> **KẾT LUẬN TOÀN BỘ ĐỒ ÁN:**
> Kính thưa quý Thầy Cô, qua 15 phút vừa rồi, nhóm chúng em đã chứng minh hệ thống **DLU-WAF Enterprise** đã hoàn thành xuất sắc 100% mục tiêu đề ra:
> 1. **Kiến trúc phân tách tiên tiến:** HAProxy Gateway + Coraza Golang SPOP v2.0 mang lại độ trễ cực thấp (4ms) và khả năng mở rộng không giới hạn.
> 2. **Đột phá công nghệ:** Triệt tiêu cảnh báo giả theo tham số cụ thể (Target-Specific Exclusion) và tự động hóa gỡ cấm IP theo TTL.
> 3. **Mức độ hoàn thiện cao:** Đóng gói trọn vẹn trong Docker Compose, có bộ kiểm thử tự động 55 bài test đạt 100% PASS, đầy đủ tài liệu hướng dẫn và sẵn sàng bàn giao cho các cơ quan, đơn vị triển khai thực tế.
> 
> Nhóm chúng em xin bày tỏ lòng biết ơn sâu sắc tới quý Thầy Cô trong Khoa Công nghệ Thông tin - Trường Đại học Đà Lạt đã dìu dắt và truyền đạt kiến thức quý báu cho chúng em trong suốt 4 năm học vừa qua!
> 
> Nhóm chúng em xin trân trọng kính mời quý Thầy Cô trong Hội đồng đặt câu hỏi phản biện ạ!"*
