# LỜI THOẠI NGUYÊN VĂN & HƯỚNG DẪN THAO TÁC DEMO TỪNG TAB
## HỆ THỐNG DLU-WAF ENTERPRISE · KHOA CNTT - ĐẠI HỌC ĐÀ LẠT

> [!TIP]
> **Phong thái trình bày ăn điểm cao:**
> - Giọng nói to, rõ ràng, dứt khoát, tự tin.
> - Tay bấm chuột thong thả, đợi hiệu ứng trên màn hình hiện ra khoảng 1 - 2 giây rồi mới chuyển thao tác tiếp theo.
> - Bạn có thể mở tài liệu này trên điện thoại hoặc máy tính bảng đặt cạnh màn hình máy tính để vừa bấm vừa đọc trôi chảy!

---

### PHẦN MỞ ĐẦU (00:00 - 00:25)
* **🖱️ Tay làm:** Màn hình trình duyệt để sẵn trang **Overview** (`http://192.168.246.100:8080`), bấm **F11** để ẩn thanh taskbar, chuột rê nhẹ lên logo **DLU WAF Enterprise - Khoa CNTT Trường Đại học Đà Lạt**.
* **🗣️ Miệng nói:**
  > *"Kính thưa quý Thầy Cô trong Hội đồng chấm đồ án tốt nghiệp! Em xin phép được đại diện nhóm trình diễn phần Demo thực nghiệm hệ thống Tường lửa ứng dụng web DLU-WAF Enterprise. Đây là giải pháp WAF thế hệ mới được xây dựng trên mô hình phân tách Gateway HAProxy và Engine Coraza Golang thông qua giao thức SPOP v2.0, mang lại hiệu năng cao và độ trễ cực thấp."*

---

### 1. DEMO TAB OVERVIEW (00:25 - 01:05)
* **🖱️ Tay làm:**
  1. Rê chuột chỉ vào 4 ô thẻ đo lường trên đầu: **Tổng Lượt Chặn** (54,500+ attacks), **Protected Sites** (1 website), **Active IP Rules**, **CPU / RAM**.
  2. Rê chuột xuống biểu đồ **Telemetry**, bấm đổi nút lọc thời gian từ `30 ngày` sang `24 giờ`.
  3. Rê chuột lên quả địa cầu **World Map GeoIP**, trỏ vào các quốc gia có chấm đỏ (Mỹ, Việt Nam, Trung Quốc) để bảng popup nổi lên.
  4. Bật toggle **Live Stream** trên thanh Header (đèn xanh nhấp nháy).
* **🗣️ Miệng nói:**
  > *"Đầu tiên, trước mắt Thầy Cô là Trung tâm điều hành an ninh SOC Dashboard. Hệ thống hiển thị toàn diện bức tranh an ninh mạng theo thời gian thực. Nhờ sử dụng kiến trúc bất đồng bộ và cơ sở dữ liệu GeoIP MaxMind City nạp thẳng vào bộ nhớ, thời gian truy vấn tọa độ kẻ tấn công đạt mức dưới 1 mili-giây. Như Thầy Cô có thể thấy, dù đã xử lý hơn 54.000 cuộc tấn công, hệ thống chỉ tiêu tốn 2.5% CPU và 1.7 GB RAM trên nền tảng Alpine Linux, chứng minh khả năng tối ưu tài nguyên vượt trội."*

---

### 2. DEMO TAB PROTECTED SITES (01:05 - 01:50)
* **🖱️ Tay làm:**
  1. Click vào menu **Protected Sites** ở thanh Sidebar bên trái.
  2. Rê chuột vào thẻ website `Demo Web Application` (`192.168.246.100` $\rightarrow$ upstream `protected-app:80`).
  3. Rê chuột vào 3 nút chuyển chế độ: **Prevention** $\rightarrow$ **Detection** $\rightarrow$ **Bypass**.
  4. Bấm vào nút màu xanh **"Kiểm Thử WAF Trực Tiếp" (WAF Probe)** trên thẻ website.
  5. Cửa sổ Probe hiện ra và chạy 3 dòng kiểm tra $\rightarrow$ Kết quả trả về màu xanh: `403 Forbidden | Latency: 4ms | Đánh giá: Chặn đứng thành công`. Bấm dấu **X** hoặc phím **Escape** để đóng popup.
* **🗣️ Miệng nói:**
  > *"Tiếp theo là phân hệ Protected Sites — Cổng Gateway điều phối VHost. Khác với mô hình WAF nhúng truyền thống phải can thiệp mã nguồn ứng dụng, DLU-WAF hoạt động độc lập như một Reverse Proxy Gateway. Hệ thống hỗ trợ cơ chế phòng vệ 3 trạng thái: Prevention để chặn đứng, Detection để ghi log phục vụ đánh giá rủi ro, và Bypass để bảo trì. Em vừa thực hiện một cú Probe kiểm thử trực tiếp: Coraza WAF đã chặn đứng payload thử nghiệm với độ trễ phản hồi chỉ vỏn vẹn 4 mili-giây."*

---

### 3. KỊCH BẢN TẤN CÔNG THỰC TẾ & BẮN BOT TELEGRAM (01:50 - 02:40)
* **🖱️ Tay làm:**
  1. Bấm vào nút **Council Demo** ở góc trên thanh Header $\rightarrow$ chọn mục **OWASP Top 10 Attack**.
  2. Chọn loại tấn công **SQL Injection (SQLi)** $\rightarrow$ Bấm nút **"Bắn Thử Nghiệm Payload"**.
  3. Màn hình thông báo trả về: *HTTP 403 Forbidden - Giao dịch bị chặn đứng bởi CRS Rule #942100*.
  4. Ngay lập tức mở cửa sổ ứng dụng **Telegram** (đặt cạnh màn hình):
     - Chỉ vào tin nhắn báo động vừa nhảy vào nhóm `CORAZA WAF SPOA`.
     - Chỉ vào nội dung tin nhắn: IP tấn công, Quốc gia Việt Nam, Rule #942100, Mức độ CRITICAL đỏ rực.
* **🗣️ Miệng nói:**
  > *"Bây giờ, em xin phép giả lập một cuộc tấn công SQL Injection thực tế nhắm vào ứng dụng. Ngay khi payload độc hại chạm tới Gateway, Coraza WAF phân tích và ngắt kết nối ngay lập tức với mã lỗi HTTP 403. Cùng thời điểm đó, Webhook Dispatcher kích hoạt gửi cảnh báo khẩn cấp về Bot Telegram của đội ngũ trực ban an ninh mạng. Tin nhắn chứa đầy đủ thông tin nhận dạng kẻ tấn công, mã định danh sự cố và luật OWASP CRS bị vi phạm, giúp kỹ sư an ninh nắm bắt tình huống chỉ sau 1 giây."*

---

### 4. DEMO TAB INTERCEPTION LOGS & LOẠI TRỪ FALSE POSITIVE (02:40 - 03:45)
*(Phần quan trọng nhất — Thầy Cô đánh giá đồ án loại Giỏi hay Xuất sắc ở đoạn này!)*

* **🖱️ Tay làm:**
  1. Bấm vào menu **Interception Logs** bên tay trái.
  2. Bấm chọn **bản ghi tấn công SQLi đầu tiên** trong bảng để mở **Deep Forensic Inspector**.
  3. Ở khung Payload bên phải, bấm đổi lần lượt 4 nút: **Decoded** $\rightarrow$ **Raw** $\rightarrow$ **Hex Dump** $\rightarrow$ **Base64**.
  4. Bấm nút **"Attacker Dossier" (Hồ sơ kẻ tấn công)** để xem bảng tổng hợp lịch sử các lần vi phạm của IP này. Bấm đóng lại.
  5. Bấm nút **"Tạo Ngoại Lệ (Rule Exclusion)"**:
     - Chọn loại ngoại lệ: **Theo Tham Số Cụ Thể (Target-Specific)**.
     - Tham số: `ARGS:id` trên đường dẫn `/`.
     - Nhấn **"Kích Hoạt Ngoại Lệ"**.
  6. Mở Drawer **"Danh Sách Ngoại Lệ Đang Hoạt Động"** ở góc phải:
     - Tích chọn checkbox ngoại lệ vừa tạo $\rightarrow$ Hiện thanh thao tác màu đỏ $\rightarrow$ Bấm **"Xóa hàng loạt"** để khôi phục lại luật WAF toàn diện.
* **🗣️ Miệng nói:**
  > *"Đây là phân hệ Pháp chứng Interception Logs. Công cụ Deep Forensics cho phép chuyên gia dịch ngược payload thành mã Hex Dump để phân tích các kỹ thuật né tránh (WAF Evasion). Điểm sáng tạo đột phá nhất của dự án là cơ chế Xử lý Cảnh Báo Giả (False Positive Suppressor). Nếu một tham số của ứng dụng hợp lệ vô tình kích hoạt nhầm luật CRS, quản trị viên không cần phải tắt toàn bộ Rule ID như các WAF thông thường, mà có thể tạo ngoại lệ nhắm mục tiêu chính xác theo từng tham số cụ thể (Target-Specific) qua cú pháp SecRule ctl:ruleRemoveTargetById và nạp lại cấu hình tức thì với Zero-Downtime."*

---

### 5. DEMO TAB IP ACCESS CONTROL & ĐẾM NGƯỢC TTL (03:45 - 04:25)
* **🖱️ Tay làm:**
  1. Bấm vào menu **IP Access Control**.
  2. Bấm nút **Council Demo** trên Header $\rightarrow$ chọn kịch bản **Ban IP 20s** $\rightarrow$ Bấm **Kích hoạt cấm IP**.
  3. Nhìn xuống bảng Blacklist: Chỉ chuột vào dòng IP đang có thanh đồng hồ đếm ngược vàng cam: **20s... 15s... 5s... 0s**.
  4. Khi đếm về 0 giây: Dòng IP tự động biến mất khỏi bảng và trạng thái trở lại xanh sạch.
* **🗣️ Miệng nói:**
  > *"Ở phân hệ IP Access Control, hệ thống áp dụng cơ chế phòng ngự 2 tầng: Tầng 1 chặn tại L4 HAProxy với độ trễ xấp xỉ 0ms, tầng 2 đồng bộ với L7 Coraza. Nhằm giải quyết triệt để vấn đề 'phình to danh sách đen' và cấm nhầm IP động của người dùng, phân hệ tích hợp bộ điều phối vòng đời TTL (Time-to-Live). Như Thầy Cô đang quan sát trên màn hình, sau khi hết 20 giây hiệu lực, quy tắc cấm tự động giải phóng hoàn toàn mà không đòi hỏi bất kỳ thao tác thủ công nào."*

---

### 6. DEMO TAB CUSTOM RULES & WEB TERMINAL (04:25 - 05:05)
* **🖱️ Tay làm:**
  1. Click vào menu **Custom Rules**:
     - Bấm nút **"Thêm Luật WAF Mới"** $\rightarrow$ Rê chuột chỉ vào 2 chế độ: **Trợ Lý Trực Quan (Wizard)** và **Chuyên Gia ModSecurity (Raw)**.
     - Rê chuột vào khung **Live Rule Simulator** (giả lập kiểm thử luật trước khi lưu). Bấm phím **Escape** để đóng modal.
  2. Click vào menu **Web Terminal CLI**:
     - Terminal màu đen hiện ra, gõ lệnh: `dluwaf stats` và ấn `Enter`.
     - Gõ tiếp lệnh: `dluwaf rules` và ấn `Enter` để hiển thị danh sách luật đang active.
* **🗣️ Miệng nói:**
  > *"Để đối phó với các lỗ hổng 0-day mới phát sinh, phân hệ Custom Rules cho phép đội ngũ SecOps thực hiện 'Vá ảo' (Virtual Patching) trong chưa đầy 30 giây với bộ kiểm tra cú pháp nghiêm ngặt. Đồng thời, phân hệ Web Terminal CLI nhúng trực tiếp bộ lệnh điều hành dluwaf ngay trên trình duyệt, cho phép cứu hộ hệ thống nhanh chóng mà không cần mở cổng SSH ra môi trường Internet."*

---

### 7. TỔNG KẾT VỚI BÁO CÁO EXECUTIVE REPORT (05:05 - 05:40)
* **🖱️ Tay làm:**
  1. Nhìn lên thanh Header, bấm vào nút **"Executive Report"** (biểu tượng chiếc khiên có tài liệu).
  2. Modal báo cáo xuất hiện với bảng điểm xếp hạng **Grade A+ ENTERPRISE ZERO-TRUST**.
  3. Cuộn chuột qua các mục: Đánh giá tuân thủ ISO 27001, Ma trận rủi ro OWASP Top 10, Khuyến nghị bảo mật.
  4. Bấm vào nút **"In / Xuất PDF Báo Cáo"**:
     - Cửa sổ Print Preview hiện ra tài liệu trắng tinh chuẩn văn bản báo cáo Giám đốc với đầy đủ chữ ký Trưởng phòng SOC và Giám đốc CNTT.
* **🗣️ Miệng nói:**
  > *"Để khép lại phần trình diễn, hệ thống tích hợp sẵn mô-đun Báo cáo An ninh Quản trị (Executive Security Report) theo chuẩn kiểm toán ISO 27001 và SOC 2. Hệ thống tự động phân tích và xếp hạng mức độ an toàn của doanh nghiệp đạt Grade A+ Zero-Trust. Báo cáo có thể xuất ra file PDF chuẩn văn bản hành chính để trình lên Ban Giám đốc và đoàn kiểm toán bất kỳ lúc nào.*
  > 
  > *Hệ thống DLU-WAF Enterprise đã hoàn thiện toàn diện từ tầng kiến trúc Gateway, giải thuật nhận diện mã độc đến trải nghiệm vận hành người dùng. Em xin chân thành cảm ơn quý Thầy Cô trong Hội đồng đã chú ý lắng nghe! Em xin sẵn sàng nhận các câu hỏi phản biện từ Thầy Cô ạ!"*

---

## 🎯 BÍ QUYẾT BẢO VỆ ĐẠT ĐIỂM TỐI ĐA (10/10)
1. **Nếu Hội đồng hỏi: *"Hệ thống này khác gì ModSecurity trên Nginx truyền thống?"***
   - **Trả lời ngay:** *"Dạ thưa Thầy Cô, ModSecurity trên Nginx chạy nhúng (embedded) làm tốn CPU và RAM của web server, nếu WAF bị lỗi có thể kéo sập luôn cả trang web. DLU-WAF tách riêng Engine sang tiến trình Go độc lập qua SPOP v2.0 của HAProxy, giúp phân tách tải 100%, có thể scale độc lập và hỗ trợ Hot-Reload không gián đoạn dịch vụ ạ."*
2. **Nếu Hội đồng hỏi: *"Làm sao hệ thống xử lý được tình trạng nghẽn log khi bị tấn công dồn dập?"***
   - **Trả lời ngay:** *"Dạ thưa Thầy Cô, hệ thống sử dụng Syslog UDP Engine phi chặn (non-blocking) và định kỳ chạy Retention Policy cắt tỉa log cũ 30 ngày tự động, đảm bảo cơ sở dữ liệu SQLite và ổ cứng không bao giờ bị phình to ạ."*
