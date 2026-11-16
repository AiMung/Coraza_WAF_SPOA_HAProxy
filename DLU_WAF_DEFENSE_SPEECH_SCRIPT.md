# KỊCH BẢN THUYẾT TRÌNH THỰC CHIẾN: BẢO VỆ ĐỒ ÁN TỐT NGHIỆP & NCKH
## ĐỀ TÀI: HỆ THỐNG TƯỜNG LỬA ỨNG DỤNG WEB DLU-WAF ENTERPRISE
**Thời lượng chuẩn:** 10 Phút Báo Cáo Slide + 5 Phút Live Demo + 10 Phút Trả Lời Phản Biện  
**Phong thái chủ đạo:** Tự tin, đĩnh đạc, ngôn từ dứt khoát, khoa học, làm chủ sân khấu 100%.

---

## MỤC LỤC KỊCH BẢN
1. [Bí Quyết Phong Thái & Nghệ Thuật Diễn Thuyết](#1-bí-quyết-phong-thái--nghệ-thuật-diễn-thuyết)
2. [Kịch Bản Lời Thoại Chi Tiết Từng Slide (Slide 1 - 16)](#2-kịch-bản-lời-thoại-chi-tiết-từng-slide)
3. [Kịch Bản Thao Tác Live Demo Ăn Khớp Từng Giây (Action + Speech Sync)](#3-kịch-bản-thao-tác-live-demo-ăn-khớp-từng-giây)
4. [Kịch Bản Xử Lý Tình Huống Sự Cố Bất Ngờ (Demo Contingency)](#4-kịch-bản-xử-lý-tình-huống-sự-cố-bất-ngờ)
5. [Nghệ Thuật Trả Lời Phản Biện Hội Đồng (Oral Defense Masterclass)](#5-nghệ-thuật-trả-lời-phản-biện-hội-đồng)

---

## 1. BÍ QUYẾT PHONG THÁI & NGHỆ THUẬT DIỄN THUYẾT

1. **Giao tiếp ánh mắt (Eye Contact):** Chia hội đồng thành 3 khu vực (Trái, Giữa - Thầy/Cô Chủ tịch, Phải). Cứ mỗi 15-20 giây, hãy hướng ánh mắt và nụ cười nhẹ sang từng khu vực. Tránh nhìn chằm chằm vào màn hình laptop hoặc trần nhà.
2. **Nhịp điệu và Điểm dừng (Pauses for Impact):** Sau khi nêu ra một con số giật mình (ví dụ: *“Giảm tới 60% thông lượng”* hay *“Đạt hơn 2.950 QPS”*), hãy dừng lại khoảng 1.5 giây để Thầy/Cô kịp thẩm thấu con số đó.
3. **Cử chỉ tay (Open Palm Gestures):** Mở rộng hai lòng bàn tay hướng về phía slide khi giới thiệu sơ đồ kiến trúc, thể hiện sự cởi mở, minh bạch và tự tin làm chủ công nghệ.

---

## 2. KỊCH BẢN LỜI THOẠI CHI TIẾT TỪNG SLIDE

---

### ⏱️ PHÚT 00:00 - 01:00 | MỞ ĐẦU & NÊU BẬT VẤN ĐỀ

#### [SLIDE 1] TRANG TIÊU ĐỀ
*(Tư thế đứng thẳng, hai tay để trước bụng hoặc cầm remote trình chiếu, giọng nói rõ ràng, trầm ấm)*

> *"Kính thưa Thầy Chủ tịch Hội đồng, kính thưa Quý Thầy Cô trong Hội đồng chấm thi tốt nghiệp và toàn thể các bạn sinh viên đang có mặt trong khán phòng ngày hôm nay.*
>
> *Em tên là **[Họ và tên của bạn]**, sinh viên chuyên ngành **[Chuyên ngành của bạn]**, Khoa Công nghệ Thông tin - Trường Đại học Đà Lạt. Dưới sự hướng dẫn tận tình của **[Tên Giảng viên hướng dẫn]**, hôm nay em xin được vinh dự báo cáo kết quả nghiên cứu đề tài tốt nghiệp với tên gọi:*
>
> **'Nghiên cứu, Thiết kế và Triển khai Hệ thống Tường lửa Ứng dụng Web Phân tán Hiệu Năng Cao trên nền tảng HAProxy và Coraza SPOA — Tên thương mại: DLU-WAF Enterprise'**.*
>
> *Em xin phép được bắt đầu bài báo cáo của mình ngay sau đây!"*

---

#### [SLIDE 2] TÍNH CẤP THIẾT & NGHẼN CỔ CHAI CỦA WAF TRUYỀN THỐNG
*(Chuyển slide, giọng chuyển sang trầm và nhấn mạnh vào tính nghiêm trọng của vấn đề)*

> *"Kính thưa Thầy Cô, trong bức tranh an ninh mạng hiện đại, có một con số thực tế rất đáng báo động: **Hơn 73% các vụ rò rỉ dữ liệu doanh nghiệp xuất phát từ tầng ứng dụng Web (Layer 7)**. Các cuộc tấn công như SQL Injection, Cross-Site Scripting hay mã độc tống tiền diễn ra từng giây.*
>
> *Tuy nhiên, các tổ chức và doanh nghiệp tại Việt Nam hiện nay đang đứng trước một tình thế lưỡng nan:*
> * *Nếu chọn giải pháp thương mại như F5 hay Cloudflare: Chi phí bản quyền lên tới hàng chục ngàn đô la mỗi năm — hoàn toàn nằm ngoài tầm với của các trường đại học hay doanh nghiệp vừa và nhỏ.*
> * *Còn nếu chọn giải pháp mã nguồn mở truyền thống — điển hình là **Nginx nhúng ModSecurity**: Thì hệ thống lại vấp phải một 'nút thắt cổ chai' chết người: ModSecurity chạy chung tiến trình với Web Server, chiếm sạch 100% CPU khi gặp tải lớn, làm **suy giảm tới 60% thông lượng** và có thể làm sập luôn website gốc.*
>
> *Câu hỏi nghiên cứu đặt ra là: **Làm sao để có một hệ thống WAF mã nguồn mở 100%, chi phí 0 đồng, nhưng hiệu năng xử lý phải đạt tốc độ dây (Wire-speed) và tuyệt đối không làm chậm website gốc?**"*

---

### ⏱️ PHÚT 01:00 - 03:30 | ĐỘT PHÁ KIẾN TRÚC & CÔNG NGHỆ CỐT LÕI

#### [SLIDE 3] GIẢI PHÁP ĐỘT PHÁ: KIẾN TRÚC TÁCH RỜI QUA GIAO THỨC SPOP
*(Chỉ tay vào sơ đồ phân tách hai thành phần trên slide, giọng hào hứng)*

> *"Và câu trả lời của chúng em chính là: **Kiến trúc Thanh Tra Phân Tán Tách Rời (Decoupled Out-of-Process Inspection)** thông qua giao thức nhị phân chuẩn hóa **SPOP (Stream Processing Offloading Protocol)**.*
>
> *Thay vì nhúng động cơ WAF vào trong máy chủ web, chúng em tách hệ thống thành 2 thực thể độc lập hoàn toàn:*
> * *Thứ nhất: **HAProxy đóng vai trò là Gateway điều phối lưu lượng tốc độ cao**.*
> * *Thứ hai: **Coraza WAF Daemon đóng vai trò là chuyên gia phân tích an ninh chạy riêng biệt**.*
>
> *Khi một request gửi đến, HAProxy bóc tách metadata và chuyển giao sang Coraza qua socket nhị phân non-blocking. Nhờ cơ chế này, HAProxy không bao giờ bị nghẽn CPU, giải phóng hoàn toàn hiệu năng mạng và loại bỏ vĩnh viễn nguy cơ sập Gateway."*

---

#### [SLIDE 4] SƠ ĐỒ TOÀN CẢNH HỆ SINH THÁI DLU-WAF
*(Dùng chuột hoặc laser chỉ lần lượt vào 4 khối kiến trúc)*

> *"Kính thưa Thầy Cô, đây là sơ đồ kiến trúc tổng thể 4 tầng của DLU-WAF:*
> 1. *Tầng 1 - **Edge Gateway (HAProxy 2.8)**: Đảm nhiệm SSL Termination, cân bằng tải, và lọc IP Layer 4 siêu tốc.*
> 2. *Tầng 2 - **Security Inspection Engine (Coraza SPOA v3 viết bằng Go)**: Thanh tra chuyên sâu toàn bộ request body và header theo bộ luật OWASP.*
> 3. *Tầng 3 - **Orchestrator Core (Golang Gin Backend)**: Điều phối toàn bộ hoạt động, quản lý cấu hình, định vị GeoIP và phân tích log an ninh.*
> 4. *Tầng 4 - **Command Center (React 18)**: Cung cấp giao diện SOC trực quan, cập nhật dữ liệu thời gian thực qua kênh WebSocket song công.*
>
> *Kiến trúc phân tầng này cho phép DLU-WAF có thể scale mở rộng hàng chục node Coraza phía sau mà không cần thay đổi Gateway phía trước."*

---

#### [SLIDE 5] ĐỘNG CƠ LUẬT AN NINH OWASP CRS v4.9.0 & ANOMALY SCORING
*(Nhấn mạnh vào tính thông minh của thuật toán chấm điểm)*

> *"Tại tầng L7, DLU-WAF tích hợp bộ luật an ninh tiêu chuẩn toàn cầu mới nhất: **OWASP Core Rule Set v4.9.0**.*
>
> *Điểm đặc biệt ở đây là: Chúng em không sử dụng cơ chế chặn ngay lập tức (Direct Blocking) dễ gây nghẽn và báo động giả. Thay vào đó là thuật toán **Collaborative Anomaly Scoring (Tính điểm dị thường cộng dồn)**:*
> * *Mỗi vi phạm nhỏ chỉ bị tích lũy điểm rủi ro.*
> * *Chỉ khi tổng điểm vượt qua ngưỡng cảnh giới (ngưỡng 5 điểm theo chuẩn OWASP), Gateway mới thực hiện lệnh Drop kết nối với mã HTTP 403.*
>
> *Cơ chế này giúp triệt tiêu gần như 100% tình trạng chặn nhầm khách hàng thật (False Positives)."*

---

#### [SLIDE 6] VÁ LỖ HỔNG KHẨN CẤP (VIRTUAL PATCHING) & ZERO-DOWNTIME RELOAD
*(Giọng hào hứng, nêu bật tính thực chiến trong doanh nghiệp)*

> *"Thưa Thầy Cô, khi xuất hiện một lỗ hổng Zero-day nguy hiểm như Log4j hay Spring4Shell, các doanh nghiệp thường mất từ 2 tuần đến cả tháng để sửa mã nguồn và cập nhật lại website. Nhưng trong thời gian đó, họ hoàn toàn bị phơi nhiễm trước hacker.*
>
> *DLU-WAF giải quyết bài toán này bằng tính năng **Vá Lỗ Hổng Ảo (Virtual Patching)**:*
> * *Quản trị viên chỉ cần viết một dòng luật SecRule ModSecurity trên giao diện Web.*
> * *Hệ thống tự động biên dịch và nạp nóng vào RAM của Coraza trong vòng **0.2 giây**.*
> * *Toàn bộ các cuộc tấn công khai thác lỗ hổng đó sẽ bị chặn đứng ngay tại cổng Gateway mà **không cần sửa một dòng code nào của website gốc và không cần khởi động lại hệ thống**."*

---

### ⏱️ PHÚT 03:30 - 06:00 | CÁC ĐÓNG GÓP ĐỘT PHÁ MỚI

#### [SLIDE 7] PHÒNG THỦ 2 TẦNG (TWO-TIER DEFENSE) & GEO-FENCING
*(Nhấn mạnh tốc độ nano-giây ở Tầng 1)*

> *"Đóng góp công nghệ tiếp theo của đề tài là mô hình **Phòng thủ 2 tầng (Two-Tier Defense)**:*
> * *Tại Tầng 1: Thay vì để mọi gói tin đều đi vào phân tích L7 gây tốn tài nguyên, HAProxy sử dụng cấu trúc bảng nhớ ACL Hash Map để lọc danh sách Blacklist IP ngay tại tầng nhân L4. Tốc độ tra cứu chỉ mất **vài nano-giây**.*
> * *Tại Tầng 2: Chỉ các IP sạch mới được Coraza thanh tra sâu.*
>
> *Đồng thời, phân hệ **Geo-Fencing** tích hợp cơ sở dữ liệu MaxMind GeoLite2 cho phép quản trị viên kích hoạt chế độ **Default-Deny VN Only**: Khóa toàn bộ lưu lượng ngoài lãnh thổ Việt Nam chỉ bằng một cú click chuột — cực kỳ hữu hiệu khi doanh nghiệp bị các mạng botnet quốc tế tấn công ồ ạt."*

---

#### [SLIDE 8] BẢO MẬT NỘI TẠI & PHÂN HỆ ĐỊNH DANH (ZERO-TRUST IDENTITY)
*(Nói về độ chỉn chu trong thiết kế phân hệ đăng nhập)*

> *"Một hệ thống tường lửa trước hết phải bảo vệ an toàn cho chính nó. Vì vậy, phân hệ Quản trị của DLU-WAF được xây dựng theo chuẩn an ninh Zero-Trust:*
> * *Mật khẩu được băm bằng thuật toán **BCrypt Cost 12** kèm cơ chế nâng cấp tự động từ SHA-256 cũ.*
> * *Chống dò quét mật khẩu Brute-Force: Tự động khóa tài khoản sau 5 lần sai trong 15 phút, chèn độ trễ nhân tạo 800ms để triệt tiêu các công cụ scan tự động, và ép giải CAPTCHA.*
> * *Cơ chế phân quyền đại biểu RBAC 3 tầng phân tách rõ ràng trách nhiệm giữa: **SuperAdmin**, **SecOps Analyst** và **Security Auditor**."*

---

#### [SLIDE 9] ĐỔI MỚI SÁNG TẠO: DUAL-CHANNEL AUTHENTICATION KHÔNG RÒ RỈ
*(Đây là điểm nhấn sáng tạo nhất, hãy nói với phong thái tự hào, nhấn mạnh từng từ)*

> *"Kính thưa Thầy Cô, đây chính là **điểm nhấn học thuật sáng tạo nhất** của đề tài:*
>
> *Các hệ thống hiện nay thường gửi mã OTP qua Telegram Bot. Nhưng chúng em nhận ra một lỗ hổng an ninh nghiêm trọng: **Nếu vô tình rò rỉ API Token của Bot thì tin nhắn có thể bị nghe lén trên Cloud và hacker sẽ cướp được mã OTP!**
>
> *Để giải quyết triệt để rủi ro này, chúng em đã sáng tạo ra mô hình **Xác Thực Đa Kênh Không Rò Rỉ (Dual-Channel Zero-Trust Auth)**:*
> * *Kênh 1 - Telegram: Chỉ đóng vai trò là kênh **Khớp số đối chiếu thị giác (Visual Number Matching)**. Màn hình máy tính hiện con số ngẫu nhiên (ví dụ 58), Bot Telegram gửi 3 nút số `[18] [58] [72]`. Kẻ nghe lén Telegram không thể biết số nào đúng vì số đúng chỉ hiện trên màn hình máy tính vật lý.*
> * *Kênh 2 - Google Authenticator: Sau khi bấm đúng số, mã xác nhận tối hậu là mã **TOTP 6 số (chuẩn RFC 6238)** sinh hoàn toàn **Offline** trên chip điện thoại, không truyền qua Internet.*
>
> *Mô hình này triệt tiêu 100% rủi ro kể cả khi máy chủ bên thứ ba bị thỏa hiệp!"*

---

#### [SLIDE 10 & 11] SOC COMMAND CENTER & ĐIỀU TRA PHÁP CHỨNG (THREAT FORENSICS)
*(Giới thiệu ngắn gọn để chuẩn bị chuyển sang màn Live Demo)*

> *"Toàn bộ dữ liệu được điều phối về Trung tâm SOC Command Center với giao diện Dark Mode trực quan. Khi phát hiện một vụ việc tấn công, phân hệ **Threat Forensics** cho phép điều tra viên soi chiếu gói tin vi phạm dưới 4 định dạng: Raw, Decoded, Hex Dump và Bộ tô màu cú pháp Highlighter, giúp khoanh vùng bản chất mã độc chỉ trong vài giây."*

---

#### [SLIDE 12 & 13] CHỐNG PHÌNH ĐĨA & KẾT QUẢ ĐO KIỂM HIỆU NĂNG THỰC NGHIỆM
*(Nhấn mạnh vào bảng số liệu so sánh - Slide "ăn điểm" với các Thầy Cô thích thực nghiệm)*

> *"Thưa Thầy Cô, để đảm bảo hệ thống vận hành bền vững 24/7/365, tiến trình **Log Retention Daemon** áp dụng thuật toán Ring Buffer tự động cắt tỉa an toàn (Safe Tail Truncation) file audit log khi vượt 50MB, ngăn chặn triệt để nguy cơ tràn ổ cứng.*
>
> *Và đây là kết quả kiểm thử thực nghiệm tải với công cụ k6 trên máy ảo khiêm tốn 4 Cores, 3.2GB RAM:*
> * *Thông lượng xử lý của DLU-WAF đạt **2.950 QPS** — **nhanh gấp hơn 2 lần** so với Nginx-ModSecurity truyền thống (chỉ đạt 1.420 QPS).*
> * *Độ trễ do WAF thanh tra gia tăng thêm chỉ vỏn vẹn **1.1 mili-giây** (SLA P95 đạt 2.4ms).*
> * *Mức tiêu thụ RAM ổn định ở mức 140MB và CPU được phân bổ đều cho cả 4 nhân, chứng minh tính ưu việt hoàn toàn của kiến trúc SPOP."*

---

#### [SLIDE 14, 15, 16] TUÂN THỦ, HẠN CHẾ & KẾT LUẬN
*(Tóm gọn trong 60 giây để dành thời gian cho Demo)*

> *"Hệ thống đảm bảo tính toàn vẹn và bất biến với nhật ký Admin Audit Trail theo chuẩn **ISO 27001 và SOC 2**.*
>
> *Mặc dù đã đạt được những kết quả rất tích cực, đề tài vẫn còn những hạn chế nhất định như chưa phân tích sâu được các giao thức đặc thù như gRPC và chưa tích hợp mô hình AI phát hiện dị thường theo hành vi. Đây sẽ là hướng phát triển tiếp theo của chúng em.*
>
> *Sau đây, để minh chứng cho năng lực thực tế của hệ thống, em xin phép Hội đồng được chuyển sang phần **Trình diễn Thực nghiệm (Live Demo)** trực tiếp trên hệ thống DLU-WAF đang hoạt động!"*

---

## 3. KỊCH BẢN THAO TÁC LIVE DEMO ĂN KHỚP TỪNG GIÂY

*(Chuyển màn hình máy chiếu từ Slide PowerPoint sang Trình duyệt Web và Terminal)*

---

### 🎬 MÀN 1: GIỚI THIỆU TRẠNG THÁI SOC VÀ CLI CONTROL CENTER (1.5 Phút)

* **Hành động 1:** Mở Terminal máy ảo, gõ lệnh:
  ```bash
  dluwaf status
  ```
* **Lời nói khớp lệnh:**  
  *"Thưa Thầy Cô, trước tiên em kiểm tra trạng thái sức khỏe của toàn bộ cụm DLU-WAF bằng bộ lệnh điều khiển toàn cục `dluwaf`. Như Thầy Cô thấy, cả Gateway HAProxy, Coraza SPOA và Go Backend đều đang ở trạng thái sẵn sàng (HTTP 200 OK)."*

* **Hành động 2:** Mở trình duyệt Web tại địa chỉ `http://192.168.246.100:8080` (Trang Overview Dashboard).
* **Lời nói khớp lệnh:**  
  *"Đây là giao diện Trung tâm Giám sát Điều hành An ninh SOC. Hiện tại hệ thống đang giám sát các website doanh nghiệp, telemetry trực tiếp ghi nhận thông lượng QPS, tỷ lệ chặn bắt và bản đồ định vị GeoIP thời gian thực."*

---

### 🎬 MÀN 2: BẮN TẤN CÔNG SQL INJECTION & CHẶN ĐỨNG HTTP 403 (1.5 Phút)

* **Hành động 1:** Mở tab website thương mại điện tử `https://shop.aimung.com`.
* **Lời nói khớp lệnh:**  
  *"Bây giờ, em đóng vai trò là một hacker bên ngoài Internet đang cố gắng tấn công vào trang web bán hàng `shop.aimung.com` được bảo vệ bởi DLU-WAF."*

* **Hành động 2:** Chèn payload SQL Injection trích xuất bảng người dùng lên URL:
  ```
  https://shop.aimung.com/?id=1' UNION SELECT null,username,password FROM users--
  ```
  Nhấn Enter!
* **Kết quả hiển thị:** Màn hình trả về ngay lập tức trang lỗi **HTTP 403 Forbidden** với giao diện bảo vệ viền đỏ của DLU-WAF.
* **Lời nói khớp lệnh:**  
  *"Lập tức, request vi phạm đã bị DLU-WAF chặn đứng ngay tại cổng Gateway với mã HTTP 403 Forbidden. Gói tin độc hại hoàn toàn không thể chạm tới máy chủ web gốc."*

---

### 🎬 MÀN 3: ĐIỀU TRA PHÁP CHỨNG SỐ & CHẶN IP 1-CHẠM (1.5 Phút)

* **Hành động 1:** Quay lại tab Dashboard SOC $\rightarrow$ Click vào menu **`Interception Logs`**.
* **Lời nói khớp lệnh:**  
  *"Ngay lập tức, trên Dashboard vang lên âm thanh cảnh báo an ninh, số lượng request độc hại nhảy số và bản ghi tấn công xuất hiện ở dòng đầu tiên."*

* **Hành động 2:** Click vào dòng log vừa tạo để mở Modal **Threat Forensics Ultra**.
* **Lời nói khớp lệnh:**  
  *"Bấm vào xem chi tiết, điều tra viên SOC nhìn thấy trọn vẹn hồ sơ vụ việc: Kẻ tấn công mang IP `192.168.246.1` từ Việt Nam, vi phạm luật `OWASP CRS Rule 942190` với điểm dị thường là 18 điểm.*
  *Tại khung phân tích Payload, hệ thống cung cấp 4 chế độ hiển thị: Chuỗi Decoded, Chuỗi Raw, bảng mã nhị phân Hex Dump và bộ tô màu cú pháp Highlighter giúp nhận diện từ khóa `UNION SELECT` ngay tức khắc."*

* **Hành động 3:** Nhấn vào nút đỏ **`Blacklist IP` (Chặn IP 1-chạm)** trên modal.
* **Lời nói khớp lệnh:**  
  *"Em bấm nút Chặn IP: Ngay lập tức IP của kẻ tấn công được đồng bộ vào bảng ACL Tầng 1 của HAProxy. Từ giây phút này, mọi kết nối từ IP này sẽ bị drop ở tốc độ nano-giây trước khi kịp chạm vào WAF L7."*

---

### 🎬 MÀN 4: TRÌNH DIỄN ĐĂNG NHẬP DUAL-CHANNEL TELEGRAM (1.0 Phút)
*(Phần diễn xuất "đắt giá" nhất buổi bảo vệ)*

* **Hành động 1:** Nhấn nút **Đăng xuất (Log Out)** trên Dashboard.
* **Lời nói khớp lệnh:**  
  *"Sau cùng, em xin biểu diễn tính năng độc đáo: Xác thực đăng nhập đa kênh Dual-Channel Zero-Trust."*

* **Hành động 2:** Chọn tab **Đăng nhập bằng Xác thực Di động (QR / Telegram)**. Màn hình Desktop hiển thị con số ngẫu nhiên: ví dụ **`58`**.
* **Hành động 3:** Cầm điện thoại lên trước mặt Thầy Cô, mở ứng dụng Telegram: Bot vừa bắn tin nhắn thông báo kèm 3 nút số `[ 18 ] [ 58 ] [ 72 ]`.
* **Hành động 4:** Bấm nút `[ 58 ]` trên màn hình điện thoại $\rightarrow$ Màn hình Desktop tự động mở khóa bay thẳng vào Dashboard!
* **Lời nói khớp lệnh:**  
  *"Màn hình máy tính hiện con số 58. Telegram của em vừa nhận thông báo với 3 lựa chọn số. Em nhìn lên máy tính thấy số 58, em chạm vào số 58 trên điện thoại: Màn hình Desktop tự động mở khóa thành công! Cơ chế này chứng minh quản trị viên đang có mặt trước máy tính vật lý và miễn nhiễm hoàn toàn với rủi ro rò rỉ token API của Telegram."*

* **Kết thúc demo:** Quay lại nhìn Hội đồng, cúi đầu nhẹ:  
  *"Kính thưa Quý Thầy Cô, phần trình diễn thực nghiệm của em xin được khép lại tại đây. Em xin trân trọng cảm ơn Quý Thầy Cô và kính mời Quý Thầy Cô đặt câu hỏi phản biện ạ!"*

---

## 4. KỊCH BẢN XỬ LÝ TÌNH HUỐNG SỰ CỐ BẤT NGỜ (DEMO CONTINGENCY)

Khi đi bảo vệ thực tế, nếu có trục trặc ngoài ý muốn xảy ra, bạn hãy bình tĩnh xử lý bằng các "kịch bản cứu nguy" chuyên nghiệp sau:

### Tình huống 1: Điện thoại mất 4G/Wi-Fi không nhận được tin nhắn Telegram
* **Cách xử lý:** Đừng hoảng hốt. Bấm nút chuyển sang **Đăng nhập Mật khẩu + Mã 2FA TOTP (Google Authenticator)** hoặc **Quét mã QR nội bộ**.
* **Câu nói chữa cháy cực kỳ chuyên nghiệp:**  
  > *"Dạ thưa Thầy/Cô, do phòng hội đồng có thể bị suy giảm sóng di động, em xin phép kích hoạt kênh xác thực dự phòng Offline: Sử dụng mã TOTP 6 số trên Google Authenticator. Đây cũng chính là minh chứng cho tính tự chủ của hệ thống: Khi kênh đám mây bị gián đoạn, kênh mật mã Offline vẫn hoạt động độc lập 100%."*

### Tình huống 2: Thao tác F5 trên trình duyệt mà log chưa kịp nhảy do lag mạng
* **Cách xử lý:** Mở cửa sổ Terminal bên cạnh và gõ lệnh:
  ```bash
  dluwaf logs spoa
  ```
* **Câu nói khẳng định:**  
  > *"Dạ thưa Thầy Cô, ở tầng mạng socket nội bộ, Coraza SPOA đã bắt trọn vẹn gói tin vi phạm và ghi nhận ngay trên Terminal đây ạ. Giao diện Web sử dụng cơ chế đệm WebSocket và sẽ hiển thị lên ngay sau vài mili-giây."*

---

## 5. NGHỆ THUẬT TRẢ LỜI PHẢN BIỆN HỘI ĐỒNG (ORAL DEFENSE MASTERCLASS)

### Công Thức 3 Bước Trả Lời Điểm 10:
1. **Bước 1 (Lắng nghe & Khen câu hỏi):** Luôn bắt đầu bằng:  
   *"Dạ, em xin cảm ơn câu hỏi rất thực tế và mang tính chuyên môn sâu của Thầy/Cô ạ..."*
2. **Bước 2 (Đưa ra nguyên lý kỹ thuật + Số liệu thực nghiệm):** Trả lời thẳng vào bản chất kỹ thuật (nhắc đến RFC, chuẩn OWASP, số liệu QPS đo bằng k6).
3. **Bước 3 (Khẳng định tính phù hợp trong đề tài):** Nhấn mạnh giải pháp này đã được nhóm hiện thực hóa thành công trong DLU-WAF.

---

### Top 3 Câu Hỏi "Hiểm Hóc" Nhất Và Cách Đối Đáp:

#### ❓ Câu hỏi 1: "Thầy thấy em dùng Docker Compose, vậy khi một container bị chết (ví dụ Coraza bị crash) thì website có bị sập theo không?"
* **Trả lời chuẩn chuyên gia:**  
  > *"Dạ thưa Thầy, đây là bài toán Tính Sẵn Sàng Cao (High Availability) mà chúng em đã giải quyết trong cấu hình của HAProxy:  
  Trong tệp cấu hình HAProxy, bộ lọc SPOE được thiết lập tham số `engine-option: fail-open`. Nếu container Coraza SPOA gặp sự cố hoặc quá tải, HAProxy sẽ tự động chuyển sang chế độ dự phòng khẩn cấp: Cho phép lưu lượng đi qua (Fail-Open) để website của khách hàng không bị sập. Đồng thời, chính sách `restart: unless-stopped` của Docker sẽ tự động phục hồi lại container Coraza chỉ trong vòng 2-3 giây."*

#### ❓ Câu hỏi 2: "Tại sao em không lưu toàn bộ log vào Elasticsearch/ELK luôn mà lại dùng file audit.log và SQLite?"
* **Trả lời chuẩn chuyên gia:**  
  > *"Dạ thưa Thầy, nhóm nghiên cứu với mục tiêu thiết kế DLU-WAF là một giải pháp All-in-One gọn nhẹ, có thể triển khai trên các máy chủ có tài nguyên khiêm tốn (chỉ cần 2GB - 4GB RAM).  
  Nếu bắt buộc cài thêm cụm Elasticsearch và Logstash, hệ thống sẽ ngốn ít nhất 4GB đến 8GB RAM chỉ riêng cho Java Heap, khiến doanh nghiệp vừa và nhỏ không thể vận hành được. Vì vậy, chúng em tối ưu bằng SQLite WAL Mode siêu tốc kết hợp Log Retention Daemon. Tuy nhiên, hệ thống vẫn cung cấp module `SIEM Forwarder` có sẵn trong code để sẵn sàng đẩy log ra Splunk hoặc ELK nếu doanh nghiệp có nhu cầu mở rộng quy mô lớn ạ."*

#### ❓ Câu hỏi 3: "WAF này có chống được tấn công từ chối dịch vụ phân tán (DDoS) 100 Gbps không?"
* **Trả lời chuẩn chuyên gia:**  
  > *"Dạ thưa Thầy/Cô, một cách thành thật và khách quan, không có một giải pháp WAF phần mềm đơn lẻ nào có thể chống được cuộc tấn công Volumetric DDoS 100 Gbps ở tầng hạ tầng cáp quang (L3/L4), vì nó sẽ làm tràn băng thông của nhà mạng (ISP) trước khi chạm tới máy chủ.  
  Phạm vi của DLU-WAF tập trung vào **Application-layer DDoS (L7)** và **Web Application Exploitation (OWASP Top 10)**. Ở tầng L7, nhờ cơ chế lọc IP nano-giây tại HAProxy L4 và thuật toán Rate-limiting, DLU-WAF có thể chống chịu được các đợt tấn công HTTP Flood hàng ngàn QPS mà vẫn giữ vững độ trễ dưới 2.4 mili-giây ạ."*

---
*Chúc bạn có một bài thuyết trình bùng nổ, đĩnh đạc và bảo vệ thành công rực rỡ với điểm số tối đa A+!*
