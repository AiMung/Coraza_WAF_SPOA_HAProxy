# DLU-WAF ENTERPRISE: HỆ THỐNG TƯỜNG LỬA ỨNG DỤNG WEB HIỆU NĂNG CAO
## Báo Cáo Nghiên Cứu Khoa Học & Đồ Án Tốt Nghiệp Xuất Sắc
* **Đơn vị:** Khoa Công nghệ Thông tin - Trường Đại học Đà Lạt (DLU)
* **Sinh viên thực hiện:** [Họ và tên sinh viên]
* **Giảng viên hướng dẫn:** [Tên Giảng viên hướng dẫn]
* **Nền tảng công nghệ:** HAProxy 2.8 · Coraza SPOA v3 · Golang Gin Core · React 18 SOC

---

# TÍNH CẤP THIẾT & THỰC TRẠNG AN NINH MẠNG TẦNG ỨNG DỤNG
## Tại sao các hệ thống Web ngày nay dễ bị tổn thương?
* **73% các vụ rò rỉ dữ liệu:** Xuất phát từ các lỗ hổng tầng ứng dụng Layer 7 (OWASP Top 10).
* **WAF thương mại quá đắt đỏ:** Chi phí bản quyền từ $20,000 - $100,000/năm (vượt tầm với của SMEs và trường học).
* **Nghẽn cổ chai của WAF nhúng truyền thống:** ModSecurity chạy chung tiến trình với Nginx gây quá tải CPU, làm giảm 60% thông lượng website gốc.
* **Mục tiêu nghiên cứu:** Xây dựng WAF tự chủ 100%, chi phí 0 đồng, hiệu năng tốc độ dây (Wire-Speed).
* *(Gợi ý Element Canva: "cyber security attack", "cloud firewall", "server lock")*

---

# ĐỘT PHÁ CÔNG NGHỆ: KIẾN TRÚC TÁCH RỜI SPOP
## Giải phóng Gateway khỏi gánh nặng thanh tra luật
* **Nguyên lý Decoupled Out-of-Process:** Tách rời hoàn toàn Gateway định tuyến và Động cơ thanh tra an ninh.
* **Giao thức SPOP (Stream Processing Offloading Protocol):** Giao thức nhị phân phi phong tỏa (Non-blocking binary socket).
* **Cơ chế Fail-Open / Fail-Close:** Đảm bảo 100% thời gian hoạt động (Uptime), không bao giờ làm sập Gateway khi WAF quá tải.
* **Tối ưu hóa đa nhân:** Coraza WAF tận dụng tối đa đa luồng của Golang mà không ảnh hưởng tới tiến trình mạng.
* *(Gợi ý Element Canva: "network architecture", "data pipeline", "microservices")*

---

# SƠ ĐỒ TOÀN CẢNH HỆ SINH THÁI DLU-WAF
## Kiến trúc 4 tầng phân tán chuyên biệt
* **Tầng 1 - Edge Gateway (HAProxy 2.8):** Wire-speed routing, SSL Termination, IP ACL Map nano-giây.
* **Tầng 2 - L7 Inspection Engine (Coraza SPOA v3):** Động cơ thanh tra chuyên sâu bộ luật OWASP CRS v4.9.0.
* **Tầng 3 - Orchestrator Core (Golang Gin):** Điều phối cấu hình, nạp Virtual Patching, định vị GeoIP và quản lý log.
* **Tầng 4 - SOC Command Center (React 18):** Dashboard giám sát thời gian thực hai chiều qua WebSocket.
* *(Gợi ý Element Canva: "system hierarchy", "server stack", "4 layers diagram")*

---

# ĐỘNG CƠ LUẬT TOÀN CẦU OWASP CRS v4.9.0
## Triệt tiêu cảnh báo giả với Collaborative Anomaly Scoring
* **Độ bao phủ toàn diện:** Chống SQL Injection, Cross-Site Scripting (XSS), Remote Code Execution (RCE), Path Traversal (LFI).
* **Cơ chế Collaborative Anomaly Scoring:** Không chặn thô bạo ngay lập tức; tích lũy điểm dị thường theo từng dấu hiệu vi phạm.
* **Ngưỡng chặn thông minh:** Chỉ kích hoạt lệnh chặn HTTP 403 khi tổng điểm rủi ro vượt ngưỡng an toàn (Ngưỡng 5 điểm).
* **Kết quả:** Triệt tiêu hoàn toàn hiện tượng chặn nhầm người dùng hợp lệ (False Positives).
* *(Gợi ý Element Canva: "security shield", "score badge", "threat analysis")*

---

# VÁ LỖ HỔNG KHẨN CẤP (VIRTUAL PATCHING)
## Bảo vệ tức thì mà không cần sửa code website gốc
* **Thách thức Zero-day:** Doanh nghiệp mất nhiều tuần để vá mã nguồn ứng dụng web khi có lỗ hổng mới.
* **Giải pháp Virtual Patching:** Tạo rào chắn an ninh ngay tại Gateway trước khi tin tặc kịp khai thác.
* **Cơ chế Zero-Downtime Hot Reload:** Tự động biên dịch cú pháp ModSecurity SecRule chuẩn RFC và nạp vào bộ nhớ chỉ trong 0.2 giây.
* **Vận hành liên tục:** Không cần khởi động lại máy chủ Gateway, dịch vụ khách hàng chạy 24/7 không gián đoạn.
* *(Gợi ý Element Canva: "patch security", "fast reload", "zero downtime")*

---

# PHÒNG THỦ 2 TẦNG (TWO-TIER DEFENSE) & GEO-FENCING
## Triệt tiêu lưu lượng độc hại ở tốc độ nano-giây
* **Tầng 1 (HAProxy Kernel Map):** Lọc danh sách Blacklist IP ở tầng L4 với tốc độ nano-giây, giảm 90% tải cho WAF Engine.
* **Tầng 2 (Coraza L7 Engine):** Phân tích sâu payload các truy vấn phức tạp.
* **Tích hợp MaxMind GeoLite2:** Nhận diện quốc gia và thành phố của địa chỉ IP kẻ tấn công.
* **Chính sách Geo-Fencing:** Hỗ trợ chế độ Default-Deny VN Only (Chỉ mở cho Việt Nam, khóa mọi botnet ngoại quốc).
* *(Gợi ý Element Canva: "globe security", "world map defense", "two steps filter")*

---

# BẢO MẬT NỘI TẠI & PHÂN HỆ ĐỊNH DANH ZERO-TRUST
## Bảo vệ tối đa cổng điều hành quản trị an ninh
* **Mã hóa mật khẩu chuẩn BCrypt Cost 12:** Đi kèm cơ chế Transparent Migration tự động nâng cấp từ SHA-256 cũ.
* **Chống Brute-Force đa lớp:** Tự động khóa tài khoản sau 5 lần sai trong 15 phút, chèn độ trễ nhân tạo 800ms chống timing attacks.
* **Adaptive CAPTCHA:** Tự động kích hoạt Cloudflare Turnstile hoặc Math Puzzle khi có dấu hiệu dò quét bất thường.
* **Phân quyền RBAC 3 vai trò:** Phân tách rành mạch: SuperAdmin, SecOps Analyst và Security Auditor.
* *(Gợi ý Element Canva: "password lock", "fingerprint biometric", "access control")*

---

# ĐỘT PHÁ SÁNG TẠO: DUAL-CHANNEL ZERO-TRUST AUTH
## Cơ chế xác thực đa kênh không thể bị rò rỉ (Leak-Proof)
* **Vấn đề an ninh:** Gửi OTP qua Telegram có nguy cơ bị lộ nếu rò rỉ Bot Token hoặc máy chủ Cloud bị nghe lén.
* **Kênh 1 - Visual Number Matching (Telegram):** Màn hình máy tính hiện con số ngẫu nhiên; Bot Telegram gửi 3 lựa chọn số `[18] [58] [72]`.
* **Kênh 2 - TOTP Offline RFC 6238:** Mã xác thực 6 số sinh ra Offline trên chip điện thoại trong ứng dụng Google Authenticator.
* **Zero-Knowledge Architecture:** Máy chủ Telegram không bao giờ nắm giữ mật khẩu hay token đăng nhập của Admin.
* *(Gợi ý Element Canva: "smartphone notification", "google authenticator icon", "two channels")*

---

# TRUNG TÂM GIÁM SÁT ĐIỀU HÀNH SOC COMMAND CENTER
## Trải nghiệm điều hành an ninh mạng trực quan thời gian thực
* **Giao diện Cyberpunk Dark Mode:** Thiết kế theo chuẩn giao diện Trung tâm An ninh Mạng hiện đại.
* **Live SOC Telemetry:** Giám sát liên tục thông lượng QPS, Độ trễ xử lý (Latency P95 < 2.4ms), Tỷ lệ chặn bắt.
* **Threat Actor World Map:** Bản đồ số định vị tọa độ và quốc kỳ kẻ tấn công thời gian thực.
* **Âm thanh cảnh báo an ninh:** Kích hoạt Audio Chime Alert tức thời khi xuất hiện cuộc tấn công nghiêm trọng.
* *(Gợi ý Element Canva: "soc dashboard", "cyberpunk monitor", "radar screen")*

---

# PHÂN HỆ ĐIỀU TRA PHÁP CHỨNG (THREAT FORENSICS ULTRA)
## Bóc tách bản chất mã độc chuyên sâu chỉ bằng 1-chạm
* **Hồ sơ vụ việc (Incident Dossier):** Lưu trữ Client IP, User-Agent, URI vi phạm, CRS Rule ID, Anomaly Score.
* **Trình soi Payload 4 chế độ:** Hiển thị dưới dạng Raw, Decoded, Bảng mã nhị phân Hex Dump và Syntax Highlighter.
* **Công cụ phản ứng nhanh 1-chạm:** Nút bấm tức thời đưa IP vào Blacklist L4 hoặc thêm tham số vào Rule Suppression.
* **Hỗ trợ điều tra viên số:** Rút ngắn thời gian phân loại và xử lý sự cố từ hàng giờ xuống còn vài giây.
* *(Gợi ý Element Canva: "forensics magnifying glass", "hex code", "cyber investigation")*

---

# QUẢN TRỊ VÒNG ĐỜI LOG & CHỐNG PHÌNH ĐĨA 24/7
## Đảm bảo hệ thống vận hành liên tục không sợ tràn đĩa cứng
* **Thách thức thực tế:** Tệp `audit.log` và SQLite phình to hàng chục GB làm sập máy chủ sau vài tuần vận hành.
* **Log Retention Daemon chạy nền:** Liên tục theo dõi dung lượng và chu kỳ thời gian thực tế.
* **Thuật toán Safe Tail Truncation:** Tự động cắt tỉa an toàn tệp `audit.log` theo cơ chế Ring Buffer khi vượt 50MB.
* **Tối ưu hóa SQLite:** Định kỳ dọn dẹp các bản ghi quá hạn (30/60/90 ngày) và thực thi lệnh tối ưu đĩa `VACUUM`.
* *(Gợi ý Element Canva: "hard disk cleanup", "data cycle", "recycle database")*

---

# ĐÁNH GIÁ THỰC NGHIỆM TẢI & HIỆU NĂNG VƯỢT TRỘI
## Kiểm thử khắt khe bằng công cụ k6 và wrk
* **Thông lượng tối đa (Throughput):** Đạt **2,950 QPS** (nhanh gấp 2.07 lần so với Nginx-ModSecurity đạt 1,420 QPS).
* **Độ trễ xử lý (Latency):** WAF chỉ làm tăng thêm **1.1 mili-giây** (SLA P95 đạt 2.40ms).
* **Tài nguyên tiêu thụ:** Mức sử dụng RAM ổn định ở mức 140MB (không bị memory leak), CPU phân bổ đều cho 4 cores.
* **Tỷ lệ chặn bắt OWASP:** Chặn đứng 100% các cuộc tấn công SQLi, XSS, Path Traversal mẫu ở mã HTTP 403.
* *(Gợi ý Element Canva: "performance chart", "speedometer", "high throughput")*

---

# TIÊU CHUẨN TUÂN THỦ & BÁO CÁO AN NINH (ISO 27001 / SOC 2)
## Đảm bảo tính toàn vẹn và sẵn sàng cho các kỳ kiểm toán
* **Nhật ký Admin Audit Trail:** Ghi nhận toàn bộ thao tác cấu hình, đổi luật, login/logout kèm IP thực tế.
* **Nguyên tắc bất biến:** Ngăn chặn việc quản trị viên chối bỏ trách nhiệm (Non-repudiation).
* **Xuất báo cáo an ninh tổng kết:** Định dạng PDF/HTML chuẩn mực phục vụ đánh giá an toàn thông tin định kỳ.
* **Hỗ trợ Forwarder:** Sẵn sàng đẩy log an ninh tích hợp sang các hệ thống SIEM doanh nghiệp (Splunk, ELK).
* *(Gợi ý Element Canva: "audit compliance certificate", "executive report document", "security seal")*

---

# HẠN CHẾ CỦA ĐỀ TÀI & HƯỚNG PHÁT TRIỂN TƯƠNG LAI
## Nhìn nhận khách quan và định hướng mở rộng nghiên cứu
* **Hạn chế hiện tại:**
  * Chủ yếu dựa trên bộ luật chữ ký Signature-based của OWASP CRS.
  * Chưa hỗ trợ thanh tra sâu các payload mã hóa đặc thù như gRPC hoặc WebSocket Stream.
* **Hướng phát triển tiếp theo:**
  * Tích hợp mô hình Học máy AI (Isolation Forest) để phát hiện hành vi tấn công Zero-day bất thường.
  * Xây dựng cụm phân tán High Availability đa vùng (Multi-Region HAProxy) với Keepalived / VRRP.
* *(Gợi ý Element Canva: "future roadmap", "artificial intelligence brain", "cloud cluster")*

---

# KẾT LUẬN & PHIÊN HỎI ĐÁP (Q&A)
## DLU-WAF Enterprise: Khẳng Định Năng Lực Bảo Vệ Toàn Diện
* **3 Giá trị cốt lõi:** Tự Chủ Công Nghệ - Hiệu Năng Vượt Trội - Bảo Mật Đa Tầng Không Rò Rỉ.
* **Sản phẩm bàn giao hoàn chỉnh:** Mã nguồn mở, bộ công cụ CLI `dluwaf`, tài liệu kỹ thuật và kịch bản thực nghiệm.
* **Lời cảm ơn:** Chân thành cảm ơn Quý Thầy/Cô trong Hội đồng đã chú ý lắng nghe!
* **Kính mời Quý Thầy/Cô đặt câu hỏi phản biện.**
* *(Gợi ý Element Canva: "thank you slide", "question and answer", "dlu university")*
