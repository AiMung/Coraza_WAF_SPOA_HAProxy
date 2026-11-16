# TÀI LIỆU TOÀN DIỆN CHO NOTEBOOKLM: HỆ THỐNG DLU-WAF ENTERPRISE
## BÁO CÁO NGHIÊN CỨU KHOA HỌC & ĐỒ ÁN TỐT NGHIỆP XUẤT SẮC
**Tên đề tài:** Nghiên cứu, Thiết kế và Triển khai Hệ thống Tường lửa Ứng dụng Web Phân tán (WAF) Hiệu Năng Cao trên nền tảng HAProxy và Coraza SPOA  
**Tên thương mại / Mã dự án:** DLU-WAF Enterprise (dluwaf)  
**Đơn vị thực hiện:** Khoa Công nghệ Thông tin - Trường Đại học Đà Lạt (DLU)  

---

## MỤC LỤC
1. [Chương 1: Tổng Quan Học Thuật & Tính Cấp Thiết](#chương-1-tổng-quan-học-thuật--tính-cấp-thiết)
2. [Chương 2: Kiến Trúc Hệ Thống Phân Tán Đột Phá](#chương-2-kiến-trúc-hệ-thống-phân-tán-đột-phá)
3. [Chương 3: Các Đóng Góp Công Nghệ Mới Của Đề Tài](#chương-3-các-đóng-góp-công-nghệ-mới-của-đề-tài)
4. [Chương 4: Kết Quả Thực Nghiệm & Đo Kiểm Hiệu Năng](#chương-4-kết-quả-thực-nghiệm--đo-kiểm-hiệu-năng)
5. [Chương 5: Toàn Bộ Kịch Bản 16 Slide Thuyết Trình Đỉnh Cao](#chương-5-toàn-bộ-kịch-bản-16-slide-thuyết-trình-đỉnh-cao)
6. [Chương 6: Cẩm Nang Phản Biện Hội Đồng Chấm Thi (Defense Q&A)](#chương-6-cẩm-nang-phản-biện-hội-đồng-chấm-thi-defense-qa)

---

## CHƯƠNG 1: TỔNG QUAN HỌC THUẬT & TÍNH CẤP THIẾT

### 1.1. Bối Cảnh Thực Tiễn
Theo các báo cáo an ninh mạng toàn cầu (Verizon DBIR, Cloudflare DDoS & Application Threat Report), hơn **73%** các cuộc tấn công nhắm vào tầng ứng dụng Web (Layer 7). Các hình thức tấn công thuộc danh mục **OWASP Top 10** (SQL Injection, Cross-Site Scripting, Remote Code Execution, Path Traversal) diễn ra liên tục, tự động hóa bằng các botnet và AI-driven scanners.

### 1.2. Hạn Chế Cốt Lõi của Các Giải Pháp Truyền Thống
1. **WAF Phần Cứng Thương Mại (F5 Big-IP, Imperva, Cloudflare Enterprise):**
   * Chi phí đầu tư bản quyền và duy trì vô cùng đắt đỏ (từ $20,000 đến hơn $100,000/năm), vượt quá khả năng tài chính của các trường đại học, cơ quan nhà nước và doanh nghiệp vừa và nhỏ (SMEs).
   * Bị phụ thuộc hoàn toàn vào hạ tầng đám mây đóng (Vendor Lock-in), dữ liệu nhạy cảm phải đi qua máy chủ bên thứ ba, vi phạm chủ quyền dữ liệu (Data Sovereignty).
2. **WAF Nhúng Mã Nguồn Mở Truyền Thống (Nginx-ModSecurity v3):**
   * **Kiến trúc In-Process (Nhúng đồng bộ):** ModSecurity chạy chung tiến trình với Nginx. Khi gặp tải cao (High Traffic) hoặc các cuộc tấn công ReDoS (Regular Expression Denial of Service), ModSecurity chiếm dụng 100% CPU của worker process, làm nghẽn toàn bộ dịch vụ web gốc.
   * **Hiệu năng suy giảm nghiêm trọng:** Kiểm thử thực tế cho thấy Nginx nhúng ModSecurity làm giảm từ **35% đến 60%** thông lượng (Throughput) và làm tăng độ trễ mạng lên gấp 3–5 lần.
   * **Rủi ro Crash toàn hệ thống:** Nếu module ModSecurity gặp lỗi phân đoạn (Segmentation Fault), toàn bộ Nginx sẽ bị sập.

### 1.3. Mục Tiêu Nghiên Cứu của Đề Tài DLU-WAF
Xây dựng một giải pháp Tường lửa Ứng dụng Web hoàn toàn tự chủ, mã nguồn mở 100%, chi phí bản quyền 0 đồng, đạt hiệu năng và độ ổn định tương đương các hệ thống thương mại hàng đầu thông qua kiến trúc **Decoupled Out-of-Process Inspection (Thanh tra phân tán tách rời)**.

---

## CHƯƠNG 2: KIẾN TRÚC HỆ THỐNG PHÂN TÁN ĐỘT PHÁ

DLU-WAF được kiến trúc hóa thành 4 thành phần chuyên biệt, hoạt động độc lập và giao tiếp bất đồng bộ:

```
                  ┌─────────────────────────────────────────────────────────┐
                  │                 CLIENT / ATTACKER                       │
                  └────────────────────────────┬────────────────────────────┘
                                               │ HTTP / HTTPS (Port 80/443)
                                               ▼
┌───────────────────────────────────────────────────────────────────────────────────────────┐
│                                 DLU-WAF GATEWAY SUBSYSTEM                                 │
│                                                                                           │
│   ┌───────────────────────────────────────────────────────────────────────────────────┐   │
│   │ 1. EDGE PROXY GATEWAY: HAProxy 2.8 Enterprise                                     │   │
│   │    - Tiếp nhận traffic tốc độ dây (Wire-Speed Routing), SSL Termination           │   │
│   │    - Bộ lọc Layer 4: Anti-DDoS, IP ACL Map, Rate Limiting (Nano-giây)             │   │
│   │    - Giao thức SPOP Engine: Trích xuất siêu dữ liệu (HTTP Headers, URI, Body)      │   │
│   └──────────────────────────────┬────────────────────────────────────────────────────┘   │
│                                  │                                                        │
│                    SPOP Protocol │ (Non-blocking TCP Socket)                              │
│                                  ▼                                                        │
│   ┌───────────────────────────────────────────────────────────────────────────────────┐   │
│   │ 2. L7 SECURITY ENGINE: Coraza SPOA v3 Daemon (Golang)                             │   │
│   │    - Thanh tra toàn diện theo bộ luật OWASP Core Rule Set (CRS v4.9.0)            │   │
│   │    - Bộ đánh giá điểm dị thường (Collaborative Anomaly Scoring)                   │   │
│   │    - Virtual Patching: Nạp Custom Rules tức thời không gián đoạn dịch vụ          │   │
│   └──────────────────────────────┬────────────────────────────────────────────────────┘   │
│                                  │ Phê duyệt (Pass) / Từ chối (HTTP 403 Block)            │
└──────────────────────────────────┼────────────────────────────────────────────────────────┘
                                   │
                    Passed Traffic │ (Reverse Proxying)
                                   ▼
        ┌───────────────────────────────────────────────────────┐
        │ 3. PROTECTED ORIGIN SERVERS (Ứng dụng bảo vệ)         │
        │    - shop.aimung.com (Thương mại điện tử)             │
        │    - portal.aimung.com (Cổng thông tin nội bộ)        │
        └───────────────────────────────────────────────────────┘
                                   ▲
                                   │ Ghi log vi phạm (/var/log/coraza/audit.log)
                                   │
┌──────────────────────────────────┴────────────────────────────────────────────────────────┐
│                              MANAGEMENT & SOC COMMAND CENTER                              │
│                                                                                           │
│   ┌───────────────────────────────────────────────────────────────────────────────────┐   │
│   │ 4. ORCHESTRATOR CORE: Golang Gin Backend Engine                                   │   │
│   │    - Log Watcher: Inotify & Tail streaming bóc tách JSON siêu tốc                 │   │
│   │    - Định vị MaxMind GeoIP2, Quản lý phân quyền RBAC 3 cấp (SuperAdmin/SecOps)   │   │
│   │    - Dual-Channel Auth Engine (Telegram Number Matching + RFC 6238 TOTP)          │   │
│   │    - Log Retention Daemon: Cắt tỉa Safe Truncation chống phình đĩa 24/7           │   │
│   └──────────────────────────────┬────────────────────────────────────────────────────┘   │
│                                  │ WebSocket Full-Duplex Stream                           │
│                                  ▼                                                        │
│   ┌───────────────────────────────────────────────────────────────────────────────────┐   │
│   │ 5. COMMAND CENTER: React 18 Cyberpunk SOC Dashboard                               │   │
│   │    - Live Telemetry (QPS, Độ trễ Latency, Tỷ lệ Block, SLA P95 < 2.4ms)          │   │
│   │    - Threat Actor World Map: Tọa độ kẻ tấn công theo thời gian thực               │   │
│   │    - Threat Forensics Ultra: Phân tích mã độc Hex/Decoded/Highlighter 1-chạm      │   │
│   └───────────────────────────────────────────────────────────────────────────────────┘   │
└───────────────────────────────────────────────────────────────────────────────────────────┘
```

### Điểm Vượt Trội của Giao Thức SPOP (Stream Processing Offloading Protocol):
* **Non-blocking Binary Protocol:** HAProxy không cần biết quy tắc WAF là gì. Nó chỉ đóng gói request thành các khung tin nhị phân SPOP gửi sang Coraza.
* **Fail-Open / Fail-Close linh hoạt:** Nếu Coraza bị quá tải hoặc cần bảo trì, HAProxy có thể chuyển sang chế độ Fail-Open để đảm bảo 100% thời gian hoạt động (Uptime) cho khách hàng, hoặc Fail-Close nếu muốn an ninh tuyệt đối.

---

## CHƯƠNG 3: CÁC ĐÓNG GÓP CÔNG NGHỆ MỚI CỦA ĐỀ TÀI

### Đóng Góp 1: Cơ Chế Phòng Thủ 2 Tầng (Two-Tier Defense Architecture)
* **Tầng 1 (L4 Gateway - HAProxy Kernel Map):** 
  * Sử dụng cấu trúc bảng tra cứu băm (Hash Table) trực tiếp trong RAM của HAProxy (`rules/blacklist.ips`).
  * Các địa chỉ IP xấu, dải IP scan độc hại sẽ bị drop ngay tại tầng L4 trong thời gian **vài nano-giây**, không tiêu tốn chu kỳ CPU của WAF Engine.
* **Tầng 2 (L7 Deep Inspection - Coraza Engine):**
  * Chỉ các gói tin vượt qua Tầng 1 mới được nạp vào bộ thanh tra chuyên sâu L7 để soi chiếu các chuỗi injection phức tạp.
  * Giúp hệ thống chống chịu được các đợt DDoS Layer 7 cực lớn.

### Đóng Góp 2: Xác Thực Đa Kênh Không Rò Rỉ (Dual-Channel Zero-Trust Auth)
* **Vấn đề an ninh đặt ra:** Nếu gửi mã OTP đăng nhập qua Telegram Bot, khi lộ API Token của Bot thì kẻ tấn công có thể đọc trộm mã đăng nhập ngay trên Cloud.
* **Giải pháp đột phá của DLU-WAF:**
  1. **Visual Number Matching trên Telegram (Kênh 1):** Màn hình máy tính hiện con số ngẫu nhiên (ví dụ `58`). Bot Telegram gửi 3 nút số `[ 18 ] [ 58 ] [ 72 ]`. Kẻ nghe lén Telegram không thể biết số nào đúng vì số đúng chỉ hiện trên màn hình máy tính vật lý.
  2. **TOTP Offline RFC 6238 (Kênh 2):** Mã xác thực 6 số đổi mỗi 30s sinh ra trực tiếp trên chip điện thoại trong ứng dụng Google Authenticator, hoàn toàn độc lập với Internet và Telegram.
  3. **Zero-Knowledge Architecture:** Máy chủ Telegram không bao giờ nắm giữ mật khẩu hay token đăng nhập của Quản trị viên.

### Đóng Góp 3: Vá Lỗ Hổng Ảo (Virtual Patching) & Zero-Downtime Hot Reload
* Khi xuất hiện lỗ hổng Zero-day (như Log4j, Spring4Shell), lập trình viên mất nhiều ngày để vá mã nguồn.
* DLU-WAF cho phép Quản trị viên biên soạn luật tùy biến theo chuẩn ModSecurity SecRule trên giao diện web, bấm lưu và hệ thống tự động Hot-Reload luật vào bộ nhớ Coraza trong vòng **0.2 giây** mà không cần khởi động lại Gateway.

### Đóng Góp 4: Log Lifecycle Retention Chống Phình Đĩa 24/7
* Giải quyết triệt để vấn đề "đĩa cứng bị tràn sau 1 tháng vận hành":
  * Tiến trình **Log Retention Daemon** chạy nền: Tự động đo kích thước file `audit.log`. Nếu vượt ngưỡng 50MB, thuật toán Ring Buffer cắt tỉa an toàn (Safe Tail Truncation), chỉ giữ lại 5.000 dòng log mới nhất.
  * Tự động dọn dẹp các bản ghi quá hạn trong SQLite và chạy lệnh tối ưu `VACUUM`.

---

## CHƯƠNG 4: KẾT QUẢ THỰC NGHIỆM & ĐO KIỂM HIỆU NĂNG

Hệ thống được thử nghiệm chịu tải trên máy ảo cấu hình tiêu chuẩn: **4 vCPU, 3.2GB RAM, Hệ điều hành Ubuntu 22.04 LTS (Kernel Linux 5.15)**. Công cụ đo kiểm: **`k6`** và **`wrk`**.

### Bảng So Sánh Hiệu Năng Thực Nghiệm:

| Chỉ số đo kiểm | Không Dùng WAF (Baseline) | Nginx + ModSecurity v3 (Nhúng) | DLU-WAF Enterprise (SPOP) | Đánh Giá Khoa Học |
| :--- | :---: | :---: | :---: | :--- |
| **Thông Lượng Tối Đa (QPS)** | 3,850 req/s | 1,420 req/s | **2,950 req/s** | **DLU-WAF nhanh hơn gấp 2.07 lần** so với Nginx-ModSecurity. |
| **Độ Trễ Trung Bình (Latency)** | 0.85 ms | 4.80 ms | **1.95 ms** | DLU-WAF chỉ làm tăng thêm ~1.1ms độ trễ (mắt người không thể nhận biết). |
| **Độ Trễ Phân Vị (SLA P95)** | 1.80 ms | 12.50 ms | **2.40 ms** | Đạt chuẩn phản hồi thời gian thực của các hệ thống tài chính. |
| **Tài Nguyên CPU khi chịu tải** | 25% | 98% (Nghẽn CPU) | **48%** | Tách rời luồng xử lý giúp CPU phân bổ đều cho cả 4 Cores. |
| **Mức Sử Dụng RAM** | 45 MB | 380 MB (Dễ leak) | **140 MB (Ổn định)** | Nhờ kiến trúc bộ nhớ an toàn (Memory-Safe) của Golang. |
| **Tỷ Lệ Chặn Bắt OWASP Top 10** | 0% (Bị tấn công) | 100% | **100%** | Ngăn chặn hoàn hảo 100% vector tấn công mẫu. |

---

## CHƯƠNG 5: TOÀN BỘ KỊCH BẢN 16 SLIDE THUYẾT TRÌNH ĐỈNH CAO

```
┌────────────────────────────────────────────────────────────────────────┐
│               KỊCH BẢN DIỄN THUYẾT 16 SLIDE CHUẨN MỰC                  │
│       (Có sẵn hình ảnh minh họa, điểm số liệu và lời thoại chi tiết)    │
└────────────────────────────────────────────────────────────────────────┘
```

### SLIDE 1: TRANG TIÊU ĐỀ
* **Tiêu đề lớn:** HỆ THỐNG TƯỜNG LỬA ỨNG DỤNG WEB PHÂN TÁN HIỆU NĂNG CAO DLU-WAF ENTERPRISE
* **Phụ đề:** Nghiên Cứu, Thiết Kế & Triển Khai trên Nền Tảng HAProxy và Coraza SPOA
* **Thông tin:** Sinh viên thực hiện: [Họ và tên] | Giảng viên hướng dẫn: [Tên Thầy/Cô] | Khoa CNTT - Đại học Đà Lạt (DLU)
* **Lời thoại diễn thuyết (Speaker Script):**  
  *"Kính thưa Quý Thầy Cô trong Hội đồng chấm thi và toàn thể các bạn sinh viên, em xin đại diện nhóm nghiên cứu trình bày đề tài tốt nghiệp: DLU-WAF Enterprise. Đây là một giải pháp tường lửa bảo vệ ứng dụng web tự chủ, được thiết kế theo kiến trúc phân tán tách rời nhằm giải quyết bài toán nan giải giữa năng lực phòng thủ toàn diện và hiệu năng xử lý tốc độ dây trong kỷ nguyên số."*

---

### SLIDE 2: TÍNH CẤP THIẾT & NGHẼN CỔ CHAI CỦA WAF TRUYỀN THỐNG
* **Key Visuals:** Biểu đồ tấn công L7 tăng 73%; Sơ đồ so sánh kiến trúc WAF truyền thống.
* **Luận điểm:**  
  1. Chi phí WAF thương mại quá đắt đỏ (hàng chục ngàn USD).  
  2. WAF mã nguồn mở truyền thống (như ModSecurity nhúng) chạy chung tiến trình với Web Server, làm giảm 60% thông lượng và có nguy cơ làm sập web gốc khi nghẽn CPU.
* **Lời thoại:**  
  *"Thưa Thầy Cô, thực tế cho thấy hơn 70% các vụ rò rỉ dữ liệu bắt nguồn từ tầng ứng dụng web. Tuy nhiên, các doanh nghiệp và tổ chức tại Việt Nam đang đứng trước tình thế lưỡng nan: Các giải pháp thương mại thì quá đắt đỏ, trong khi các giải pháp nguồn mở như ModSecurity nhúng trực tiếp vào Web Server lại gây nghẽn cổ chai nghiêm trọng, khiến website bị chậm đi một nửa khi gặp tải lớn. Đó chính là lý do đề tài DLU-WAF ra đời."*

---

### SLIDE 3: GIẢI PHÁP ĐỘT PHÁ - KIẾN TRÚC TÁCH RỜI QUA GIAO THỨC SPOP
* **Key Visuals:** Mô hình HAProxy giao tiếp với Coraza Engine qua Stream Processing Offloading Protocol (SPOP).
* **Luận điểm:**  
  * Tách biệt 100% nhiệm vụ: Gateway chuyên định tuyến tốc độ dây, WAF Daemon chuyên thanh tra luật.
  * Sử dụng giao thức nhị phân SPOP phi phong tỏa (Non-blocking).
* **Lời thoại:**  
  *"Để giải quyết triệt để nút thắt cổ chai đó, giải pháp của chúng em là ứng dụng giao thức SPOP. Thay vì nhúng WAF vào Gateway, HAProxy đóng vai trò như một người điều phối giao thông tốc độ cao, bóc tách header của request và bắn sang động cơ Coraza WAF độc lập qua socket nhị phân. Gateway không bao giờ bị nghẽn CPU, đảm bảo độ trễ gần như tương đương với khi không dùng WAF."*

---

### SLIDE 4: SƠ ĐỒ TOÀN CẢNH HỆ SINH THÁI DLU-WAF
* **Key Visuals:** Sơ đồ 4 khối kiến trúc chi tiết (L4 HAProxy Gateway $\rightarrow$ L7 Coraza SPOA $\rightarrow$ Go Orchestrator Core $\rightarrow$ React 18 SOC Dashboard).
* **Luận điểm:** Tính module hóa cao, khả năng mở rộng quy mô ngang (Horizontal Scalability) không giới hạn.
* **Lời thoại:**  
  *"Hệ sinh thái DLU-WAF được cấu thành từ 4 khối phân nhiệm rõ ràng: Tầng 1 là HAProxy 2.8 xử lý L4, Tầng 2 là Coraza SPOA phân tích L7, Tầng 3 là Backend Golang quản trị nghiệp vụ và nhật ký, và Tầng 4 là Trung tâm điều hành SOC Command Center trên nền tảng React 18 kết nối WebSocket hai chiều."*

---

### SLIDE 5: ĐỘNG CƠ LUẬT AN NINH OWASP CORE RULE SET v4.9.0
* **Key Visuals:** Bộ icon các mối đe dọa (SQLi, XSS, RCE, LFI, Bot Scanner); Cơ chế Anomaly Scoring.
* **Luận điểm:**  
  * Tích hợp trọn vẹn bộ luật toàn cầu CRS v4.9.0 mới nhất.
  * Thuật toán tính điểm dị thường cộng dồn: Triệt tiêu tình trạng chặn nhầm khách hàng thật (False Positives).
* **Lời thoại:**  
  *"Trái tim phòng thủ của DLU-WAF là bộ luật OWASP CRS v4.9.0. Thay vì cơ chế so khớp chuỗi thô sơ, hệ thống áp dụng thuật toán tính điểm dị thường Anomaly Scoring: Mỗi dấu hiệu vi phạm chỉ được cộng điểm rủi ro, và Gateway chỉ kích hoạt lệnh cấm khi tổng điểm vượt ngưỡng an toàn. Điều này giúp loại trừ gần như triệt để hiện tượng cảnh báo giả."*

---

### SLIDE 6: VÁ LỖ HỔNG KHẨN CẤP (VIRTUAL PATCHING) & ZERO-DOWNTIME RELOAD
* **Key Visuals:** Quy trình biên dịch ModSecurity SecRule trên Web $\rightarrow$ Cập nhật tức thời vào RAM trong 0.2s.
* **Luận điểm:** Vá khẩn cấp các lỗ hổng Zero-day trước khi tin tặc kịp khai thác mà không làm gián đoạn hệ thống.
* **Lời thoại:**  
  *"Một trong những tính năng đắt giá nhất của DLU-WAF là Khả năng Vá Lỗ Hổng Ảo. Khi có lỗ hổng mới xuất hiện, đội ngũ quản trị viên có thể nhập luật SecRule trực tiếp trên Dashboard. Hệ thống sẽ tự động biên dịch và nạp nóng vào bộ nhớ của Coraza trong 0.2 giây mà không cần khởi động lại Gateway, đảm bảo dịch vụ khách hàng hoạt động 24/7 liên tục."*

---

### SLIDE 7: PHÒNG THỦ 2 TẦNG (TWO-TIER DEFENSE) & RÀO CHẮN ĐỊA LÝ GEO-FENCING
* **Key Visuals:** Sơ đồ lọc IP Tầng 1 (HAProxy Kernel Map nano-giây) và Tầng 2 (Coraza L7); Bản đồ Geo-Fencing.
* **Luận điểm:**  
  * Chặn đứng IP xấu ngay tại cổng vào ở tầng L4, giảm 90% tải cho WAF Engine.
  * Tích hợp cơ sở dữ liệu MaxMind GeoLite2: Chế độ chặn quốc gia nguy cơ hoặc chế độ 'Chỉ mở cho Việt Nam' (Default-Deny VN Only).
* **Lời thoại:**  
  *"Hệ thống thiết lập cơ chế phòng ngự 2 tầng: Các IP nằm trong danh sách đen sẽ bị triệt tiêu ngay tại tầng L4 của HAProxy trong thời gian vài nano-giây. Ngoài ra, phân hệ Geo-Fencing cho phép quản trị viên khóa toàn bộ lưu lượng ngoài lãnh thổ Việt Nam chỉ bằng một nút bấm, cực kỳ hữu hiệu khi đối phó với các chiến dịch tấn công từ các mạng botnet nước ngoài."*

---

### SLIDE 8: BẢO MẬT NỘI TẠI & PHÂN HỆ ĐỊNH DANH (ZERO-TRUST IDENTITY)
* **Key Visuals:** Mô hình băm BCrypt Cost 12, Anti-Brute-Force Lockout, Adaptive CAPTCHA (Cloudflare Turnstile + Math Puzzle).
* **Luận điểm:**  
  * Mã hóa mật khẩu hiện đại kèm cơ chế nâng cấp ngầm (Transparent Migration).
  * Chống tấn công dò quét từ điển: Khóa IP sau 5 lần sai, trễ nhân tạo 800ms.
  * Phân quyền RBAC 3 vai trò: SuperAdmin, SecOps Analyst, Security Auditor.
* **Lời thoại:**  
  *"Bảo mật cho chính hệ thống quản trị là ưu tiên hàng đầu. Chúng em áp dụng chuẩn mã hóa BCrypt Cost 12, cơ chế chống dò quét mật khẩu đa lớp kết hợp độ trễ nhân tạo chống timing attacks, và hệ thống phân quyền 3 tầng đảm bảo nguyên tắc đặc quyền tối thiểu (Least Privilege)."*

---

### SLIDE 9: ĐỘT PHÁ SÁNG TẠO: DUAL-CHANNEL AUTHENTICATION KHÔNG RÒ RỈ
* **Key Visuals:** Sơ đồ tương tác giữa Telegram Bot (Khớp số 1 trong 3) và ứng dụng Google Authenticator (TOTP 30s).
* **Luận điểm:**  
  * Triệt tiêu rủi ro rò rỉ Telegram Bot Token: Telegram chỉ là kênh khớp số thị giác (Visual Number Matching).
  * Mã xác thực tối hậu là TOTP Offline (RFC 6238) sinh trên chip điện thoại, không đi qua Internet.
* **Lời thoại:**  
  *"Đây là đóng góp học thuật rất sáng tạo của đề tài: Để ngăn chặn nguy cơ rò rỉ mã OTP nếu máy chủ Telegram của bên thứ ba bị xâm nhập, chúng em xây dựng mô hình Xác Thực Đa Kênh: Telegram chỉ gửi 3 nút số ngẫu nhiên để người dùng đối chiếu với con số đang hiện trên màn hình máy tính. Còn mã PIN 6 số là thuật toán TOTP chạy Offline hoàn toàn trong ứng dụng Google Authenticator. Dù hacker có đọc trộm được toàn bộ tin nhắn Telegram cũng bất khả thi trong việc chiếm quyền đăng nhập."*

---

### SLIDE 10: TRUNG TÂM GIÁM SÁT ĐIỀU HÀNH AN NINH (SOC DASHBOARD)
* **Key Visuals:** Ảnh chụp giao diện Dashboard phong cách Cyberpunk Dark Mode; Bản đồ Threat Actor GeoIP; Đồng hồ QPS, Latency.
* **Luận điểm:** Trải nghiệm điều hành chuyên nghiệp, đẩy dữ liệu trực tiếp qua WebSocket, âm thanh cảnh báo an ninh thời gian thực.
* **Lời thoại:**  
  *"Giao diện điều hành của DLU-WAF được thiết kế theo tiêu chuẩn SOC Command Center hiện đại. Toàn bộ thông số lưu lượng, biểu đồ tấn công và tọa độ kẻ xâm nhập trên bản đồ thế giới đều được cập nhật theo thời gian thực qua kết nối WebSocket song công, mang lại trải nghiệm quan sát trực quan nhất cho chuyên viên an ninh mạng."*

---

### SLIDE 11: PHÂN HỆ ĐIỀU TRA PHÁP CHỨNG SỐ (THREAT FORENSICS ULTRA)
* **Key Visuals:** Modal điều tra chi tiết: Trình soi Payload 4 chế độ (Decoded, Raw, Hex Dump, Highlighter); Hồ sơ Attacker Dossier.
* **Luận điểm:** Hỗ trợ điều tra viên số phân tích chính xác bản chất mã độc và nút 1-chạm đưa IP vào danh sách đen.
* **Lời thoại:**  
  *"Khi một cuộc tấn công bị chặn lại, phân hệ Threat Forensics sẽ bóc tách toàn bộ gói tin vi phạm: từ mã luật CRS, điểm anomaly score, cho đến việc hiển thị payload ở dạng Hex Dump và Bộ tô màu cú pháp. Chuyên viên SOC chỉ cần bấm 1 nút là có thể lập tức cô lập kẻ tấn công hoặc đưa tham số vào danh sách bỏ qua nếu phát hiện cảnh báo giả."*

---

### SLIDE 12: QUẢN TRỊ VÒNG ĐỜI LOG & CHỐNG PHÌNH ĐĨA (SAFE TAIL TRUNCATION)
* **Key Visuals:** Thuật toán Ring Buffer tự động cắt tỉa audit.log khi vượt 50MB; Tự động dọn dẹp SQLite.
* **Luận điểm:** Đảm bảo hệ thống vận hành liên tục 24/7/365 mà không bao giờ bị sập do tràn ổ cứng.
* **Lời thoại:**  
  *"Trong các hệ thống thực tế, file audit log thường phình to hàng chục Gigabyte làm sập máy chủ. DLU-WAF giải quyết triệt để vấn đề này bằng tiến trình Log Retention Daemon: Hệ thống liên tục đo dung lượng và tự động cắt tỉa file audit.log theo thuật toán Ring Buffer khi vượt quá 50MB, đồng thời dọn dẹp SQLite định kỳ để bảo vệ tài nguyên đĩa cứng vĩnh viễn."*

---

### SLIDE 13: ĐÁNH GIÁ THỰC NGHIỆM & ĐO KIỂM HIỆU NĂNG
* **Key Visuals:** Biểu đồ so sánh Throughput (2,950 QPS vs 1,420 QPS) và Latency (1.95ms vs 4.80ms); Kết quả chạy `k6`.
* **Luận điểm:** Chứng minh trên thực nghiệm khoa học: DLU-WAF nhanh hơn gấp 2 lần ModSecurity truyền thống và giữ độ trễ dưới 2.4ms.
* **Lời thoại:**  
  *"Qua các bài kiểm thử tải khắt khe với k6 và wrk, DLU-WAF đạt thông lượng xử lý hơn 2.950 QPS trên máy ảo khiêm tốn, vượt trội gấp đôi so với Nginx-ModSecurity v3, trong khi độ trễ chỉ tăng thêm 1.1ms. Kết quả thực nghiệm này khẳng định tính ưu việt vượt bậc của kiến trúc phân tán SPOP."*

---

### SLIDE 14: TIÊU CHUẨN TUÂN THỦ & BÁO CÁO AN NINH (ISO 27001 / SOC 2)
* **Key Visuals:** Nhật ký Admin Audit Trail; Mẫu Báo cáo An ninh Tổng kết (Executive Security Report).
* **Luận điểm:** Đảm bảo tính toàn vẹn, tính bất biến, không thể chối bỏ trách nhiệm và sẵn sàng cho các kỳ kiểm toán an ninh định kỳ.
* **Lời thoại:**  
  *"Hệ thống tuân thủ nghiêm ngặt các tiêu chuẩn kiểm toán quốc tế ISO 27001 và SOC 2. Mọi thao tác thêm bớt rule hay đăng nhập đều được lưu vào nhật ký Admin Audit Trail chống chối bỏ. Hệ thống cũng cho phép xuất báo cáo an ninh chuyên nghiệp phục vụ đánh giá an toàn thông tin định kỳ của doanh nghiệp."*

---

### SLIDE 15: HẠN CHẾ CỦA ĐỀ TÀI & ĐỊNH HƯỚNG TƯƠNG LAI
* **Key Visuals:** Lộ trình nâng cấp: Tích hợp AI/ML Isolation Forest; Hỗ trợ cụm phân tán High Availability với VRRP/Keepalived.
* **Luận điểm:** Đánh giá trung thực phạm vi nghiên cứu và đề xuất các hướng mở rộng có giá trị khoa học cao.
* **Lời thoại:**  
  *"Nhìn nhận một cách khách quan, hệ thống hiện tại chủ yếu dựa trên bộ luật chữ ký Signature-based và chưa hỗ trợ thanh tra sâu các payload mã hóa đặc thù như gRPC. Hướng phát triển tiếp theo của nhóm là ứng dụng mô hình học máy Isolation Forest để chấm điểm rủi ro hành vi bất thường và xây dựng cụm High Availability đa vùng."*

---

### SLIDE 16: KẾT LUẬN & PHIÊN HỎI ĐÁP (Q&A)
* **Key Visuals:** Tóm tắt 3 giá trị cốt lõi: Tự Chủ Công Nghệ - Hiệu Năng Vượt Trội - Bảo Mật Đa Tầng.
* **Lời thoại bế mạc:**  
  *"Tóm lại, đề tài DLU-WAF Enterprise đã hoàn thành xuất sắc mục tiêu đề ra: Xây dựng thành công một giải pháp tường lửa ứng dụng web toàn diện, hiệu năng cao, chi phí 0 đồng nhưng đạt độ tin cậy và chất lượng thực tế tương đương các giải pháp doanh nghiệp. Em xin chân thành cảm ơn Quý Thầy Cô trong Hội đồng đã chú ý lắng nghe, và em rất mong nhận được những câu hỏi cũng như ý kiến đóng góp quý báu từ Quý Thầy Cô!"*

---

## CHƯƠNG 6: CẨM NANG PHẢN BIỆN HỘI ĐỒNG CHẤM THI (DEFENSE Q&A)

Dưới đây là 8 câu hỏi "hóc búa" nhất mà các Thầy Cô trong Hội đồng An toàn thông tin thường đặt ra, kèm theo câu trả lời mẫu đạt điểm A+:

### Câu hỏi 1: Tại sao em không dùng Nginx mà lại chọn HAProxy làm Reverse Proxy Gateway?
* **Trả lời điểm 10:**  
  *"Dạ thưa Thầy/Cô, Nginx là một Web Server tuyệt vời, nhưng về năng lực Gateway Reverse Proxy chuyên dụng ở tầng L4/L7 thì HAProxy tối ưu hơn rất nhiều. HAProxy có giao thức SPOP chuẩn hóa được tích hợp sẵn từ nhân, cơ chế quản lý bảng nhớ ACL Map ở cấp độ nano-giây, và khả năng cấu hình Zero-Downtime Reload mượt mà hơn. Việc dùng HAProxy giúp chúng em tách biệt hoàn toàn tầng định tuyến mạng và tầng thanh tra an ninh."*

### Câu hỏi 2: Giao tiếp giữa HAProxy và Coraza qua socket mạng có làm chậm hệ thống so với việc gọi trực tiếp trong RAM không?
* **Trả lời điểm 10:**  
  *"Dạ thưa Thầy/Cô, việc giao tiếp qua socket cục bộ (Local Socket) làm tăng độ trễ mạng khoảng 0.2ms. Tuy nhiên, nó mang lại một lợi thế khổng lồ về mặt kiến trúc: Nó giải phóng Gateway khỏi việc xử lý biểu thức chính quy (Regex) nặng nề của WAF. Trong khi ModSecurity nhúng làm nghẽn tiến trình Nginx và làm giảm 60% thông lượng, thì kiến trúc phân tán SPOP của Coraza cho phép tận dụng tối đa đa nhân CPU (Multi-core scaling). Kết quả thực nghiệm đo bằng k6 đã chứng minh DLU-WAF đạt 2.950 QPS, cao hơn gấp đôi so với ModSecurity nhúng."*

### Câu hỏi 3: Nếu máy chủ Telegram bị sập hoặc mất kết nối Internet, Quản trị viên có đăng nhập vào Dashboard được không?
* **Trả lời điểm 10:**  
  *"Dạ thưa Thầy/Cô, đây là kịch bản dự phòng lỗi (Failover Design) đã được chúng em tính toán: Telegram chỉ là một trong các kênh xác thực. Khi không có kết nối Internet ngoài, Quản trị viên hoàn toàn có thể đăng nhập bằng hình thức Password kết hợp mã 2FA TOTP (Google Authenticator) hoặc Quét mã QR nội bộ trong mạng LAN. Hệ thống hoàn toàn tự chủ và không bị tê liệt khi dịch vụ bên thứ ba gián đoạn."*

### Câu hỏi 4: Khi bị tấn công với lưu lượng cực lớn, file audit.log có làm tràn ổ cứng máy ảo không?
* **Trả lời điểm 10:**  
  *"Dạ thưa Thầy/Cô, hoàn toàn không thể tràn đĩa được ạ. Chúng em đã xây dựng tiến trình Log Retention Daemon chạy nền liên tục. Khi kích thước file audit.log chạm ngưỡng 50MB, hệ thống lập tức kích hoạt cơ chế Safe Tail Truncation dựa trên thuật toán Ring Buffer, chỉ giữ lại các bản ghi mới nhất và giải phóng phần dữ liệu cũ. Cơ chế này đảm bảo ổ cứng luôn được bảo vệ 24/7."*

### Câu hỏi 5: Nếu kẻ tấn công đổi User-Agent và dùng IP Việt Nam giả mạo (Fake IP qua Proxy) thì Geo-Fencing có chặn được không?
* **Trả lời điểm 10:**  
  *"Dạ thưa Thầy/Cô, Geo-Fencing chỉ là Tầng lọc thô ban đầu dựa trên địa chỉ IP thực của kết nối TCP. Nếu kẻ tấn công dùng VPN/Proxy tại Việt Nam để lọt qua Tầng 1, gói tin của hắn vẫn bắt buộc phải đi qua Tầng 2 là Động cơ Coraza L7. Tại đây, bộ luật OWASP CRS v4.9.0 sẽ phân tích sâu chuỗi payload tấn công (SQLi, XSS) và chặn đứng hắn ở mã lỗi HTTP 403. Đây chính là giá trị cốt lõi của mô hình Phòng thủ 2 tầng (Two-Tier Defense)."*

---
*Tài liệu được tổng hợp hoàn chỉnh từ mã nguồn thực tế của dự án DLU-WAF Enterprise.*
