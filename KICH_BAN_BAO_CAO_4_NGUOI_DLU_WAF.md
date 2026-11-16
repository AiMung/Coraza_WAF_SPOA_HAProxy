# KỊCH BẢN BÁO CÁO & PHÂN CÔNG 4 NGƯỜI (MỪNG - HOÀNG - THIỆN - PHONG)
## HỆ THỐNG DLU-WAF ENTERPRISE · TRƯỜNG ĐẠI HỌC ĐÀ LẠT
**Tổng thời lượng:** 15 phút trình bày (Lý thuyết + Demo) + 5 phút phản biện Hội đồng.

---

## 👥 BẢNG PHÂN CÔNG CÔNG VIỆC & VAI TRÒ (WORK BREAKDOWN)

| Thành viên | Vai Trò Đảm Nhiệm Trong Dự Án | Nội Dung Thuyết Minh & Phụ Trách Demo |
|:---|:---|:---|
| **1. MỪNG**<br>*(Nhóm trưởng)* | • Thiết kế Kiến trúc tổng thể hệ thống (System Architecture)<br>• Phát triển Go Backend Core & Tích hợp SPOP v2.0<br>• Xây dựng chuẩn bảo mật ISO 27001 & SOC 2 | • **Mở đầu & Đặt vấn đề** cấp bách của An toàn thông tin<br>• **Tác hại của tấn công mạng Tầng 7 (Layer 7)**<br>• **Khái niệm WAF, HAProxy, SPOE/SPOA**<br>• **Demo:** Tab Overview (SOC Telemetry) & Executive Report |
| **2. HOÀNG** | • Nghiên cứu & Cấu hình HAProxy Reverse Proxy Gateway<br>• Phân hệ IP Access Control & Geo-Fencing L4<br>• Bộ điều phối vòng đời TTL Auto-unban | • **Kiến trúc Gateway & Fast-Path Layer 4**<br>• **Nguyên lý Tri-State WAF** (Prevention / Detection / Bypass)<br>• **Demo:** Tab Protected Sites & Tab IP Access Control (TTL 20s) |
| **3. THIỆN** | • Nghiên cứu Engine Coraza Golang & OWASP CRS 4.0<br>• Giải thuật tính điểm bất thường Anomaly Scoring<br>• Cơ chế triệt tiêu cảnh báo giả Target-Specific Exclusion | • **Nguyên lý 5 Phase kiểm định & OWASP CRS 4.0**<br>• **Vấn đề Cảnh báo giả (False Positive)** trong thực tế<br>• **Demo:** Kịch bản tấn công SQLi $\rightarrow$ 403, Deep Forensic Hex Dump & Tạo ngoại lệ tham số |
| **4. PHONG** | • Phát triển mô-đun Bot Shield (Autonomous JS Challenge)<br>• Bộ biên dịch Virtual Patching (Custom SecRules)<br>• Webhook Dispatcher Telegram & Web Terminal CLI | • **Phòng chống Bot/DDoS không dùng CAPTCHA phiền toái**<br>• **Kỹ thuật vá lỗ hổng khẩn cấp (Virtual Patching CVE)**<br>• **Demo:** Tab Custom Rules, Bot Shield, Telegram Alert, Web Terminal CLI |

---

## 🎙️ KỊCH BẢN CHI TIẾT & LỜI DẪN CHUYỂN TIẾP (TRANSITIONS)

```
┌────────────────────────────────────────────────────────────────────────┐
│  MỪNG (00:00 - 03:30) ──► HOÀNG (03:30 - 06:30)                        │
│  [Đặt Vấn Đề + Cơ Sở WAF]   [Gateway HAProxy + L4 IP TTL]              │
│                                                                        │
│  THIỆN (06:30 - 10:30) ──► PHONG (10:30 - 13:30) ──► MỪNG (13:30 - 15:00)│
│  [L7 Coraza + Forensic]     [Bot + Virtual Patching] [Executive Report]│
└────────────────────────────────────────────────────────────────────────┘
```

---

### PHẦN 1: MỞ ĐẦU, BỐI CẢNH & CƠ SỞ KHOA HỌC (00:00 - 03:30)
**Người trình bày:** **MỪNG** *(Nhóm trưởng)*

#### 1. Đặt vấn đề & Tác hại của Tấn công Tầng 7 (00:00 - 01:30)
> *"Kính thưa quý Thầy Cô trong Hội đồng chấm đồ án tốt nghiệp! Em tên là **Nguyễn Ái Mừng**, đại diện nhóm nghiên cứu gồm 4 thành viên: em, bạn **Hoàng**, bạn **Thiện** và bạn **Phong**. Hôm nay, nhóm chúng em xin được báo cáo đề tài: **'Nghiên cứu và Xây dựng Hệ thống Tường lửa Ứng dụng Web DLU-WAF Enterprise dựa trên kiến trúc phân tách HAProxy và Coraza SPOA'**.
> 
> Thưa Thầy Cô, trong kỷ nguyên số hóa, các hệ thống web của cơ quan, trường học và doanh nghiệp liên tục trở thành mục tiêu của các cuộc tấn công mạng nguy hiểm. 
> 
> Nhiều người thường nhầm lẫn rằng: Chỉ cần cài Tường lửa mạng (Network Firewall L3/L4 như pfSense hay IPTables) là hệ thống đã an toàn. Nhưng thực tế, **Network Firewall hoàn toàn 'mù' trước các tấn công Tầng 7 (Application Layer)**. Kẻ tấn công gửi mã độc SQL Injection, Cross-Site Scripting (XSS) hay Remote Code Execution qua chính cổng 80 và 443 hợp lệ. 
> 
> Hậu quả của tấn công Tầng 7 là khôn lường:
> - **Rò rỉ toàn bộ cơ sở dữ liệu** thông tin người dùng và bí mật kinh doanh.
> - **Thay đổi giao diện trang chủ (Defacement)**, phá hủy uy tín của đơn vị.
> - **Chiếm quyền điều khiển máy chủ (RCE)** để biến server thành mạng máy tính ma đào coin hoặc tấn công đơn vị khác.
> 
> Đó chính là lý do vì sao một hệ thống **WAF chuyên dụng** là lá chắn bắt buộc phải có!"*

#### 2. WAF là gì? HAProxy, SPOE, SPOA và SPOP v2.0 là gì? (01:30 - 03:00)
> *"Vậy WAF là gì? **WAF (Web Application Firewall)** là tường lửa chuyên biệt giám sát, lọc và chặn đứng các luồng traffic độc hại đi vào và đi ra khỏi ứng dụng web.
> 
> Tuy nhiên, các giải pháp WAF truyền thống (như ModSecurity cài nhúng trong Nginx) có nhược điểm chí mạng: WAF dùng chung CPU và RAM của web server. Khi bị tấn công dữ dội, WAF ngốn sạch tài nguyên và kéo sập luôn cả trang web!
> 
> Để khắc phục, nhóm chúng em ứng dụng **Kiến trúc phân tách hiện đại bậc nhất hiện nay**:
> 1. **HAProxy:** Đóng vai trò là Reverse Proxy Gateway siêu tốc, chịu tải hàng triệu kết nối mạng.
> 2. **SPOE (Stream Processing Offload Engine):** Là module tích hợp sẵn trong HAProxy, cho phép chuyển giao nhiệm vụ phân tích gói tin nặng nhọc ra bên ngoài.
> 3. **SPOA (Stream Processing Offload Agent):** Là một tiến trình dịch vụ độc lập viết bằng **Golang** chạy bộ máy **OWASP Coraza WAF**.
> 4. **Giao thức SPOP v2.0:** Là ngôn ngữ giao tiếp nhị phân siêu tốc kết nối HAProxy và Coraza qua cổng TCP nội bộ, đạt độ trễ phản hồi chỉ dưới **4 mili-giây**!
> 
> Dự án **DLU-WAF Enterprise** của chúng em tích hợp toàn diện kiến trúc này cùng trung tâm điều hành SOC trực quan, bộ luật OWASP CRS 4.0 và giải thuật triệt tiêu cảnh báo giả."*

#### 3. Câu dẫn chuyển giao sang bạn HOÀNG (03:00 - 03:30)
> *(Rê chuột mở màn hình Dashboard, quay sang bạn Hoàng)*
> *"Để giúp Thầy Cô hiểu rõ hơn về cách thức Gateway HAProxy tiếp nhận kết nối, điều phối VHost và ngăn chặn tức thì ở Tầng Mạng Layer 4, em xin trân trọng kính mời bạn **Hoàng** sẽ tiếp nối phần trình bày và demo phân hệ Gateway ạ!"*

---

### PHẦN 2: GATEWAY ĐIỀU PHỐI & PHÒNG THỦ TẦNG MẠNG LAYER 4 (03:30 - 06:30)
**Người trình bày:** **HOÀNG**

#### 1. Thuyết minh Kiến trúc Gateway & Fast-Path Layer 4 (03:30 - 04:30)
> *"Em xin cảm ơn bạn Mừng! Kính thưa Thầy Cô, em là **Hoàng**. Trong dự án này, em đảm nhiệm nghiên cứu phân hệ Gateway HAProxy, điều phối VHost và chính sách kiểm soát IP.
> 
> Điểm cốt lõi đầu tiên trong kiến trúc của chúng em là **Cơ chế thẩm định nhanh Fast-Path tại Layer 4**:
> - Nếu một kẻ tấn công liên tục vi phạm, chúng ta không nên lãng phí tài nguyên CPU của Coraza WAF để giải mã từng câu lệnh HTTP của hắn.
> - Thay vào đó, HAProxy sẽ kiểm tra ngay bảng địa chỉ IP trong bộ nhớ RAM (`blacklist.ips`). Nếu IP nằm trong danh sách đen, HAProxy ngắt kết nối ngay tại Tầng mạng với **độ trễ xấp xỉ 0ms**."*

#### 2. Demo Tab Protected Sites & IP Access Control (04:30 - 06:00)
> *(Hoàng thực hiện thao tác trên màn hình)*
> 
> **Thao tác 1 (Tab Protected Sites):**
> *"Kính mời Thầy Cô quan sát trên màn hình, đây là phân hệ **Protected Sites**. 
> - Hệ thống có thể bảo vệ cùng lúc nhiều tên miền (Multi-Domain) khác nhau.
> - Mỗi site được thiết lập độc lập 3 chế độ: **Prevention** (Chặn đứng), **Detection** (Ghi log đánh giá) và **Bypass** (Bảo trì).
> - Em xin bấm nút **'Kiểm Thử WAF Trực Tiếp' (WAF Probe)**: Hệ thống bắn thử một payload an toàn và trả về kết quả ngay lập tức: Mã HTTP 403 Forbidden, thời gian phản hồi chỉ 4ms!"*
> 
> **Thao tác 2 (Tab IP Access Control - TTL 20s):**
> *"Tiếp theo, em xin chuyển sang phân hệ **IP Access Control**.
> - Vấn đề lớn nhất của các WAF thông thường là cấm IP vĩnh viễn, dẫn đến việc danh sách đen ngày càng phình to và vô tình cấm nhầm IP động của khách hàng sau khi modem khởi động lại.
> - Nhóm chúng em đã phát minh cơ chế **TTL Lifecycle Engine (Time-to-Live)**.
> - Em xin bấm vào **Council Demo** $\rightarrow$ chọn kịch bản **Ban IP 20s** $\rightarrow$ Kích hoạt cấm IP `192.168.246.100`.
> - Thầy Cô có thể thấy: Trên bảng Blacklist xuất hiện thanh **đồng hồ đếm ngược trực tiếp 20s... 15s... 5s... 0s**. Khi hết 20 giây, quy tắc tự động biến mất và giải phóng IP hoàn toàn mà không cần quản trị viên can thiệp!"*

#### 3. Câu dẫn chuyển giao sang bạn THIỆN (06:00 - 06:30)
> *(Hoàng kết thúc phần mình và mời Thiện)*
> *"Sau khi các gói tin đã vượt qua được tầng thẩm định mạng L4, luồng dữ liệu sẽ đi vào 'trái tim' của hệ thống — Bộ máy phân tích Tầng 7 Coraza WAF. Sau đây, em xin mời bạn **Thiện** sẽ trình diễn cơ chế phân tích 5 Phase, giả lập tấn công thực tế và giải pháp đột phá triệt tiêu cảnh báo giả ạ!"*

---

### PHẦN 3: ENGINE CORAZA WAF, ĐIỀU TRA PHÁP CHỨNG & TRIỆT TIÊU FALSE POSITIVE (06:30 - 10:30)
**Người trình bày:** **THIỆN**

#### 1. Thuyết minh Nguyên lý 5 Phase & Anomaly Scoring OWASP CRS (06:30 - 07:30)
> *"Em xin cảm ơn bạn Hoàng! Kính thưa Thầy Cô, em tên là **Thiện**. Em phụ trách nghiên cứu bộ máy Engine Coraza WAF Golang và bộ luật tiêu chuẩn toàn cầu OWASP Core Rule Set 4.0.
> 
> Bộ máy Coraza thẩm định từng gói tin qua **5 Phase tuần tự**:
> 1. **Phase 1:** Quét Request Headers (phát hiện SQLi trong User-Agent/Cookie).
> 2. **Phase 2:** Quét Request Body (giải mã JSON, Multipart Form, phát hiện XSS, SQLi, LFI).
> 3. **Phase 3 & 4:** Quét Response Headers và Body để chống rò rỉ dữ liệu thẻ tín dụng hoặc lỗi hệ thống (Data Leakage).
> 4. **Phase 5:** Logging phục vụ pháp chứng.
> 
> Điểm đặc biệt là Coraza áp dụng giải thuật **Anomaly Scoring (Cộng dồn điểm rủi ro)**. Mỗi vi phạm sẽ bị cộng điểm tùy mức độ Critical, High hay Medium. Chỉ khi tổng điểm vượt ngưỡng $\ge 5$, WAF mới trả về phán quyết Chặn, giúp giảm thiểu tối đa tình trạng chặn nhầm."*

#### 2. Demo Tấn công SQLi & Bắn Bot Telegram Realtime (07:30 - 08:30)
> *(Thiện thực hiện thao tác)*
> *"Bây giờ, em xin phép giả lập một cuộc tấn công thực tế:
> - Em gửi payload SQL Injection: `id=1' UNION SELECT 1,2,table_name FROM information_schema.tables--`.
> - Ngay lập tức, màn hình trả về lỗi **HTTP 403 Forbidden** do Rule CRS #942100 kích hoạt.
> - Đồng thời, kính mời Thầy Cô nhìn sang cửa sổ **Telegram**: Bot an ninh `@ITDLUPanel_alert_bot` đã gửi ngay tin nhắn báo động màu đỏ rực vào nhóm điều hành, nêu rõ IP thủ phạm, quốc gia Việt Nam và payload vi phạm!"*

#### 3. Demo Tab Interception Logs & Tạo Ngoại Lệ Tham Số 1-Chạm (08:30 - 10:00)
> *(Thiện mở menu Interception Logs)*
> *"Em xin chuyển sang phân hệ **Interception Logs**:
> 1. Bấm mở bản ghi tấn công vừa rồi: Công cụ **Deep Forensic Inspector** cho phép chuyên gia an ninh chuyển đổi xem payload dạng **Decoded**, **Raw**, và đặc biệt là bảng mã **Hex Dump** để vạch trần các thủ thuật né tránh WAF tinh vi.
> 2. Bấm xem **Attacker Dossier**: Hệ thống trích xuất ngay toàn bộ hồ sơ kẻ tấn công, lịch sử vi phạm và tần suất nhắm vào từng mục tiêu.
> 3. **ĐIỂM ĐỘT PHÁ NHẤT CỦA ĐỒ ÁN — XỬ LÝ CẢNH BÁO GIẢ (FALSE POSITIVE):**
>    - Thưa Thầy Cô, nếu một tính năng của khách hàng (ví dụ: nhập mô tả sản phẩm có ký tự lạ) bị WAF chặn nhầm, các hệ thống cũ buộc phải tắt bỏ cả Rule ID đó, tạo nên lỗ hổng nguy hiểm.
>    - DLU-WAF giải quyết bài toán này bằng cơ chế **Target-Specific Rule Exclusion**:
>    - Em bấm **'Tạo Ngoại Lệ'** $\rightarrow$ chọn loại trừ chính xác tham số `ARGS:content` trên đường dẫn `/shop.html`.
>    - WAF biên dịch ra lệnh `ctl:ruleRemoveTargetById` và Hot-Reload tức thì không gián đoạn dịch vụ. Nghiệp vụ của người dùng đi qua bình thường nhưng quy tắc đó vẫn bảo vệ 100% cho các trang web còn lại!
>    - Em mở Drawer danh sách ngoại lệ và trình diễn thêm tính năng **Xóa hàng loạt (Bulk Delete)** để khôi phục luật nhanh chóng."*

#### 4. Câu dẫn chuyển giao sang bạn PHONG (10:00 - 10:30)
> *(Thiện quay sang bạn Phong)*
> *"Để mở rộng khả năng phòng thủ chống lại các cuộc tấn công tự động của Botnet, tấn công từ chối dịch vụ DoS và tính năng vá lỗ hổng ảo khẩn cấp, em xin mời bạn **Phong** sẽ trình bày phân hệ Bot Shield, Custom Rules và Web Terminal CLI ạ!"*

---

### PHẦN 4: PHÒNG THỦ BOT, VÁ LỖ HỔNG ẢO & ĐIỀU HÀNH CLI (10:30 - 13:30)
**Người trình bày:** **PHONG**

#### 1. Thuyết minh Chống Bot không dùng CAPTCHA & Vá Lỗ Hổng Ảo (10:30 - 11:30)
> *"Em xin cảm ơn bạn Thiện! Kính thưa Thầy Cô, em là **Phong**. Em phụ trách nghiên cứu mô-đun Bot Defense, Custom Rules (Virtual Patching) và các kênh cảnh báo tích hợp.
> 
> Trong thực tế, các cuộc tấn công dò quét mật khẩu (Brute-force) hay cào dữ liệu đều do Bot tự động thực hiện. Tuy nhiên, nếu bắt người dùng phải bấm chọn các hình CAPTCHA xe buýt, đèn đỏ thì sẽ làm trải nghiệm người dùng rất tồi tệ.
> 
> Nhóm chúng em đã nghiên cứu và ứng dụng cơ chế **Autonomous JavaScript Challenge**:
> - Khi phát hiện lưu lượng truy cập bất thường, WAF gửi một thuật toán Proof-of-Work siêu nhỏ về client.
> - Trình duyệt của con người tự động giải trong 0.2 giây và nhận Cookie xác thực (HMAC Clearance Token) để vào web êm ru.
> - Các con Bot cào dữ liệu bằng tool (như curl hay python) không chạy được JS sẽ bị chặn đứng ngay ngoài cửa!"*

#### 2. Demo Tab Bot Shield, Custom Rules & Web Terminal (11:30 - 13:00)
> *(Phong thực hiện thao tác)*
> 
> **Thao tác 1 (Tab Custom Rules & Virtual Patching):**
> *"Em xin mở menu **Custom Rules**:
> - Khi một lỗ hổng bảo mật 0-day mới (như Log4j) xuất hiện mà lập trình viên chưa kịp sửa mã nguồn, WAF có thể thực hiện **Vá ảo (Virtual Patching)** trong 30 giây.
> - Hệ thống hỗ trợ cả chế độ **Wizard trực quan** cho người mới và chế độ **Raw ModSecurity SecRule** chuẩn RFC.
> - Hệ thống tích hợp **Live Syntax Checker** bắt lỗi cú pháp đỏ ngay nếu gõ sai, và có sẵn **Rule Simulator** để kiểm thử payload trực tiếp trước khi áp dụng."*
> 
> **Thao tác 2 (Tab Web Terminal CLI):**
> *"Em xin mở menu **Web Terminal CLI**:
> - Đây là công cụ console nhúng độc đáo dành riêng cho Quản trị viên cấp cao (SuperAdmin).
> - Em gõ lệnh `dluwaf stats` $\rightarrow$ hiển thị bảng chỉ số hệ thống.
> - Gõ lệnh `dluwaf rules` $\rightarrow$ hiển thị danh sách các luật đang hoạt động.
> - Quản trị viên có thể điều hành cứu hộ hệ thống trực tiếp trên trình duyệt mà không cần mở cổng SSH ra ngoài Internet, hạn chế tối đa nguy cơ bị quét cổng."*

#### 3. Câu dẫn chuyển giao về lại bạn MỪNG (13:00 - 13:30)
> *(Phong quay sang bạn Mừng)*
> *"Để tổng kết lại toàn bộ kết quả nghiên cứu và trình chiếu Báo cáo An ninh Quản trị theo chuẩn kiểm toán ISO 27001, em xin kính mời Nhóm trưởng bạn **Nguyễn Ái Mừng** sẽ tiếp nối phần kết luận của nhóm ạ!"*

---

### PHẦN 5: BÁO CÁO EXECUTIVE REPORT & TỔNG KẾT BẢO VỆ (13:30 - 15:00)
**Người trình bày:** **MỪNG** *(Nhóm trưởng)*

#### 1. Demo Executive Security Report chuẩn ISO 27001 (13:30 - 14:15)
> *(Mừng thao tác trên màn hình)*
> *"Em xin cảm ơn bạn Phong! Kính thưa quý Thầy Cô trong Hội đồng!
> 
> Một hệ thống an ninh doanh nghiệp thực thụ không chỉ dừng lại ở việc kỹ thuật bên dưới, mà phải có khả năng báo cáo chiến lược cho Ban Giám đốc và đoàn kiểm toán an toàn thông tin.
> 
> Em xin bấm vào nút **Executive Report** trên thanh Header:
> - Hệ thống tự động phân tích và xếp hạng an ninh của tổ chức đạt **Grade A+ ENTERPRISE ZERO-TRUST**.
> - Đánh giá chi tiết mức độ tuân thủ theo các tiêu chuẩn quốc tế **ISO 27001 và SOC 2 Type II**.
> - Em bấm nút **'In / Xuất Báo Cáo PDF'**: Trình duyệt lập tức hiển thị bản in trang trọng chuẩn văn bản hành chính doanh nghiệp, có đầy đủ logo Đại học Đà Lạt, dấu mộc xác nhận và chữ ký của Trưởng phòng SOC và Giám đốc CNTT."*

#### 2. Kết luận & Mời Hội đồng phản biện (14:15 - 15:00)
> *"Kính thưa quý Thầy Cô trong Hội đồng!
> 
> Qua 15 phút vừa rồi, nhóm 4 người chúng em đã trình diễn trọn vẹn đề tài **DLU-WAF Enterprise**:
> 1. Giải quyết triệt để bài toán hiệu năng nhờ kiến trúc phân tách **HAProxy + Coraza Golang SPOP v2.0**.
> 2. Đột phá trong giải pháp **triệt tiêu cảnh báo giả Target-Specific Rule Exclusion**.
> 3. Tự động hóa vận hành với **TTL Auto-unban**, **Chống Bot thông minh** và **Báo động tức thời qua Telegram**.
> 4. Toàn bộ mã nguồn đã được đóng gói chuẩn **Docker Container Production-Ready** với tài liệu hướng dẫn và bộ test tự động 55 bài kiểm thử đạt 100%.
> 
> Nhóm chúng em xin gửi lời cảm ơn chân thành và sâu sắc nhất tới quý Thầy Cô trong Khoa Công nghệ Thông tin - Trường Đại học Đà Lạt đã tận tình chỉ dạy và định hướng cho chúng em trong suốt quá trình thực hiện đồ án!
> 
> Chúng em xin trân trọng kính mời quý Thầy Cô đặt câu hỏi phản biện để nhóm có cơ hội làm rõ hơn các khía cạnh học thuật của đề tài ạ!"*

---

## 💡 BẢNG TỔNG KẾT PHÂN CÔNG TRẢ LỜI CÂU HỎI PHẢN BIỆN (5 PHÚT Q&A)

| Lĩnh Vực Câu Hỏi Của Hội Đồng | Người Xung Phong Trả Lời | Gợi Ý Câu Trả Lời Trọng Tâm |
|:---|:---:|:---|
| **Kiến trúc, Hiệu năng, Độ trễ, Tại sao chọn mô hình này?** | **MỪNG** | Nhấn mạnh việc tách rời Gateway và Engine; giao thức SPOP v2.0 nhị phân chỉ mất 4ms; tránh hiện tượng sập web server gốc như ModSecurity cũ. |
| **HAProxy, Định tuyến VHost, Tầng mạng L4, Cơ chế cấm IP?** | **HOÀNG** | Giải thích Fast-Path L4 lọc IP và Geo-Fencing ngay từ cửa với độ trễ 0ms; giải thích cơ chế TTL tự động xóa rule trong RAM stick-table tránh phình bộ nhớ. |
| **Luật WAF, 5 Phase, OWASP CRS, Cảnh báo giả (False Positive)?** | **THIỆN** | Giải thích cơ chế Anomaly Scoring cộng dồn điểm; phân tích giải pháp dùng `ctl:ruleRemoveTargetById` chỉ loại trừ 1 tham số duy nhất trên 1 URL cụ thể. |
| **Chống Bot, DDoS, Vá lỗ hổng ảo CVE, Thông báo Telegram?** | **PHONG** | Giải thích cơ chế Proof-of-Work JavaScript Challenge cấp HMAC token; quy trình viết SecRule nóng để vá lỗi 0-day trong 30 giây không cần sửa code web. |
