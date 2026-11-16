# KỊCH BẢN THUYẾT MINH PHÂN VAI CHI TIẾT 4 THÀNH VIÊN
## ĐỒ ÁN TỐT NGHIỆP: DLU-WAF ENTERPRISE · TRƯỜNG ĐẠI HỌC ĐÀ LẠT
**Đội hình 4 thành viên:** **MỪNG** *(Nhóm trưởng)* — **HOÀNG** — **THIỆN** — **PHONG**  
**Tổng thời lượng:** 15 phút (Đúng chuẩn Hội đồng chấm thi)

---

## 👥 BẢNG TỔNG QUAN PHÂN VAI & LỘ TRÌNH 15 PHÚT

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ 1. MỪNG (00:00 - 03:30)  ──► 2. HOÀNG (03:30 - 06:30)                                  │
│ • Bối cảnh & Tác hại Tầng 7  • Cổng Reverse Proxy Gateway L4                           │
│ • WAF + HAProxy + SPOP v2.0  • Tab Protected Sites (WAF Probe 4ms)                     │
│ • Tab Overview (SOC Health)  • Tab IP Access Control (Đếm ngược TTL 20s)               │
│                                                                                        │
│ 3. THIỆN (06:30 - 10:30) ──► 4. PHONG (10:30 - 13:30) ──► 1. MỪNG (13:30 - 15:00)      │
│ • Tấn công SQLi & Bot Telegram• Custom Rules (Vá ảo 30s)    • Settings (Log Retention) │
│ • 5 Phase & Anomaly Scoring  • Bot Shield (JS Challenge)   • Executive Report Grade A+ │
│ • Tab Logs (Hex & Ngoại lệ)  • Web Terminal CLI (dluwaf)   • Tổng kết & Mời phản biện  │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 🎙️ KỊCH BẢN CHI TIẾT THEO TỪNG VAI (WORD-FOR-WORD SCRIPT)

---

### VAI 1: NGUYỄN ÁI MỪNG (00:00 - 03:30)
**Nhiệm vụ:** Mở đầu, Đặt vấn đề, Giới thiệu Kiến trúc nền tảng và Tab Overview.

#### 1. Mở đầu & Bối cảnh đề tài (00:00 - 02:00)
* **🖱️ Thao tác màn hình:** Mở sẵn trang Overview (`http://192.168.246.100:8080`), bấm **F11** toàn màn hình, rê chuột vào Logo **DLU WAF Enterprise**.
* **🗣️ Mừng nói:**
  > *"Kính thưa quý Thầy Cô trong Hội đồng chấm đồ án tốt nghiệp! Em tên là **Nguyễn Ái Mừng**, đại diện nhóm nghiên cứu gồm 4 thành viên: em, bạn **Hoàng**, bạn **Thiện** và bạn **Phong**. Hôm nay, nhóm chúng em xin được báo cáo đề tài: **'Nghiên cứu và Triển khai Hệ thống Tường lửa Ứng dụng Web DLU-WAF Enterprise dựa trên kiến trúc phân tách HAProxy và Coraza SPOA'**.
  > 
  > Thưa Thầy Cô, trong kỷ nguyên số hóa, các cuộc tấn công mạng nhằm vào cổng thông tin điện tử của trường học, cơ quan và doanh nghiệp diễn ra ngày càng tinh vi. 
  > 
  > Một quan niệm rất phổ biến là: Chỉ cần cài Tường lửa mạng (Network Firewall Layer 3/4) là hệ thống đã an toàn. Nhưng thực tế, **tường lửa mạng hoàn toàn 'bất lực' trước các cuộc tấn công Tầng 7 (Application Layer)**. Kẻ tấn công gửi mã độc SQL Injection để đánh cắp cơ sở dữ liệu, gửi script XSS để chiếm quyền tài khoản, hay gửi lệnh Path Traversal để đọc trộm file hệ thống qua chính cổng 80 và 443 hợp lệ.
  > 
  > Để ngăn chặn, chúng ta cần một **WAF (Web Application Firewall)** chuyên dụng. Tuy nhiên, các giải pháp WAF truyền thống (như ModSecurity cài nhúng trực tiếp trong Apache hay Nginx) lại bộc lộ hạn chế chí mạng: WAF dùng chung CPU và RAM của web server. Khi bị tấn công dồn dập, việc phân tích biểu thức chính quy (Regex) làm cạn kiệt tài nguyên máy chủ và kéo sập luôn cả trang web!
  > 
  > Để giải quyết triệt để vấn đề này, nhóm chúng em đã nghiên cứu và phát triển **DLU-WAF Enterprise** dựa trên **Kiến trúc phân tách Decoupled Architecture**: 
  > - Sử dụng **HAProxy** làm Gateway tiền trạm chịu tải hàng triệu kết nối mạng.
  > - Sử dụng **Coraza WAF** (viết bằng Golang đa luồng) làm Engine phân tích mã độc chuyên sâu độc lập.
  > - Hai bên giao tiếp với nhau qua giao thức nhị phân **SPOP v2.0 (Stream Processing Offload Protocol)** với độ trễ chỉ **4 mili-giây**, đảm bảo an ninh tối đa mà không gây suy giảm hiệu năng của ứng dụng gốc."*

#### 2. Thuyết minh Tab Overview — Trung tâm SOC (02:00 - 03:00)
* **🖱️ Thao tác màn hình:** Đổi bộ lọc từ `30 ngày` sang `24 giờ`. Rê chuột chỉ vào 4 khối card chỉ số, quả địa cầu World Map và bảng Top 10 IP. Bật toggle **Live Stream** (đèn xanh nhấp nháy).
* **🗣️ Mừng nói:**
  > *"Trước mắt Thầy Cô là phân hệ **Overview — Trung tâm Giám sát và Điều hành An ninh SOC**.
  > - Thanh bộ lọc thời gian cho phép chuyển đổi nhanh giữa `1 giờ`, `24 giờ`, `7 ngày` hoặc `30 ngày`.
  > - Khối đo lường ghi nhận hơn **54.000 cuộc tấn công độc hại** đã bị bẻ gãy. 
  > - Đặc biệt, chỉ số tài nguyên CPU chỉ **2.5%** và RAM chỉ **1.7 GB** trên nền tảng Alpine Linux. Dữ liệu này được Backend đọc trực tiếp từ hệ thống file `/proc/stat` và `/proc/meminfo` của nhân Linux theo thời gian thực, biến thiên liên tục theo tải thật của máy chủ.
  > - Quả địa cầu **Bản đồ GeoIP** tích hợp cơ sở dữ liệu MaxMind City cục bộ, tự động định vị nguồn gốc tấn công với độ trễ dưới 1ms hoàn toàn offline.
  > - Bảng xếp hạng Top 10 IP và Dòng sự kiện Live Feed được truyền phát liên tục nhờ kết nối WebSocket hai chiều."*

#### 3. Lời dẫn chuyển giao sang bạn HOÀNG (03:00 - 03:30)
* **🗣️ Mừng nói câu dẫn:**
  > *(Mừng quay sang bạn Hoàng)*  
  > *"Để giúp Thầy Cô hiểu rõ hơn về cách thức Gateway HAProxy tiếp nhận kết nối, điều phối VHost và chính sách ngăn chặn tức thì ở Tầng Mạng Layer 4, em xin trân trọng kính mời bạn **Hoàng** sẽ tiếp nối phần trình bày và demo phân hệ Gateway ạ!"*

---

### VAI 2: HOÀNG (03:30 - 06:30)
**Nhiệm vụ:** Thuyết minh và Demo Tab Protected Sites (Cổng Gateway) và Tab IP Access Control (Phòng thủ L4 & TTL).

#### 1. Thuyết minh & Demo Tab Protected Sites (03:30 - 05:00)
* **🖱️ Thao tác màn hình:** Hoàng click vào menu **Protected Sites**. Rê chuột vào thẻ site `Demo Web Application`. Chỉ vào 3 nút WAF Mode. Bấm nút **WAF Probe** hiện popup kết quả.
* **🗣️ Hoàng nói:**
  > *"Em xin cảm ơn bạn Mừng! Kính thưa quý Thầy Cô, em là **Hoàng**. Trong đồ án này, em phụ trách nghiên cứu cấu hình Gateway HAProxy, điều phối VHost và phân hệ kiểm soát tầng mạng.
  > 
  > Trước mắt Thầy Cô là phân hệ **Protected Sites — Cổng điều phối VHost**.
  > - Hệ thống hoạt động độc lập như một Reverse Proxy Gateway, có thể bảo vệ đồng thời nhiều website khác nhau mà không cần can thiệp mã nguồn ứng dụng gốc.
  > - Trên thẻ website `Demo Web Application` (tên miền `192.168.246.100`, chuyển tiếp về upstream `protected-app:80`), hệ thống hỗ trợ 3 chế độ: **Prevention** để chặn đứng, **Detection** để ghi log đánh giá, và **Bypass** để bảo trì.
  > - Mỗi khi đổi chế độ, Backend Go tự động biên dịch lại file `haproxy.cfg` và gửi tín hiệu `SIGHUP` reload mềm, không làm rớt kết nối của người dùng.
  > - Bây giờ, em xin bấm nút **'Kiểm Thử WAF Trực Tiếp' (WAF Probe)**: 
  >   *(Bấm nút)* 
  >   Backend Golang gửi một HTTP client mang payload kiểm thử an toàn bắn thẳng vào HAProxy và đo đạc độ trễ phản hồi bằng Go. Kết quả trả về ngay: **Trạng thái 403 Forbidden, Độ trễ chỉ 4ms, Đánh giá: Chặn đứng thành công!**
  > - Ngoài ra, HAProxy đảm nhiệm tính năng **Gỡ tải mã hóa TLS Termination**, giải mã HTTPS ngay tại cửa ngõ giúp máy chủ web phía sau nhẹ tải hơn 40%."*

#### 2. Thuyết minh & Demo Tab IP Access Control — TTL 20s (05:00 - 06:00)
* **🖱️ Thao tác màn hình:** Hoàng click vào menu **IP Access Control**. Bấm nút **Council Demo** trên Header $\rightarrow$ chọn **Ban IP 20s** $\rightarrow$ Kích hoạt cấm IP $\rightarrow$ Chỉ vào thanh đếm ngược **20s... 0s** tự động biến mất.
* **🗣️ Hoàng nói:**
  > *"Em xin chuyển sang phân hệ **IP Access Control — Kiểm soát Truy cập Tầng Mạng**.
  > - Điểm cốt lõi ở đây là **Cơ chế Fast-Path tại Layer 4**: Danh sách IP cấm được lưu thẳng vào bộ nhớ RAM của HAProxy (`blacklist.ips`). Khi IP xấu gửi gói tin tới, HAProxy từ chối kết nối ngay từ cổng mạng với **độ trễ xấp xỉ 0 mili-giây**, không tốn CPU giải mã HTTP và không cần gọi Coraza WAF.
  > - Hệ thống hỗ trợ chặn cả IP đơn lẻ lẫn **Dải mạng Subnet CIDR (ví dụ: `192.168.1.0/24`)**.
  > - **ĐẶC BIỆT — BỘ ĐIỀU PHỐI VÒNG ĐỜI TTL (TIME-TO-LIVE):**
  >   Hầu hết WAF hiện nay đều cấm IP vĩnh viễn, dẫn đến việc cấm nhầm IP động của khách hàng. DLU-WAF tích hợp bộ đếm thời gian sống TTL:
  >   Em bấm **Council Demo** $\rightarrow$ chọn kịch bản **Ban IP 20s** $\rightarrow$ Kích hoạt cấm IP `192.168.246.100`.
  >   Kính mời Thầy Cô quan sát: Dòng IP xuất hiện trong Blacklist với thanh **đồng hồ đếm ngược trực tiếp 20s... 15s... 5s... 0s**.
  >   Backend Go có Goroutine quét mỗi giây. Đúng 0 giây, hệ thống tự động xóa bản ghi trong database và giải phóng bảng ACL trên HAProxy. IP được mở cấm tức thì mà không cần con người can thiệp!"*

#### 3. Lời dẫn chuyển giao sang bạn THIỆN (06:00 - 06:30)
* **🗣️ Hoàng nói câu dẫn:**
  > *(Hoàng quay sang bạn Thiện)*  
  > *"Sau khi gói tin vượt qua tầng mạng L4, luồng dữ liệu sẽ đi vào 'trái tim' của hệ thống — Bộ máy phân tích Tầng 7 Coraza WAF. Sau đây, em xin mời bạn **Thiện** sẽ trình bày nguyên lý 5 Phase, giả lập tấn công thực tế và giải pháp đột phá triệt tiêu cảnh báo giả ạ!"*

---

### VAI 3: THIỆN (06:30 - 10:30)
**Nhiệm vụ:** Thuyết minh Engine Coraza, Giả lập tấn công SQLi, Báo động Telegram và Demo Tab Interception Logs (Forensic & Ngoại lệ).

#### 1. Thuyết minh Nguyên lý 5 Phase & Tấn công SQLi (06:30 - 08:00)
* **🖱️ Thao tác màn hình:** Thiện mở nút **Council Demo** $\rightarrow$ chọn **OWASP Attack** $\rightarrow$ Bấm **SQL Injection** $\rightarrow$ Bị chặn 403 $\rightarrow$ Mở cửa sổ **Telegram** đặt cạnh màn hình cho thấy bot bắn tin nhắn đỏ rực.
* **🗣️ Thiện nói:**
  > *"Em xin cảm ơn bạn Hoàng! Kính thưa Thầy Cô, em là **Thiện**. Em phụ trách nghiên cứu bộ máy Coraza WAF Golang và bộ luật chuẩn toàn cầu OWASP Core Rule Set 4.0.
  > 
  > Coraza WAF thẩm định gói tin qua **5 Phase tuần tự**:
  > - Phase 1: Quét Request Headers (phát hiện SQLi trong Cookie/User-Agent).
  > - Phase 2: Quét Request Body (giải mã JSON, Multipart, bắt SQLi, XSS, Path Traversal).
  > - Phase 3 & 4: Quét Response Headers và Body (chống rò rỉ dữ liệu thẻ, mã lỗi hệ thống).
  > - Phase 5: Ghi nhận nhật ký pháp chứng.
  > - Coraza áp dụng giải thuật **Anomaly Scoring (Cộng dồn điểm rủi ro)**, chỉ khi tổng điểm vi phạm $\ge 5$ mới ra quyết định Chặn, giúp hạn chế tối đa việc chặn nhầm.
  > 
  > Bây giờ, em xin giả lập một đòn tấn công **SQL Injection** thực tế: `id=1' UNION SELECT 1,2,table_name FROM information_schema.tables--`.
  > *(Bấm nút bắn payload)* 
  > Màn hình ngay lập tức trả về **HTTP 403 Forbidden** do vi phạm **CRS Rule #942100**.
  > Đồng thời, kính mời Thầy Cô quan sát cửa sổ **Telegram** bên cạnh:
  > Bot an ninh `@ITDLUPanel_alert_bot` đã gửi ngay tin nhắn báo động màu đỏ rực vào nhóm `CORAZA WAF SPOA`. Tin nhắn chứa đầy đủ: IP kẻ tấn công, Quốc gia Việt Nam, Mã luật vi phạm #942100 và trích xuất payload độc hại chỉ sau 1 giây!"*

#### 2. Thuyết minh & Demo Tab Interception Logs — Forensic & Ngoại lệ (08:00 - 10:00)
* **🖱️ Thao tác màn hình:** Thiện bấm vào menu **Interception Logs** $\rightarrow$ Mở log SQLi vừa tạo $\rightarrow$ Chuyển 4 tab Decoded/Raw/Hex Dump/Base64 $\rightarrow$ Bấm Attacker Dossier $\rightarrow$ Bấm Tạo Ngoại Lệ theo tham số `ARGS:content` trên `/shop.html` $\rightarrow$ Mở Drawer ngoại lệ bấm Xóa hàng loạt.
* **🗣️ Thiện nói:**
  > *"Em xin chuyển sang phân hệ **Interception Logs — Nhật ký Ngăn chặn và Điều tra Pháp chứng**.
  > - Dòng log tấn công vừa rồi đã nhảy lên đầu bảng nhờ kết nối WebSocket. Mỗi bản ghi đều có một **Transaction ID** độc nhất vô nhị do Coraza sinh ra, trùng khớp 100% với file log vật lý `/var/log/coraza/audit.log` trên máy chủ.
  > - Em mở bản ghi kích hoạt công cụ **Deep Forensic Inspector**: Khung trích xuất payload hỗ trợ 4 chế độ: **Decoded** (dễ đọc), **Raw** (nguyên bản), **Hex Dump** (bảng mã hex 16 cột điều tra kỹ thuật né WAF) và **Base64**.
  > - Bấm nút **'Xem Hồ Sơ Kẻ Tấn Công' (Attacker Dossier)**: Hệ thống trích xuất lịch sử vi phạm, các mục tiêu nhắm tới và thời điểm vi phạm gần nhất của IP đó.
  > 
  > **ĐIỂM ĐỘT PHÁ NHẤT CỦA ĐỒ ÁN — XỬ LÝ CẢNH BÁO GIẢ (FALSE POSITIVE):**
  > Thưa Thầy Cô, nếu một tính năng của khách hàng (ví dụ: nhập mô tả sản phẩm có ký tự lạ) bị WAF chặn nhầm, các WAF thông thường bắt buộc phải tắt bỏ cả Rule ID đó, tạo nên lỗ hổng nguy hiểm.
  > DLU-WAF giải quyết bài toán này bằng **Cơ chế Loại trừ Tham số Cụ thể (Target-Specific Rule Exclusion)**:
  > - Em bấm **'Tạo Ngoại Lệ'**: Hệ thống tự động điền Rule ID #942100.
  > - Em chọn loại trừ chính xác tham số `ARGS:content` trên đường dẫn `/shop.html`.
  > - Nhấn **'Kích Hoạt Ngoại Lệ'**: Coraza tự động biên dịch cú pháp ModSecurity `ctl:ruleRemoveTargetById=942100;ARGS:content` và nạp lại cấu hình tức thì với Zero-Downtime. Nghiệp vụ của người dùng đi qua bình thường nhưng quy tắc đó vẫn bảo vệ 100% cho các trang web còn lại!
  > - Em mở Drawer **'Danh sách ngoại lệ đang hoạt động'** và dùng tính năng **Xóa hàng loạt (Bulk Delete)** để phục hồi luật an ninh chỉ trong 1 giây."*

#### 3. Lời dẫn chuyển giao sang bạn PHONG (10:00 - 10:30)
* **🗣️ Thiện nói câu dẫn:**
  > *(Thiện quay sang bạn Phong)*  
  > *"Để mở rộng khả năng phòng thủ chống lại các cuộc tấn công tự động của Botnet, tấn công từ chối dịch vụ DoS và tính năng vá lỗ hổng ảo khẩn cấp, em xin mời bạn **Phong** sẽ trình bày phân hệ Bot Shield, Custom Rules và Web Terminal CLI ạ!"*

---

### VAI 4: PHONG (10:30 - 13:30)
**Nhiệm vụ:** Thuyết minh và Demo Tab Custom Rules (Virtual Patching), Tab Bot & CC Shield, và Tab Web Terminal CLI.

#### 1. Thuyết minh & Demo Tab Custom Rules — Vá Lỗ Hổng Ảo (10:30 - 11:30)
* **🖱️ Thao tác màn hình:** Phong click vào menu **Custom Rules** $\rightarrow$ Bấm Thêm luật mới $\rightarrow$ Chỉ Rule Wizard và Raw ModSecurity $\rightarrow$ Gõ thử luật sai cú pháp báo đỏ Live Syntax $\rightarrow$ Nhập payload vào Rule Simulator hiện MATCHED.
* **🗣️ Phong nói:**
  > *"Em xin cảm ơn bạn Thiện! Kính thưa Thầy Cô, em là **Phong**. Em phụ trách nghiên cứu phân hệ Custom Rules, Bot Shield và Web Terminal CLI.
  > 
  > Trước mắt Thầy Cô là phân hệ **Custom Rules — Vá Lỗ hổng Khẩn cấp (Virtual Patching)**:
  > - Khi một lỗ hổng 0-day mới (như Log4j hay Spring4Shell) được công bố trên thế giới mà đội ngũ lập trình viên chưa kịp sửa mã nguồn website, quản trị viên có thể viết luật WAF để ngăn chặn ngay ngoài cổng trong vòng chưa đầy 30 giây.
  > - Hệ thống hỗ trợ 2 chế độ: **Trợ Lý Trực Quan (Rule Wizard)** giúp chọn biến `REQUEST_URI`, toán tử `@contains` trực quan; và **Chế độ Chuyên gia (Raw ModSecurity SecRule)** chuẩn RFC.
  > - Hệ thống tích hợp **Live Syntax Checker**: Nếu gõ thiếu tham số hoặc sai regex, hệ thống cảnh báo đỏ ngay trên giao diện, ngăn ngừa việc nạp luật lỗi làm dừng dịch vụ WAF.
  > - Điểm đặc sắc là **Live Rule Simulator**: Quản trị viên có thể nhập thử payload vào ô kiểm thử để xác minh luật có bắt trúng mã độc hay không trước khi bấm lưu vào hệ thống sản xuất."*

#### 2. Thuyết minh & Demo Tab Bot Shield & Web Terminal CLI (11:30 - 13:00)
* **🖱️ Thao tác màn hình:** Phong chuyển sang menu **Bot & CC Shield** (chỉ JS Challenge và Stick-table) $\rightarrow$ Chuyển sang menu **Web Terminal CLI** (gõ 2 lệnh `dluwaf stats` và `dluwaf rules`).
* **🗣️ Phong nói:**
  > *"Tiếp theo là phân hệ **Bot & CC Shield — Phòng chống Botnet và Tấn công HTTP Flood**:
  > - Để chống lại các công cụ dò quét mật khẩu và cào dữ liệu tự động, thay vì dùng Google reCAPTCHA bắt người dùng bấm chọn hình xe cộ rất phiền toái, DLU-WAF ứng dụng thuật toán **Autonomous JavaScript Challenge** tương tự công nghệ của Cloudflare.
  > - HAProxy duy trì bảng RAM `stick-table` đếm tần suất truy cập của từng IP. Khi phát hiện một IP gửi quá 60 request trong 10 giây, HAProxy chuyển hướng sang trang thử thách. Trình duyệt người dùng tự giải bài toán băm Proof-of-Work trong 0.2 giây và nhận Cookie xác thực HMAC `waf_clearance` để vào web mượt mà. Tool bot script không chạy được JS sẽ bị chặn cứng ngoài cửa.
  > 
  > Kế bên là phân hệ **Web Terminal CLI — Console Dòng lệnh Nhúng**:
  > - Đây là công cụ đặc quyền dành cho Quản trị viên cấp cao (SuperAdmin).
  > - Em gõ lệnh `dluwaf stats`: Màn hình terminal đen hiển thị ngay các chỉ số kỹ thuật của hệ thống.
  > - Em gõ lệnh `dluwaf rules`: Liệt kê các tệp luật ModSecurity đang được nạp trong Coraza Engine.
  > - Tính năng này cho phép quản trị viên điều hành cứu hộ hệ thống khẩn cấp ngay trên trình duyệt mà không cần mở cổng SSH (port 22) ra Internet, loại trừ triệt để nguy cơ bị dò quét mật khẩu máy chủ từ xa."*

#### 3. Lời dẫn chuyển giao về lại bạn MỪNG (13:00 - 13:30)
* **🗣️ Phong nói câu dẫn:**
  > *(Phong quay sang bạn Mừng)*  
  > *"Để tổng kết lại toàn bộ kết quả nghiên cứu và trình chiếu Báo cáo An ninh Quản trị theo chuẩn kiểm toán ISO 27001, em xin kính mời Nhóm trưởng bạn **Nguyễn Ái Mừng** sẽ tiếp nối phần kết luận của nhóm ạ!"*

---

### VAI 1: NGUYỄN ÁI MỪNG (13:30 - 15:00) — CHỐT HẠ & TỔNG KẾT
**Nhiệm vụ:** Thuyết minh Tab Settings, Demo Executive Report chuẩn ISO 27001 và Lời kết luận mời Hội đồng phản biện.

#### 1. Demo Tab Settings & Executive Security Report ISO 27001 (13:30 - 14:15)
* **🖱️ Thao tác màn hình:** Mừng mở menu **Settings** (chỉ Log Retention 30 ngày) $\rightarrow$ Nhìn lên thanh Header bấm nút **Executive Report** $\rightarrow$ Bảng điểm **Grade A+ Zero-Trust** hiện ra $\rightarrow$ Bấm nút **In / Xuất Báo Cáo PDF** $\rightarrow$ Cửa sổ xem trước bản in trang trọng có đầy đủ chữ ký Giám đốc xuất hiện.
* **🗣️ Mừng nói:**
  > *"Em xin cảm ơn bạn Phong! Kính thưa quý Thầy Cô trong Hội đồng!
  > 
  > Phân hệ **Settings** thể hiện tính hoàn thiện doanh nghiệp với **Chính sách Vòng đời Nhật ký (Log Retention Policy)**: Daemon ngầm tự động cắt tỉa các bản ghi cũ hơn 30 ngày và tối ưu lại cơ sở dữ liệu SQLite, đảm bảo dung lượng ổ đĩa không bao giờ bị phình to khi vận hành nhiều năm.
  > 
  > Để khép lại buổi trình diễn, em xin được giới thiệu phân hệ **Báo cáo An ninh Quản trị (Executive Security Report)**:
  > - Một hệ thống an ninh mạng thực thụ không thể chỉ có những dòng log kỹ thuật phức tạp, mà phải có khả năng lượng hóa rủi ro thành báo cáo chiến lược cho Ban Giám đốc và cơ quan quản lý.
  > - Hệ thống tự động phân tích và chấm điểm an toàn thông tin của đơn vị đạt **Grade A+ ENTERPRISE ZERO-TRUST** dựa trên ma trận đánh giá của tiêu chuẩn quốc tế **ISO 27001 và SOC 2 Type II**.
  > - Em xin bấm nút **'In / Xuất Báo Cáo PDF'**: Trình duyệt lập tức hiển thị một bản báo cáo kiểm toán trang trọng theo quy chuẩn văn bản hành chính, có sẵn logo Đại học Đà Lạt, dấu mộc xác nhận và khu vực ký tên của Trưởng phòng SOC và Giám đốc CNTT."*

#### 2. Lời kết luận & Mời Hội đồng phản biện (14:15 - 15:00)
* **🗣️ Mừng dõng dạc chốt lại:**
  > *"Kính thưa quý Thầy Cô, qua 15 phút vừa rồi, nhóm chúng em đã chứng minh hệ thống **DLU-WAF Enterprise** đã hoàn thành xuất sắc 100% mục tiêu đề ra:
  > 1. **Kiến trúc phân tách tiên tiến:** HAProxy Gateway + Coraza Golang SPOP v2.0 mang lại độ trễ cực thấp (4ms) và khả năng mở rộng không giới hạn.
  > 2. **Đột phá công nghệ:** Triệt tiêu cảnh báo giả theo tham số cụ thể (Target-Specific Exclusion) và tự động hóa gỡ cấm IP theo TTL.
  > 3. **Mức độ hoàn thiện cao:** Đóng gói trọn vẹn trong Docker Compose, có bộ kiểm thử tự động 55 bài test đạt 100% PASS, đầy đủ tài liệu hướng dẫn và sẵn sàng bàn giao cho các cơ quan, đơn vị triển khai thực tế.
  > 
  > Nhóm chúng em xin bày tỏ lòng biết ơn sâu sắc tới quý Thầy Cô trong Khoa Công nghệ Thông tin - Trường Đại học Đà Lạt đã dìu dắt và truyền đạt kiến thức quý báu cho chúng em trong suốt 4 năm học vừa qua!
  > 
  > Nhóm chúng em xin trân trọng kính mời quý Thầy Cô trong Hội đồng đặt câu hỏi phản biện ạ!"*

---

## 🎯 PHÂN CÔNG ĐÁP TRẢ KHI HỘI ĐỒNG PHẢN BIỆN (5 PHÚT Q&A)

| Chủ đề Thầy Cô hỏi | Người đứng lên trả lời | Trọng tâm trả lời |
|---|:---:|---|
| **Kiến trúc, Hiệu năng, Docker, SPOP v2.0, Tại sao chọn mô hình này?** | **MỪNG** | Nhấn mạnh việc tách rời Gateway và Engine; giao thức SPOP v2.0 nhị phân chỉ mất 4ms; tránh hiện tượng sập web server gốc như ModSecurity cũ. |
| **HAProxy, Định tuyến VHost, Tầng mạng L4, Cơ chế cấm IP TTL?** | **HOÀNG** | Giải thích Fast-Path L4 lọc IP và Geo-Fencing ngay từ cửa với độ trễ 0ms; giải thích cơ chế TTL tự động xóa rule trong RAM stick-table tránh phình bộ nhớ. |
| **Luật WAF, 5 Phase, OWASP CRS, Cảnh báo giả (False Positive)?** | **THIỆN** | Giải thích cơ chế Anomaly Scoring cộng dồn điểm; phân tích giải pháp dùng `ctl:ruleRemoveTargetById` chỉ loại trừ 1 tham số duy nhất trên 1 URL cụ thể. |
| **Chống Bot, DDoS, Vá lỗ hổng ảo CVE, Thông báo Telegram, CLI?** | **PHONG** | Giải thích cơ chế Proof-of-Work JavaScript Challenge cấp HMAC token; quy trình viết SecRule nóng để vá lỗi 0-day trong 30 giây không cần sửa code web. |
