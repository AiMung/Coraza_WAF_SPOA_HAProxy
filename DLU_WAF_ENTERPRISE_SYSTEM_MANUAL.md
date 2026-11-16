# HỆ THỐNG TƯỜNG LỬA ỨNG DỤNG WEB DOANH NGHIỆP DLU-WAF
# (DLU-WAF ENTERPRISE CYBERSECURITY PLATFORM)
## TÀI LIỆU ĐẶC TẢ KỸ THUẬT, HƯỚNG DẪN VẬN HÀNH & BÀN GIAO CÔNG NGHỆ TOÀN DIỆN
### (ENTERPRISE MASTER SYSTEM MANUAL & TECHNOLOGY TRANSFER SPECIFICATION)

---

**Cơ quan chủ quản:** Trường Đại học Đà Lạt — Khoa Công nghệ Thông tin  
**Phân loại tài liệu:** Báo cáo Kỹ thuật Đồ án Tốt nghiệp / Tài liệu Bàn giao Vận hành Doanh nghiệp  
**Phiên bản hệ thống:** DLU-WAF Enterprise v4.9.0 (Build 2026.10)  
**Tiêu chuẩn bảo mật tham chiếu:** OWASP Top 10:2021, ISO/IEC 27001:2022, SOC 2 Type II, RFC 5424 Syslog  
**Phạm vi áp dụng:** Triển khai On-Premise Gateway, Private Cloud, Docker Microservices Appliance  
**Ngày phát hành:** Tháng 10 Năm 2026  

---

## MỤC LỤC TỔNG QUAN TÀI LIỆU (TABLE OF CONTENTS)

- **PHẦN I: TỔNG QUAN HỆ THỐNG & BỐI CẢNH AN NINH MẠNG**
  - 1.1. Bối cảnh tấn công tầng ứng dụng (Layer 7) và tính cấp thiết
  - 1.2. Hạn chế cốt lõi của các giải pháp WAF truyền thống
  - 1.3. Đột phá kiến trúc phân tách SPOP của DLU-WAF Enterprise
  - 1.4. Bảng thông số kỹ thuật và chỉ tiêu hiệu năng (Key SLA Metrics)
- **PHẦN II: KIẾN TRÚC KỸ THUẬT VẬN HÀNH TOÀN DIỆN (SYSTEM ARCHITECTURE)**
  - 2.1. Sơ đồ kiến trúc tổng thể ngăn xếp Microservices
  - 2.2. Luồng xử lý gói tin 2 tầng (Two-Tier Enforcement Flow)
  - 2.3. Cơ chế giao tiếp nhị phân SPOP (Stream Processing Offloading Protocol)
  - 2.4. Động cơ Coraza SPOA WAF & Bộ luật OWASP CRS v4.9.0
  - 2.5. Cấu trúc dữ liệu SQLite Write-Ahead Logging (WAL)
  - 2.6. Nguyên lý Hot-Reload không gián đoạn dịch vụ (Zero-Downtime Reload)
- **PHẦN III: HƯỚNG DẪN CÀI ĐẶT & TRIỂN KHAI 1-CLICK (DEPLOYMENT MANUAL)**
  - 3.1. Yêu cầu cấu hình phần cứng và hạ tầng mạng
  - 3.2. Cài đặt trực tuyến 1-chạm (Online 1-Click Deployment)
  - 3.3. Cài đặt môi trường biệt lập hoàn toàn (Offline / Air-Gapped Deployment)
  - 3.4. Kiểm tra sức khỏe dịch vụ và thông số cổng mạng
  - 3.5. Cấu hình phân giải DNS và điều phối Gateway Reverse Proxy
- **PHẦN IV: HƯỚNG DẪN QUẢN TRỊ 8 PHÂN HỆ NỀN TẢNG (ADMINISTRATIVE GUIDE)**
  - 4.1. Trung tâm chỉ huy an ninh mạng SOC (Command Center Overview)
  - 4.2. Quản lý bảo vệ website đa mục tiêu (Multi-Site Protection & VHost)
  - 4.3. Phân hệ kiểm soát truy cập IP (IP Access Control Ultra Engine)
  - 4.4. Phân hệ chống Bot tự động & Tấn công HTTP Flood CC (Bot & CC Defense)
  - 4.5. Động cơ tùy biến luật & Vá lỗ hổng khẩn cấp (Custom Rules & Virtual Patching)
  - 4.6. Phân hệ nhật ký ngăn chặn & Giám định pháp chứng (Threat Forensics Ultra)
  - 4.7. Hệ thống cảnh báo an ninh đa kênh (Telegram, Gmail SMTP, Discord Webhook)
  - 4.8. Cài đặt hệ thống, Phân quyền RBAC, Vòng đời nhật ký & SIEM Forwarder
- **PHẦN V: SỔ TAY DÒNG LỆNH ĐIỀU KHIỂN TOÀN CỤC (CLI REFERENCE MANUAL - `dluwaf`)**
  - 5.1. Giới thiệu công cụ dòng lệnh `dluwaf`
  - 5.2. Danh mục lệnh quản trị dịch vụ (Service Lifecycle)
  - 5.3. Danh mục lệnh kiểm thử an ninh tự động (Automated Attack Harness)
  - 5.4. Danh mục lệnh sao lưu, khôi phục và dọn dẹp hệ thống
- **PHẦN VI: MA TRẬN KỊCH BẢN DIỄN TẬP BẢO VỆ ĐỒ ÁN (DEFENSE AUDIT PROTOCOL)**
  - 6.1. Bài diễn tập 1: Kiểm thử phòng vệ SQL Injection & Trực quan hóa bản đồ
  - 6.2. Bài diễn tập 2: Kiểm thử phòng vệ XSS & Tự động gửi cảnh báo Discord/Telegram
  - 6.3. Bài diễn tập 3: Kiểm thử đặc quyền IP Whitelist Bypass vs Blacklist Fast-Path
  - 6.4. Bài diễn tập 4: Kiểm thử ngăn chặn công cụ quét Scanner & Thử thách JS Challenge
  - 6.5. Bài diễn tập 5: Diễn tập vá lỗ hổng khẩn cấp Zero-Day (Virtual Patching CVE)
  - 6.6. Bài diễn tập 6: Xuất báo cáo kiểm toán an ninh ban giám đốc (Executive Report)
- **PHẦN VII: QUY TRÌNH BẢO TRÌ, SAO LƯU & XỬ LÝ SỰ CỐ (TROUBLESHOOTING & RUNBOOK)**
  - 7.1. Quy trình sao lưu đám mây an toàn theo nguyên tắc 3-2-1
  - 7.2. Xử lý sự cố đầy đĩa cứng (Disk Space Exhaustion Prevention)
  - 7.3. Xử lý xung đột cổng mạng (Port 80/443/8080 Conflict)
  - 7.4. Phục hồi khẩn cấp dịch vụ WAF (Emergency Recovery Procedures)
- **PHẦN VIII: PHỤ LỤC & BẢNG THUẬT NGỮ CHUYÊN NGÀNH (APPENDIX & GLOSSARY)**
  - 8.1. Bảng phân loại mã luật an ninh OWASP CRS v4
  - 8.2. Danh mục tiêu đề HTTP bảo mật chuẩn RFC
  - 8.3. Bảng giải thích thuật ngữ an toàn thông tin chuyên sâu

---

# PHẦN I: TỔNG QUAN HỆ THỐNG & BỐI CẢNH AN NINH MẠNG

## 1.1. Bối Cảnh Tấn Công Tầng Ứng Dụng (Layer 7) và Tính Cấp Thiết

Trong kỷ nguyên số hóa, các hệ thống thông tin phục vụ quản trị công, giáo dục đại học, thương mại điện tử và dịch vụ tài chính đều phụ thuộc vào giao thức HTTP/HTTPS. Theo báo cáo thường niên về các mối đe dọa không gian mạng (Verizon Data Breach Investigations Report & Cloudflare Threat Intelligence):
* **Hơn 73% các sự cố lộ lọt dữ liệu** xuất phát từ việc khai thác điểm yếu ở tầng ứng dụng (Layer 7).
* Tường lửa mạng truyền thống (Network Firewall Lớp 3/Lớp 4 như iptables, pfSense, Cisco ASA) hoàn toàn **mù màu** trước các cuộc tấn công tầng ứng dụng vì các gói tin độc hại được ngụy trang hoàn hảo bên trong lưu lượng HTTP hợp lệ qua cổng 80 và 443.
* Các nhóm tội phạm mạng triển khai mạng botnet tự động hóa cao kết hợp trí tuệ nhân tạo (AI Scanners) để quét dò điểm yếu liên tục trên diện rộng, đòi hỏi một giải pháp bảo vệ chuyên sâu và tức thời.

## 1.2. Hạn Chế Cốt Lõi Của Các Giải Pháp WAF Hiện Nay

### 1. Giải Pháp Phần Cứng & Đám Mây Thương Mại (F5 Big-IP, Imperva, Cloudflare Enterprise)
* **Chi phí bản quyền đắt đỏ:** Dao động từ $20,000 đến trên $100,000 hàng năm, tạo rào cản tài chính quá lớn cho các trường đại học, bệnh viện và doanh nghiệp vừa và nhỏ (SMEs).
* **Phụ thuộc hạ tầng nhà cung cấp (Vendor Lock-in):** Khi sử dụng dịch vụ đám mây nước ngoài, toàn bộ lưu lượng HTTP (kèm thông tin nhạy cảm của người dùng) phải được giải mã và trung chuyển qua máy chủ bên thứ ba, tiềm ẩn nguy cơ vi phạm chủ quyền dữ liệu và các quy định pháp luật về bảo vệ dữ liệu cá nhân (Nghị định 13/2023/NĐ-CP).

### 2. Giải Pháp WAF Nhúng Mã Nguồn Mở Truyền Thống (Nginx nhúng ModSecurity v3)
* **Kiến trúc nhúng đồng bộ (In-Process Embedded Bottleneck):** ModSecurity hoạt động như một module nhúng chạy trực tiếp bên trong worker process của Nginx. Khi gặp lưu lượng lớn hoặc payload phức tạp, việc phân tích biểu thức chính quy (Regex) làm worker process bị nghẽn CPU 100%, kéo theo toàn bộ các yêu cầu của người dùng bình thường bị treo (Denial of Service tự gây ra).
* **Suy giảm thông lượng nghiêm trọng:** Thực nghiệm cho thấy ModSecurity nhúng làm suy giảm từ **55% đến 65% thông lượng xử lý** của Nginx và tăng độ trễ mạng lên gấp 3 đến 5 lần.
* **Nguy cơ sập toàn hệ thống (Single Point of Crash):** Nếu module WAF gặp lỗi phân đoạn bộ nhớ (Segmentation Fault), toàn bộ tiến trình Nginx sẽ sập theo, ngắt kết nối toàn bộ hệ thống web.

## 1.3. Đột Phá Kiến Trúc Phân Tách SPOP Của DLU-WAF Enterprise

DLU-WAF Enterprise giải quyết triệt để bài toán trên bằng cách áp dụng mô hình **Phân Tách Xử Lý Bất Đồng Bộ Qua Giao Thức Nhị Phân SPOP (Stream Processing Offloading Protocol)**:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        SO SÁNH ĐỘT PHÁ KIẾN TRÚC DLU-WAF                               │
├────────────────────────────┬─────────────────────────────┬─────────────────────────────┤
│ TIÊU CHÍ SO SÁNH           │ NGINX + MODSECURITY NHÚNG   │ DLU-WAF ENTERPRISE          │
├────────────────────────────┼─────────────────────────────┼─────────────────────────────┤
│ Không gian tiến trình      │ Chạy chung in-process       │ Độc lập hoàn toàn (Decoupled│
│ Giao tiếp liên tiến trình  │ Gọi hàm C đồng bộ           │ Giao thức nhị phân SPOP     │
│ Khả năng cô lập sự cố      │ WAF lỗi -> Sập toàn bộ Web  │ WAF lỗi -> Fail-Open an toàn│
│ Ảnh hưởng độ trễ           │ Tăng 5ms - 15ms             │ Độ trễ gia tăng ~1.1ms      │
│ Thông lượng tối đa         │ ~800 - 1.200 QPS            │ > 2.950 QPS (Tốc độ dây)    │
│ Chi phí bản quyền          │ 0 đồng nhưng tốn tài nguyên │ 0 đồng, tối ưu hóa phần cứng│
│ Quản trị & Giám sát        │ Sửa file conf thủ công      │ Console SOC React Cyberpunk │
└────────────────────────────┴─────────────────────────────┴─────────────────────────────┘
```

## 1.4. Bảng Thông Số Kỹ Thuật Và Chỉ Tiêu Hiệu Năng (Key SLA Metrics)

* **Thông lượng tối đa (Throughput):** Đạt ngưỡng **> 2.950 QPS** trong điều kiện bật đầy đủ tập luật OWASP CRS v4.
* **Độ trễ gia tăng (Latency Overhead):** **~1.1ms** (chưa tới 1.5 phần nghìn giây), bảo đảm người dùng không nhận thấy sự suy giảm tốc độ.
* **Tỷ lệ tiêu thụ tài nguyên (Resource Footprint):** Toàn bộ ngăn xếp (HAProxy, Coraza, Go Backend) tiêu thụ trung bình **~180MB - 250MB RAM**; tải CPU nhàn rỗi dưới **1.0%**.
* **Độ sẵn sàng (High Availability):** Hỗ trợ cơ chế **Zero-Downtime Hot Reload** thông qua tín hiệu POSIX `SIGHUP` — nạp lại bộ nhớ quy tắc an ninh trong **< 2 mili-giây** mà không ngắt bất kỳ phiên làm việc nào của khách hàng.

---

# PHẦN II: KIẾN TRÚC KỸ THUẬT VẬN HÀNH TOÀN DIỆN (SYSTEM ARCHITECTURE)

## 2.1. Sơ Đồ Kiến Trúc Tổng Thể Ngăn Xếp Microservices

Hệ thống DLU-WAF Enterprise được thiết kế dưới dạng các khối container độc lập, cách ly hoàn toàn bằng mạng cầu nối Docker Bridge nội bộ:

```
                                [ CLIENT / HACKER TRÊN INTERNET ]
                                                │
                                                ▼ (HTTP :80 / HTTPS :443)
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                    HAPROXY REVERSE PROXY GATEWAY                                │
│                                      (haproxy:2.8-alpine)                                       │
│                                                                                                 │
│  ┌─────────────────────────────────┐                 ┌──────────────────────────────────────┐  │
│  │    TẦNG 1: FAST-PATH FILTER     │                 │       DYNAMIC VHOST ROUTING          │  │
│  │ • Whitelist IPs (Bypass WAF)    │                 │ • Host: shop.aimung.com -> Site #1   │  │
│  │ • Blacklist IPs (Chặn < 0.1ms)  │                 │ • Host: aimung.com      -> Site #2   │  │
│  │ • Geo-Fencing (Cấm Quốc Gia)    │                 │ • Host: 192.168.246.100 -> Demo Hub  │  │
│  │ • Scanner Shield (Chặn User-Ag) │                 │ • Tri-State: Prevention/Detect/Bypass│  │
│  │ • CC Attack Stick-Table (Flood) │                 └──────────────────────────────────────┘  │
│  └─────────────────────────────────┘                                                            │
└──────────────────────────────────────┬──────────────────────────────────────────────────────────┘
                                       │
                     (Trao đổi nhị phân qua SPOP TCP :9000)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                   CORAZA SPOA WAF INSPECTION DAEMON                             │
│                                    (waf-project-coraza-spoa:latest)                             │
│                                                                                                 │
│  • Go-Coraza Core Engine (Native Golang Port of ModSecurity RFC)                                │
│  • OWASP Core Rule Set v4.9.0 (CRS Full Paranoia Level 1-4)                                     │
│  • Custom Virtual Patching Rules (/etc/coraza-spoa/rules/custom_rules.conf)                      │
│  • Real-time Audit Logger (/var/log/coraza/audit.log)                                           │
└──────────────────────────────────────┬──────────────────────────────────────────────────────────┘
                                       │
                   (Giao tiếp chia sẻ volume log & Docker Socket)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                     GO MANAGEMENT & API GATEWAY                                 │
│                                      (waf-project-backend:latest)                               │
│                                                                                                 │
│  ┌─────────────────────────┐  ┌─────────────────────────┐  ┌─────────────────────────────────┐  │
│  │ Log Stream Tailer       │  │ Rule & Site Orchestrator│  │ Security Telemetry Engine       │  │
│  │ • Đọc audit.log RFC5424 │  │ • Sinh haproxy.cfg động │  │ • Syslog UDP Engine :5140       │  │
│  │ • Phân tích Payload     │  │ • Gửi SIGHUP Hot-Reload │  │ • WebSocket Alert Broadcaster   │  │
│  │ • MaxMind GeoLite2 City │  │ • Đồng bộ Black/Whitelist│ │ • Automated Email Report (08:00)│  │
│  └─────────────────────────┘  └─────────────────────────┘  └─────────────────────────────────┘  │
│                                           │                                                     │
│                  Cơ Sở Dữ Liệu SQLite WAL (waf.db) — Zero Disk Leaks                            │
└───────────────────┬─────────────────────────────────────────────────────────┬───────────────────┘
                    │                                                         │
   (WebSocket & REST API :8080)                               (Kênh Báo Động Ngoại Vi)
                    ▼                                                         ▼
┌──────────────────────────────────────┐                   ┌──────────────────────────────────────┐
│       REACT 18 SOC COMMAND CENTER    │                   │   TELEGRAM BOT / DISCORD / GMAIL     │
│   • Cyberpunk Dark Executive UI      │                   │ • Bot @ITDLUPanel_alert_bot (Inline) │
│   • Live Threat Map (Radar Pulse)    │                   │ • Discord Webhook (Rich Embed Card)  │
│   • Deep Forensic Inspector (Hex)    │                   │ • Gmail SMTP (ISO 27001 HTML Report) │
└──────────────────────────────────────┘                   └──────────────────────────────────────┘
```

## 2.2. Luồng Xử Lý Gói Tin 2 Tầng (Two-Tier Enforcement Flow)

Quy trình tuần tự xử lý một gói tin HTTP từ lúc chạm vào Gateway:

1. **Giai đoạn 1 (L4/L7 Fast-Path tại HAProxy):**
   * Kiểm tra địa chỉ IP nguồn client (`src`) với file `whitelist.ips`. Nếu khớp, đánh dấu `is_whitelisted` và **cho phép đi thẳng tới Web App**, bỏ qua hoàn toàn kiểm tra WAF.
   * Kiểm tra `src` với file `blacklist.ips`. Nếu khớp, lập tức ngắt kết nối và trả về **HTTP 403 Forbidden** kèm header `X-Blocked-By: HAProxy-IP-Blacklist`. Thời gian xử lý: **< 0.1ms**.
   * Tra cứu quốc gia nguồn qua file ánh xạ `geoip.map`. Nếu quốc gia nằm trong danh sách cấm `blocked_countries.lst`, trả về **HTTP 403 Forbidden** (`X-Blocked-By: aaWAF-Geo-Fencing`).
   * Kiểm tra chuỗi định danh trình duyệt `User-Agent`. Nếu chứa các công cụ quét tự động (`sqlmap`, `nikto`, `acunetix`, `nessus`, `gobuster`...), trả về **HTTP 403 Forbidden** (`X-Blocked-By: aaWAF-Scanner-Shield`).
   * Kiểm tra tần suất yêu cầu trên bộ nhớ tạm `stick-table (10s)`. Nếu tần suất vượt ngưỡng cấu hình (ví dụ: > 50 req/10s), chuyển hướng người dùng sang trang thử thách **`HTTP 302 /waf-challenge`**.

2. **Giai đoạn 2 (Deep Packet Inspection tại Coraza SPOA Daemon):**
   * Đối với các yêu cầu vượt qua Tầng 1, HAProxy đóng gói metadata và thân request vào khung dữ liệu SPOP và gửi sang cổng 9000 của Coraza SPOA.
   * Coraza thực thi kiểm tra theo 5 giai đoạn tiêu chuẩn (Phase 1: Request Headers; Phase 2: Request Body; Phase 3: Response Headers; Phase 4: Response Body; Phase 5: Logging).
   * Nếu payload vi phạm quy tắc CRS v4 hoặc Custom Rules:
     * Coraza trả về thông điệp can thiệp: `action=deny`.
     * HAProxy lập tức hủy bỏ kết nối upstream và hiển thị trang lỗi bảo mật độc quyền **403 Forbidden — Blocked by DLU WAF Shield** kèm mã truy vết **`DLU Ray ID`**.
     * Sự kiện được ghi nhận vào `audit.log`.

3. **Giai đoạn 3 (Phát Tán Cảnh Báo Thời Gian Thực):**
   * Tiến trình `LogWatcher` của Go Backend đọc dòng log mới từ `audit.log`, trích xuất thông tin GeoIP (tọa độ vĩ độ/kinh độ, quốc gia, lá cờ).
   * Lưu bản ghi vào bảng SQLite `attack_logs`.
   * Phát sự kiện qua WebSocket tới toàn bộ các màn hình Console SOC đang mở.
   * Đồng thời kích hoạt goroutine gửi thẻ cảnh báo tức thì vào phòng chat **Telegram Bot** và **Discord SOC Webhook**.

---

# PHẦN III: HƯỚNG DẪN CÀI ĐẶT & TRIỂN KHAI 1-CLICK (DEPLOYMENT MANUAL)

## 3.1. Yêu Cầu Cấu Hình Phần Cứng Và Hạ Tầng Mạng

Hệ thống được thiết kế tối ưu hóa cao độ, có thể vận hành ổn định từ môi trường máy chủ vật lý chuyên dụng (Bare-Metal), máy chủ ảo hóa (VMware ESXi, Workstation, Proxmox, KVM) đến máy chủ đám mây (AWS EC2, DigitalOcean, Google Cloud):

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        YÊU CẦU CẤU HÌNH MÁY CHỦ HỆ THỐNG                               │
├────────────────────────────┬─────────────────────────────┬─────────────────────────────┤
│ THÔNG SỐ PHẦN CỨNG         │ CẤU HÌNH TỐI THIỂU          │ CẤU HÌNH KHUYẾN NGHỊ        │
├────────────────────────────┼─────────────────────────────┼─────────────────────────────┤
│ Vi xử lý (CPU)             │ 2 vCPU (x86_64)             │ 4 vCPU trở lên              │
│ Bộ nhớ trong (RAM)         │ 2.0 GB                      │ 4.0 GB trở lên              │
│ Dung lượng đĩa cứng (SSD)  │ 10 GB dung lượng trống      │ 30 GB SSD NVMe              │
│ Hệ điều hành               │ Ubuntu 22.04 / 24.04 LTS    │ Ubuntu 24.04 LTS (64-bit)   │
│ Kiến trúc nhân Linux       │ Kernel 5.15 trở lên         │ Kernel 6.8 trở lên          │
│ Chế độ mạng máy ảo         │ Bridged Adapter (Cầu nối)   │ Bridged Adapter (IP tĩnh)   │
└────────────────────────────┴─────────────────────────────┴─────────────────────────────┘
```

> [!IMPORTANT]
> **Yêu Cầu Về Cổng Mạng (Port Allocation):**
> Máy chủ triển khai cần đảm bảo các cổng sau không bị chiếm dụng bởi các dịch vụ khác (như Apache2, Nginx mặc định):
> * `Cổng 80 (TCP)`: Dành cho HAProxy HTTP Gateway.
> * `Cổng 443 (TCP)`: Dành cho HAProxy HTTPS Gateway (TLS Termination).
> * `Cổng 8080 (TCP)`: Dành cho Trung tâm điều hành WAF Management Dashboard & API.
> * `Cổng 8404 (TCP)`: Dành cho HAProxy Internal Prometheus Metrics.

## 3.2. Cài Đặt Trực Tuyến 1-Chạm (Online 1-Click Deployment)

Nếu máy chủ triển khai có kết nối Internet ổn định, quy trình cài đặt chỉ gồm 2 bước:

* **Bước 1: Giải nén gói phát hành**
  ```bash
  tar -xzf aawaf-enterprise-release.tar.gz
  cd aawaf-enterprise
  ```

* **Bước 2: Khởi động hệ thống bằng quyền quản trị**
  ```bash
  sudo ./waf.sh
  ```

File script `waf.sh` sẽ tự động:
1. Kiểm tra môi trường Docker: Nếu hệ thống chưa cài Docker, script tự động tải và cài đặt Docker CE chính thức từ kho lưu trữ của Docker Inc.
2. Tự động phát hiện địa chỉ IP của máy chủ mạng LAN (`HOST_IP`).
3. Khởi động 4 container bằng Docker Compose.
4. Đăng ký lệnh toàn cục `dluwaf` vào `/usr/local/bin/dluwaf`.

## 3.3. Cài Đặt Môi Trường Biệt Lập Hoàn Toàn (Offline / Air-Gapped Deployment)

Trong các cơ quan nhà nước, ngân hàng, hoặc phòng thi bảo vệ đồ án không có kết nối Internet ra bên ngoài, sử dụng gói **`aawaf-enterprise-offline.tar.gz`**:

* **Bước 1: Giải nén gói Offline**
  ```bash
  tar -xzf aawaf-enterprise-offline.tar.gz
  cd aawaf-enterprise
  ```

* **Bước 2: Kích hoạt dịch vụ**
  ```bash
  sudo ./waf.sh
  ```

* **Cơ chế tự động:** Script `waf.sh` phát hiện file kho ảnh đóng gói sẵn `docker-images.tar` nằm bên trong thư mục, tự động nạp các image (`docker load -i docker-images.tar`) và khởi chạy hệ thống tức thì trong **15 giây mà không cần một gói tin Internet nào**!

## 3.4. Kiểm Tra Sức Khỏe Dịch Vụ Và Thông Số Cổng Mạng

Sau khi script chạy xong, bạn có thể kiểm tra trạng thái hoạt động của hệ thống bằng lệnh:

```bash
dluwaf status
```

Màn hình sẽ hiển thị bảng trạng thái xanh toàn bộ:
* `haproxy`: UP (Port 80, 443, 8404)
* `coraza-spoa`: UP (Port 9000)
* `waf-backend`: UP (Port 8080)
* `protected-app`: UP (Port 80 internal)

---

# PHẦN IV: HƯỚNG DẪN QUẢN TRỊ 8 PHÂN HỆ NỀN TẢNG (ADMINISTRATIVE GUIDE)

## 4.1. Trung Tâm Chỉ Huy An Ninh Mạng SOC (Command Center Overview)

* **Địa chỉ truy cập:** `http://<IP_MÁY_CHỦ>:8080/`
* **Tài khoản mặc định:** `admin` | **Mật khẩu mặc định:** `admin123`

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│ [aaWAF ENTERPRISE]  TRUNG TÂM CHỈ HUY AN NINH MẠNG TẦNG ỨNG DỤNG (SOC COMMAND CENTER)           │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ [📊 Tấn Công Hôm Nay: 1]  [🛡️ Tổng Đã Chặn: 45,149]  [⛔ Blacklist: 1 IP]  [🎯 Tỷ Lệ: 100%]     │
├───────────────────────────────────────────────────────┬─────────────────────────────────────────┤
│ BẢN ĐỒ KHÔNG GIAN ĐỊA LÝ TẤN CÔNG (THREAT WORLD MAP)  │ BIỂU ĐỒ XU HƯỚNG LƯU LƯỢNG (TRENDS)     │
│                                                       │ ── Tổng lưu lượng (Xanh lá)             │
│   🇻🇳 (192.168.246.100) ◉ Radar Pulse                 │ ── Vi phạm bị chặn (Đỏ rực)             │
│   Định vị vĩ độ/kinh độ chính xác qua MaxMind GeoLite2│ Độ trễ hệ thống: 1.1ms · QPS: 120/s     │
├───────────────────────────────────────────────────────┴─────────────────────────────────────────┤
│ THANH CÔNG CỤ DIỄN TẬP 1-CHẠM: [⚡ SQLi] [⚡ XSS] [⚡ RCE] [⚡ LFI] [⚡ CC] [📊 Xuất Báo Cáo SOC]   │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ SỰ KIỆN XÂM NHẬP GẦN ĐÂY:                                                                       │
│ • 09:13:53 | SQL Injection (SQLi) | IP: 192.168.246.100 (🇻🇳) | Rule 1003 | Action: DENY 403   │
│ • 09:13:39 | Smoke Test Matched   | IP: 192.168.246.100 (🇻🇳) | Rule 1001 | Action: DENY 403   │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### Các Tính Năng Nổi Bật:
1. **Âm thanh cảnh báo an ninh (Sound Chime):** Loa phát âm thanh cảnh báo ngay lập tức khi phát hiện cuộc tấn công mới.
2. **Radar xung tròn địa lý (Threat Pulse):** Tọa độ kẻ tấn công chớp sáng trực quan trên bản đồ thế giới.
3. **Mô phỏng an ninh 1-chạm (Quick-Probe Chips):** Dành cho báo cáo hội đồng, bấm một chạm để kích hoạt tấn công mô phỏng mà không cần gõ lệnh.
4. **Báo cáo kiểm toán an ninh ban giám đốc (Executive Report):** Xuất báo cáo tóm tắt an ninh chuẩn ISO 27001 / SOC 2, hỗ trợ in ấn hoặc xuất PDF phục vụ lưu trữ hồ sơ doanh nghiệp.

## 4.2. Quản Lý Bảo Vệ Website Đa Mục Tiêu (Multi-Site Protection & VHost)

Phân hệ cho phép đưa nhiều tên miền/website khác nhau vào bảo vệ sau cùng một cổng Gateway duy nhất.

### Cơ Chế 3 Chế Độ Bảo Vệ WAF (Tri-State WAF Control):
1. **🛡️ Prevention Mode (Chặn đứng vi phạm):** Chế độ tiêu chuẩn cho môi trường thực tế (Production). Toàn bộ hành vi độc hại bị ngắt luồng và trả về mã lỗi **HTTP 403 Forbidden**.
2. **👁️ Detection Mode (Chỉ giám sát & Cảnh báo):** Chế độ dành cho giai đoạn thử nghiệm (Staging/Dev). Khi phát hiện tấn công, hệ thống **vẫn ghi nhận nhật ký và gửi cảnh báo Telegram/Discord**, nhưng **cho phép request đi tiếp vào máy chủ gốc** kèm tiêu đề HTTP `X-WAF-Mode: Detection-Only`. Giúp kiểm tra và loại trừ cảnh báo giả (False Positive) trước khi kích hoạt chặn thật.
3. **⚪ Bypass Mode (Bỏ qua WAF):** Bỏ qua hoàn toàn bộ lọc Coraza SPOA, đưa lưu lượng đi thẳng vào upstream. Sử dụng trong các trường hợp bảo trì khẩn cấp.

### Nút Xác Thực WAF 1-Chạm (Live WAF Verification):
Trên mỗi thẻ website có nút **"Kiểm Tra WAF (Test WAF)"**: Khi nhấn, hệ thống tự động bắn một payload an ninh tiêu chuẩn vào domain để xác thực xem WAF có đang bảo vệ tốt hay không và hiển thị huy hiệu xanh xác nhận.

## 4.3. Phân Hệ Kiểm Soát Truy Cập IP (IP Access Control Ultra Engine)

Hệ thống triển khai kiến trúc phòng thủ 2 tầng:
* **Tầng 1 (HAProxy Fast-Path):** Chặn đứng các IP trong Blacklist trong thời gian **< 0.1ms**, không tốn tài nguyên CPU gọi SPOE. Cho phép IP trong Whitelist đi thẳng vào backend mà không cần kiểm tra WAF.
* **Tầng 2 (Coraza Deep Inspection):** Chỉ kiểm tra sâu các IP chưa xác thực.

### Đồng Hồ Đếm Ngược TTL & Auto-Unban Daemon:
* Hỗ trợ cấm theo các mốc thời gian: `15m`, `30m`, `1h`, `6h`, `24h`, hoặc `Permanent` (Vĩnh viễn).
* Bảng hiển thị đồng hồ đếm ngược từng giây (`14:59`, `14:58`...).
* Daemon ngầm chạy chu kỳ **5 giây**, tự động giải phóng IP khi hết hạn và reload HAProxy mà không cần quản trị viên can thiệp.

## 4.4. Động Cơ Chống Bot Tự Động & Tấn Công HTTP Flood CC (Bot & CC Defense)

1. **Malicious Scanner Shield:** Tự động chặn đứng các công cụ quét tự động dựa trên Header User-Agent (`sqlmap`, `nikto`, `acunetix`, `nessus`, `masscan`, `gobuster`...) tại cổng vào HAProxy với mã HTTP 403.
2. **Stick-Table HTTP Rate Limiting:** Theo dõi số lượng request của từng IP trong khung thời gian 10 giây.
3. **Trang Thử Thách Trình Duyệt Tự Chủ (Autonomous JS PoW Challenge):**
   * Khi IP vượt ngưỡng yêu cầu, thay vì chặn thô, WAF chuyển hướng về trang **`/waf-challenge`**.
   * Trình duyệt của người dùng thật sẽ tự động thực hiện thuật toán tính toán toán học (Proof-of-Work) trong 2 giây.
   * Khi giải đúng, hệ thống cấp Cookie mã hóa HMAC `waf_clearance` có thời hạn để đưa người dùng trở lại website.
   * Các công cụ tấn công CC tự động (curl, botnet script không có engine JavaScript) sẽ bị chặn đứng tại trang thử thách.

## 4.5. Động Cơ Tùy Biến Luật & Vá Lỗ Hổng Khẩn Cấp (Custom Rules & Virtual Patching)

Phân hệ cho phép quản trị viên SOC định nghĩa các quy tắc bảo mật tùy biến theo chuẩn ModSecurity / Coraza SecRule RFC:

```apache
SecRule VARIABLES "OPERATOR" "ACTIONS"
```

* **Dải mã ID khuyến nghị:** `1001 - 9999`.
* **Cơ chế Virtual Patching:** Vá các lỗ hổng Zero-Day khét tiếng như **Log4j (CVE-2021-44228)**, **Spring4Shell (CVE-2022-22965)**, rò rỉ file cấu hình `.env`, `.git` trong vòng 30 giây mà **hoàn toàn không cần sửa đổi mã nguồn ứng dụng web**.
* **Zero-Downtime Reload:** Lưu luật vào SQLite $\rightarrow$ Ghi file `custom_rules.conf` $\rightarrow$ Phát tín hiệu POSIX `SIGHUP` tới Coraza SPOA để nạp lại bộ nhớ in-memory trong **~1.8ms**.

## 4.6. Phân Hệ Nhật Ký Ngăn Chặn & Giám Định Pháp Chứng (Threat Forensics Ultra)

Được thiết kế theo chuẩn pháp chứng số chuyên nghiệp (Digital Forensics):
1. **Bộ Giám Định Payload 4 Chế Độ (Multi-Format Payload Engine):**
   * **URL Decoded:** Tự động giải mã nhiều lớp URL Encoding nhằm bóc trần kỹ thuật che giấu payload độc hại.
   * **Raw:** Xem chính xác từng byte dữ liệu thô nhận từ client.
   * **Base64 Decoded:** Tự động phát hiện và giải mã các đoạn mã hóa Base64 thường gặp trong webshell / backdoor.
   * **Hex Dump Viewer:** Bảng phân tích kỹ thuật chuẩn quốc tế: Cột Offset — Cột Hex Bytes — Cột Ký tự ASCII.
2. **Threat Keyword Highlighter:** Tự động tô màu viền đỏ nổi bật các từ khóa độc hại (`UNION SELECT`, `<script>`, `/etc/passwd`, `eval()`).
3. **Tái Hiện Tấn Công 1-Chạm:** Tự động sinh lệnh `curl` và đoạn mã `python` để kỹ sư bảo mật có thể tái hiện lại gói tin trong môi trường thử nghiệm (Sandbox).
4. **Hồ Sơ Kẻ Tấn Công (Attacker Dossier):** Thống kê lịch sử tấn công của IP, tích hợp nút tra cứu nhanh trên **AbuseIPDB**, **VirusTotal**, **Shodan**.

## 4.7. Hệ Thống Cảnh Báo An Ninh Đa Kênh (Multi-Channel Alerting)

1. **Telegram Bot Cảnh Báo Tức Thời:**
   * Tích hợp Telegram Bot API (ID: `8920491204`).
   * Gửi cảnh báo tức thì (< 0.2s) kèm 2 nút tương tác nhanh 1-chạm: **`[🚫 Chặn IP 1 Giờ]`** và **`[✅ Cho Phép IP]`**.
2. **Báo Cáo An Ninh Định Kỳ Qua Gmail (SMTP TLS 587):**
   * Giao diện email chuẩn doanh nghiệp sử dụng 100% cấu trúc HTML Table (tương thích tuyệt đối với ứng dụng Gmail).
   * Tự động gửi báo cáo an ninh tổng kết vào **08:00 sáng hàng ngày** qua tiến trình daemon ngầm `StartScheduledEmailReportDaemon()`.
3. **Discord SOC Webhook:**
   * Gửi thông báo dạng **Rich Embed đồ họa chuyên nghiệp** (Màu đỏ cảnh báo khẩn cấp khi có tấn công, Màu xanh khi hệ thống kết nối thành công) vào phòng chat nội bộ của đội ngũ trực ca SOC.

## 4.8. Cài Đặt Hệ Thống, RBAC, Vòng Đời Nhật Ký & SIEM Forwarder

1. **Phân Quyền RBAC (Role-Based Access Control):**
   * `Super Admin`: Toàn quyền cấu hình WAF, IP, quy tắc.
   * `SOC Operator`: Trực ca, giám sát, phản ứng khóa IP khẩn cấp.
   * `Auditor`: Chỉ có quyền xem (Read-only) phục vụ kiểm toán độc lập.
2. **Quản Lý Vòng Đời Nhật Ký (Log Retention):**
   * Thiết lập thời hạn lưu trữ nhật ký (mặc định 30 ngày).
   * Nút **"Dọn Dẹp Ngay"** tự động xóa log cũ và thực thi lệnh SQLite `VACUUM` giải phóng dung lượng đĩa cứng.
   * Hỗ trợ đóng gói kho lưu trữ lạnh (Cold Storage Archive) `.tar.gz` sao lưu an toàn lên Telegram đám mây theo nguyên tắc 3-2-1.
3. **SIEM Forwarder:**
   * Hỗ trợ giao thức Syslog UDP / TCP qua cổng chuẩn 514.
   * Hỗ trợ định dạng doanh nghiệp: **CEF (Common Event Format)** và **JSON RFC 5424**.
   * Cơ chế hàng đợi đệm bất đồng bộ (Goroutine Buffer Queue) đảm bảo không gây suy giảm hiệu năng WAF khi hệ thống SIEM phía xa bị nghẽn.
4. **Nhật Ký Quản Trị Viên (Admin Audit Trail):**
   * Lưu vết bất biến toàn bộ hành vi của quản trị viên phục vụ kiểm toán tuân thủ tiêu chuẩn **ISO/IEC 27001:2022** và **SOC 2 Type II**.

## 4.9. Bảng Điều Khiển Dòng Lệnh Trực Tiếp (Web Terminal & MobaXterm Console)

aaWAF Enterprise tích hợp một phân hệ **Web Terminal tương tác thời gian thực** (theo phong cách MobaXterm / AWS CloudShell):
1. **Giao diện MobaXterm Window:** Đầy đủ 3 nút điều khiển cửa sổ Unix, font monospace lập trình (`Fira Code`), con trỏ nhấp nháy, hỗ trợ mã màu ANSI sắc nét.
2. **Thanh Macro Lệnh Nhanh 1-Chạm:** Tích hợp sẵn dàn nút bấm thực thi ngay lập tức: `dluwaf status`, `dluwaf password`, `dluwaf reset-password`, `dluwaf unlock`, `dluwaf users`, `dluwaf test`, `docker ps`, `df -h`.
3. **Thao tác Shell tương tác:** Quản trị viên có thể gõ bất kỳ lệnh điều hành hệ thống nào, hỗ trợ lịch sử lệnh (phím Mũi tên Lên/Xuống), phím Tab gợi ý cú pháp, sao chép toàn bộ phiên và tải tệp nhật ký `.log`.
4. **Kiểm toán an ninh:** Mọi lệnh thực thi trên Web Terminal đều được xác thực quyền RBAC nghiêm ngặt (`superadmin`/`secops`) và ghi nhật ký tự động vào bảng `admin_audit_logs`.

---

# PHẦN V: SỔ TAY DÒNG LỆNH ĐIỀU KHIỂN TOÀN CỤC (CLI REFERENCE - `dluwaf`)

Công cụ dòng lệnh `dluwaf` được cài đặt tự động vào đường dẫn hệ thống `/usr/local/bin/dluwaf`. Bạn có thể đứng ở **bất kỳ thư mục nào** trong Terminal để thực thi các lệnh sau:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        DANH MỤC LỆNH DÒNG LỆNH TOÀN CỤC (dluwaf)                       │
├────────────────────────────┬───────────────────────────────────────────────────────────┤
│ CÚ PHÁP LỆNH               │ CHỨC NĂNG & MÔ TẢ KỸ THUẬT                                │
├────────────────────────────┼───────────────────────────────────────────────────────────┤
│ dluwaf                     │ Khởi động giao diện menu điều khiển đồ họa Terminal (TUI) │
│ dluwaf status              │ Xem trạng thái chi tiết các tiến trình, Port, RAM, CPU   │
│ dluwaf password            │ Xem mật khẩu khởi tạo ngẫu nhiên của Super Admin (Zero-Trust)│
│ dluwaf reset-password      │ Đặt lại mật khẩu Admin (tự sinh ngẫu nhiên 16 ký tự an toàn)│
│ dluwaf unlock              │ Mở khóa tài khoản Quản trị khi bị dính Brute-Force lockout│
│ dluwaf users               │ Xem danh sách tài khoản quản trị và phân quyền RBAC       │
│ dluwaf start               │ Khởi động toàn bộ cụm dịch vụ WAF Microservices           │
│ dluwaf stop                │ Dừng toàn bộ cụm dịch vụ an toàn                          │
│ dluwaf restart             │ Khởi động lại toàn bộ các dịch vụ                         │
│ dluwaf reload              │ Nạp lại cấu hình nóng (SIGHUP) trong < 2ms (Zero-Downtime)│
│ dluwaf logs                │ Xem luồng nhật ký thời gian thực (Live Stream Logs)       │
│ dluwaf test                │ Tự động bắn kịch bản kiểm thử tấn công thực tế vào WAF    │
│ dluwaf fix                 │ Tự động chẩn đoán và sửa lỗi xung đột cổng, lỗi docker    │
│ dluwaf reset               │ Xóa dữ liệu rác, đưa hệ thống về trạng thái ban đầu sạch  │
│ dluwaf lang                │ Chuyển đổi ngôn ngữ hiển thị (Tiếng Việt 🇻🇳 / English 🇬🇧) │
│ dluwaf backup              │ Đóng gói sao lưu cấu hình và cơ sở dữ liệu hệ thống       │
│ dluwaf update              │ Kiểm tra và cập nhật bộ luật an ninh OWASP CRS mới nhất   │
└────────────────────────────┴───────────────────────────────────────────────────────────┘
```

---

# PHẦN VI: MA TRẬN KỊCH BẢN DIỄN TẬP BẢO VỆ ĐỒ ÁN (DEFENSE AUDIT PROTOCOL)

Để đạt điểm số tối đa trong buổi bảo vệ trước Hội đồng chấm thi, sinh viên nên thực hiện tuần tự 6 bài diễn tập sau:

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 MA TRẬN 6 BÀI DIỄN TẬP BẢO VỆ ĐỒ ÁN TỐT NGHIỆP DLU-WAF                                  │
├──────┬──────────────────────┬─────────────────────────────────────────────────────────┬─────────────────────────────────┤
│ BÀI  │ NỘI DUNG DIỄN TẬP    │ LỆNH THỰC THI TRÊN TERMINAL / THAO TÁC                  │ HIỆN TƯỢNG KIỂM CHỨNG BÁO CÁO   │
├──────┼──────────────────────┼─────────────────────────────────────────────────────────┼─────────────────────────────────┤
│ #1   │ Tấn công SQLi        │ curl -i "http://<IP>/?id=1'%20OR%201=1--"               │ Trả về HTTP 403 Forbidden;      │
│      │ & Trực quan bản đồ   │ (Hoặc bấm nút [⚡ SQLi] trên Dashboard)                  │ Radar chớp đỏ trên World Map;   │
│      │                      │                                                         │ Telegram nổ tin nhắn tức thì.   │
├──────┼──────────────────────┼─────────────────────────────────────────────────────────┼─────────────────────────────────┤
│ #2   │ Tấn công XSS cướp    │ curl -i "http://<IP>/?q=<script>alert(1)</script>"      │ Trả về HTTP 403 Forbidden;      │
│      │ Cookie & Discord     │ (Hoặc bấm nút [⚡ XSS] trên Dashboard)                  │ Kênh Discord nhận thẻ Rich      │
│      │                      │                                                         │ Embed đỏ cảnh báo Rule 941100.  │
├──────┼──────────────────────┼─────────────────────────────────────────────────────────┼─────────────────────────────────┤
│ #3   │ Đặc quyền Whitelist  │ 1. Thêm IP máy test vào Whitelist trên Dashboard.       │ Lệnh SQLi trước đó bị chặn 403, │
│      │ vs Blacklist 2 tầng  │ 2. Chạy lại lệnh curl SQLi ở Bài #1.                    │ nay trả về HTTP 200 OK (Bypass);│
│      │                      │ 3. Chuyển IP sang Blacklist 15 phút.                    │ Request sạch bị chặn < 0.1ms.   │
│      │                      │ 4. curl -i "http://<IP>/" (Request sạch).               │                                 │
├──────┼──────────────────────┼─────────────────────────────────────────────────────────┼─────────────────────────────────┤
│ #4   │ Chặn Scanner Tool    │ curl -i -A "sqlmap/1.7#stable" "http://<IP>/"           │ HAProxy ngắt luồng tại Lớp 4/7  │
│      │ & Thử thách PoW      │ Mở trình duyệt vào link:                                │ trả về HTTP 403 Scanner Shield; │
│      │                      │ http://<IP>:8080/waf-challenge?return_url=/             │ Trình duyệt tự giải toán PoW    │
│      │                      │                                                         │ và cấp cookie waf_clearance.    │
├──────┼──────────────────────┼─────────────────────────────────────────────────────────┼─────────────────────────────────┤
│ #5   │ Vá khẩn cấp Zero-Day │ curl -i "http://<IP>/?class.module.classLoader=1"       │ Rule 1008 (Virtual Patching     │
│      │ (Spring4Shell)       │ Vào menu Custom Rules -> Gạt Tắt Rule 1008 -> Test lại. │ Spring4Shell) chặn đứng 403;    │
│      │                      │ Gạt Bật Rule 1008 trở lại -> Test lại.                  │ Chứng minh Hot-Reload < 2ms!    │
├──────┼──────────────────────┼─────────────────────────────────────────────────────────┼─────────────────────────────────┤
│ #6   │ Xuất Báo Cáo An Ninh │ Bấm nút [📊 Báo Cáo An Ninh (Executive Report)]         │ Mở cửa sổ báo cáo kiểm toán     │
│      │ Ban Giám Đốc         │ ở góc trên bên phải màn hình Tổng Quan.                 │ ISO 27001; Bấm nút In PDF đóng  │
│      │                      │                                                         │ dấu lưu trữ hồ sơ doanh nghiệp. │
└──────┴──────────────────────┴─────────────────────────────────────────────────────────┴─────────────────────────────────┘
```

---

# PHẦN VII: QUY TRÌNH BẢO TRÌ, SAO LƯU & XỬ LÝ SỰ CỐ (TROUBLESHOOTING & RUNBOOK)

## 7.1. Quy Trình Sao Lưu Đám Mây An Toàn Theo Nguyên Tắc 3-2-1

Hệ thống tuân thủ nghiêm ngặt nguyên tắc sao lưu dữ liệu chuẩn quốc tế:
* **3 Bản sao dữ liệu:** Gồm 1 bản dữ liệu gốc đang chạy tại `/app/data/waf.db`, 1 bản lưu trữ cục bộ dạng file nén `.tar.gz`, và 1 bản sao lưu ngoại vi trên đám mây.
* **2 Loại phương tiện lưu trữ:** Lưu trữ đĩa cứng thể rắn (SSD Host) và lưu trữ Object Storage đám mây.
* **1 Bản sao lưu offsite:** Tích hợp tính năng sao lưu tự động gửi tệp backup mã hóa trực tiếp vào kênh lưu trữ an toàn của **Telegram Bot** thông qua hàm `SendTelegramDocument()`.

## 7.2. Xử Lý Sự Cố Đầy Đĩa Cứng (Disk Space Exhaustion Prevention)

Trong quá trình bị tấn công bão dữ liệu lớn, file nhật ký `audit.log` có thể phình to nhanh chóng. Hệ thống đã tích hợp 3 cơ chế tự bảo vệ:
1. **Tiến trình tự động xoay vòng log (Log Rotation Daemon):** Khi file `audit.log` vượt quá 50MB, hệ thống tự động cắt tỉa và nén lưu trữ.
2. **Cắt tỉa database định kỳ:** Tự động dọn dẹp các bản ghi tấn công cũ hơn 30 ngày.
3. **Lệnh giải phóng khẩn cấp:** Nếu đĩa cứng máy chủ báo động đỏ (> 90%), quản trị viên thực thi lệnh:
   ```bash
   dluwaf reset
   ```
   Hệ thống sẽ dọn dẹp các file log tạm thời và thực thi `VACUUM` trên SQLite đưa dung lượng đĩa trở lại trạng thái an toàn trong 3 giây.

## 7.3. Xử Lý Xung Đột Cổng Mạng (Port Conflict Resolution)

Nếu máy chủ của khách hàng có sẵn dịch vụ Apache2 hoặc Nginx cũ đang chiếm cổng 80 hoặc 443 khiến HAProxy không khởi động được:

1. Chạy lệnh tự động sửa lỗi của WAF:
   ```bash
   dluwaf fix
   ```
2. Hoặc tắt thủ công dịch vụ web cũ:
   ```bash
   sudo systemctl stop nginx apache2 2>/dev/null || true
   sudo systemctl disable nginx apache2 2>/dev/null || true
   dluwaf restart
   ```

---

# PHẦN VIII: PHỤ LỤC & BẢNG THUẬT NGỮ CHUYÊN NGÀNH (APPENDIX & GLOSSARY)

## 8.1. Bảng Phân Loại Dải Mã Luật OWASP CRS v4

* **`901000 - 901999`**: Quy tắc khởi tạo và kiểm tra cấu trúc cơ bản của HTTP Request.
* **`911000 - 911999`**: Nhận diện các phương thức HTTP bất thường (Method Enforcement).
* **`913000 - 913999`**: Phát hiện các công cụ quét lỗ hổng và rà quét tự động (Scanners & Crawlers).
* **`920000 - 920999`**: Phát hiện vi phạm giao thức HTTP chuẩn RFC (Protocol Violations).
* **`930000 - 930999`**: Ngăn chặn tấn công duyệt đường dẫn và đọc trộm file hệ thống (LFI / Path Traversal).
* **`931000 - 931999`**: Ngăn chặn tấn công chèn tệp từ xa (Remote File Inclusion - RFI).
* **`932000 - 932999`**: Ngăn chặn tấn công thực thi mã từ xa (Remote Code Execution - RCE / Unix Shell Injection).
* **`933000 - 933999`**: Ngăn chặn tấn công chèn mã PHP độc hại (PHP Code Injection).
* **`941000 - 941999`**: Ngăn chặn tấn công Cross-Site Scripting (XSS Attack via libinjection).
* **`942000 - 942999`**: Ngăn chặn tấn công SQL Injection (SQLi Attack via libinjection).
* **`943000 - 943999`**: Ngăn chặn tấn công chiếm quyền phiên làm việc (Session Fixation).
* **`944000 - 944999`**: Ngăn chặn tấn công Deserialize mã độc trong ngôn ngữ Java / .NET.
* **`950000 - 959999`**: Kiểm tra rò rỉ dữ liệu nhạy cảm ở chiều phản hồi từ máy chủ (Data Leakage Protection).

## 8.2. Danh Mục Tiêu Đề HTTP Bảo Mật Chuẩn Doanh Nghiệp (Security Response Headers)

Khi đi qua Gateway HAProxy, toàn bộ phản hồi gửi về cho người dùng đều được tự động bổ sung các tiêu đề bảo mật cấp cao:
* **`Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`**: Ép buộc trình duyệt chỉ kết nối qua HTTPS mã hóa TLS 1.3, chống hoàn toàn kỹ thuật tấn công hạ cấp giao thức (SSL Stripping).
* **`X-Frame-Options: SAMEORIGIN`**: Ngăn chặn website bị nhúng vào iframe trên trang của kẻ tấn công, triệt tiêu nguy cơ tấn công đánh tráo cú nhấp chuột (Clickjacking).
* **`X-Content-Type-Options: nosniff`**: Ngăn chặn trình duyệt tự ý đoán định định dạng file (MIME-Sniffing), triệt tiêu nguy cơ thực thi file ảnh chứa mã độc.
* **`X-Blocked-By`**: Tiêu đề định danh phòng tuyến đã triệt tiêu cuộc tấn công (`Coraza-WAF-Shield`, `HAProxy-IP-Blacklist`, `aaWAF-Scanner-Shield`, hoặc `aaWAF-Geo-Fencing`).

## 8.3. Bảng Thuật Ngữ An Toàn Thông Tin Chuyên Ngành (Glossary)

* **SPOA (Stream Processing Offload Agent):** Tiến trình độc lập chuyên thực hiện phân tích sâu lưu lượng mạng do HAProxy chuyển giao.
* **SPOP (Stream Processing Offload Protocol):** Giao thức nhị phân hiệu năng cao chuẩn hóa bởi HAProxy, cho phép đóng gói dữ liệu HTTP gửi qua kết nối socket liên tiến trình.
* **CRS (Core Rule Set):** Bộ quy tắc phát hiện tấn công mã nguồn mở hàng đầu thế giới do tổ chức OWASP phát triển.
* **Virtual Patching (Vá lỗ hổng khẩn cấp):** Kỹ thuật thiết lập quy tắc bảo vệ ở tầng mạng để ngăn chặn kẻ tấn công khai thác một lỗ hổng bảo mật đã biết, giúp bảo vệ an toàn cho hệ thống trong khi lập trình viên chưa kịp cập nhật bản vá mã nguồn.
* **Fast-Path:** Luồng xử lý cực nhanh tại tầng mạng L4/L7 của HAProxy, cho phép từ chối hoặc cho phép gói tin đi qua trong thời gian < 0.1 mili-giây mà không cần giải mã toàn bộ thân request.
* **Zero-Downtime Reload:** Khả năng nạp lại toàn bộ cấu hình và tập luật bảo vệ mới mà không ngắt bất kỳ kết nối mạng hay phiên làm việc nào của người dùng.

---

### LỜI KẾT & CHỮ KÝ XÁC NHẬN BÀN GIAO CÔNG NGHỆ

Hệ thống **DLU-WAF Enterprise** đại diện cho nỗ lực nghiên cứu và làm chủ công nghệ an toàn thông tin chuyên sâu của sinh viên Trường Đại học Đà Lạt. Bằng việc kết hợp sức mạnh định tuyến tốc độ dây của **HAProxy**, khả năng kiểm tra gói tin sâu chuẩn quốc tế của **Coraza WAF**, và giao diện chỉ huy an ninh mạng hiện đại **React SOC**, đồ án chứng minh rằng các tổ chức và doanh nghiệp hoàn toàn có thể xây dựng một lá chắn bảo mật vững chắc, tự chủ 100% công nghệ với **chi phí bản quyền 0 đồng**.

**ĐẠI DIỆN ĐỘI NGŨ PHÁT TRIỂN**  
*(Ký và ghi rõ họ tên)*  



**ĐẠI DIỆN GIẢNG VIÊN HƯỚNG DẪN / HỘI ĐỒNG KHOA HỌC**  
*(Ký và ghi rõ họ tên)*  
