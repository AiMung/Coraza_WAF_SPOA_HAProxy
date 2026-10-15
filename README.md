# 🛡️ aaWAF Enterprise — Next-Gen Coraza WAF SPOA & HAProxy Security Gateway

<div align="center">

[![License](https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge)](LICENSE)
[![CI Pipeline](https://img.shields.io/badge/CI-Passing-brightgreen.svg?style=for-the-badge&logo=githubactions)](.github/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8.svg?style=for-the-badge&logo=go)](https://golang.org)
[![React](https://img.shields.io/badge/React-18-61DAFB.svg?style=for-the-badge&logo=react)](https://react.dev)
[![HAProxy](https://img.shields.io/badge/HAProxy-2.8+-106dae.svg?style=for-the-badge&logo=haproxy)](https://www.haproxy.org)
[![Coraza](https://img.shields.io/badge/Coraza_WAF-v3_CRS_v4.9-orange.svg?style=for-the-badge)](https://coraza.io)
[![MaxMind](https://img.shields.io/badge/MaxMind-GeoLite2_City-008080.svg?style=for-the-badge)](https://dev.maxmind.com)
[![Docker](https://img.shields.io/badge/Docker_Compose-Ready-2496ED.svg?style=for-the-badge&logo=docker)](https://www.docker.com)

<p align="center">
  <b>Hệ Thống Tường Lửa Ứng Dụng Web (WAF) Phân Tán Cấp Doanh Nghiệp</b><br/>
  <i>Kiến trúc phòng thủ 2 tầng: HAProxy L4/L7 Fast-Path & Coraza SPOA Binary Stream Deep Inspection tích hợp OWASP Core Rule Set (CRS v4.9).</i>
</p>

[Tính Năng Nổi Bật](#-tính-năng-nổi-bật-vượt-trội) •
[Kiến Trúc Hệ Thống](#-kiến-trúc-hệ-thống-architecture) •
[Khởi Chạy Nhanh](#-khởi-chạy-nhanh-quickstart) •
[Phân Quyền RBAC](#-ma-trận-phân-quyền-rbac) •
[Kịch Bản Demo](#-kịch-bản-kiểm-thử-hội-đồng) •
[API Reference](#-tài-liệu-api-tóm-tắt)

</div>

---

## 🌟 Tổng Quan Dự Án (Executive Summary)

**aaWAF Enterprise** là giải pháp tường lửa ứng dụng web mã nguồn mở hiệu năng cao, được thiết kế để giải quyết bài toán nghẽn cổ chai (performance bottleneck) của các hệ thống WAF truyền thống.

Bằng cách kết hợp **HAProxy 2.8+** (cân bằng tải Layer 4/7 siêu tốc) và **Coraza WAF v3** (tường lửa an toàn bộ nhớ viết bằng Golang) thông qua giao thức nhị phân **SPOA (Stream Processing Offload Agent)**, aaWAF đạt được tốc độ phản hồi sub-millisecond, triệt tiêu nguy cơ quá tải CPU và bảo vệ vững chắc ứng dụng trước các cuộc tấn công phức tạp nhất.

---

## 🏛️ Kiến Trúc Hệ Thống (Architecture)

```mermaid
flowchart TD
    Client(["🌐 Internet Clients / Hackers"]) -->|HTTP / HTTPS Traffic| HAProxy["⚡ HAProxy Reverse Proxy (Port 80/443)"]

    subgraph Tier1 ["🛡️ TẦNG 1: Fast-Path Enforcement (0ms Overhead)"]
        HAProxy -->|IP Lookup| Blacklist{"Kiểm tra Blacklist?"}
        Blacklist -->|Có trong Blacklist| Block403["🚫 Chặn ngay 403 Forbidden (X-Blocked-By: HAProxy)"]
        Blacklist -->|Thuộc Whitelist| Bypass["🚀 Bypass kiểm tra WAF (Tăng tốc tối đa)"]
    end

    subgraph Tier2 ["🔬 TẦNG 2: Coraza SPOA Deep Inspection (OWASP CRS v4.9)"]
        Blacklist -->|Lưu lượng cần phân tích| SPOA["📡 Binary Stream SPOA Engine (Port 9000)"]
        SPOA --> Coraza["🧠 Coraza WAF Engine (Golang)"]
        Coraza --> CRS["📜 OWASP CRS v4.9 (SQLi, XSS, RCE, LFI, SSRF, Java/PHP Probes)"]
        CRS -->|Phát hiện mã độc| WAFBlock["⛔ Chặn 403 Forbidden & Ký số Audit Log"]
        CRS -->|Lưu lượng sạch| Upstream["✅ Chuyển tiếp tới Upstream Web Application"]
    end

    subgraph SOC ["📊 Trung Tâm Điều Hành An Ninh (SOC Command Center)"]
        Coraza -->|Sự kiện an ninh| Backend["⚙️ Go Management Daemon (Port 8080)"]
        Backend -->|Lưu trữ Forensics| SQLite[("💾 SQLite Database (Log Rotation 24/7)")]
        Backend -->|Offline Geolocation| GeoIP["🌍 MaxMind GeoLite2-City MMDB"]
        Backend -->|Cảnh báo tương tác 1-chạm| Telegram["📱 Interactive Telegram Bot"]
        Backend -->|WebSocket Real-time| Dashboard["💻 aaWAF React Dashboard (RBAC 3 Roles)"]
    end
```

---

## 🎯 Tính Năng Nổi Bật Vượt Trội

| Phân hệ chức năng | Mô tả chi tiết kỹ thuật | Chuẩn Doanh nghiệp |
| :--- | :--- | :--- |
| **Phòng Thủ 2 Tầng** | HAProxy L4/L7 Fast-Path ngắt kết nối IP cấm trong 0ms; Whitelist bypass kiểm tra WAF cho đối tác tin cậy. | ⚡ Zero Latency |
| **Vòng Đời IP (TTL)** | Cấm IP linh hoạt: **20s (Demo Hội đồng)**, **5m, 15m, 30m, 1h, 6h, 24h, 7d, Vĩnh viễn**, hoặc **Tùy chỉnh tự do**. | ⏱️ Auto Unban |
| **Gia Hạn Lệnh Cấm** | Modal gia hạn hỗ trợ cộng dồn thời gian cấm (+) hoặc thiết lập lại mốc tính giờ mượt mà. | 🔄 Smart Cumulative |
| **Silent Auto-Purge** | Khi hết hạn đếm ngược, hệ thống tự động gỡ cấm ngầm; nút "Hủy" chỉ xuất hiện khi xóa sớm thủ công. | 🛡️ Zero-Petty-Bug |
| **Offline MaxMind GeoIP** | Tích hợp cơ sở dữ liệu `GeoLite2-City.mmdb` offline, tra cứu quốc gia, thành phố, tọa độ **< 0.05ms** không cần internet. | 🌍 Air-gapped Ready |
| **Telegram Callbacks** | Tin nhắn cảnh báo kèm nút tương tác trực tiếp `[🔴 Cấm IP 1 Giờ]` và `[🟢 Bỏ Qua]`, xử lý ngay từ điện thoại. | 📱 1-Tap Incident Response |
| **Triệt Tiêu Cảnh Báo Giả** | Tạo ngoại lệ 1-chạm từ Interception Logs, tự động sinh chỉ thị `ctl:ruleRemoveById` nạp lại Coraza tức thì. | 🎯 False-Positive Suppressor |
| **Rate Limiting & L7 Flood** | Kiểm soát tần suất request theo URI nhạy cảm (`/login`, `/api`), phạt HTTP 429 hoặc cấm IP 15 phút. | 🚦 Anti-Brute Force |
| **SIEM / SOC Forwarder** | Goroutine Non-blocking Queue đẩy log thời gian thực về Splunk/Elasticsearch theo chuẩn CEF & JSON RFC 5424. | 📡 Enterprise SIEM |
| **Let's Encrypt ACME SSL** | Tự động xin và gia hạn chứng chỉ SSL/TLS miễn phí qua HTTP-01 Challenge, cấu hình HTTPS trong 1 click. | 🔒 Automated PKI |
| **Phân Quyền RBAC 3 Lớp** | 3 vai trò độc lập theo chuẩn SOC: `superadmin` (Toàn quyền), `secops` (Điều hành), `auditor` (Chỉ xem). | 👑 Strict Security |
| **Đăng Nhập Mã QR Di Động** | Quét mã QR bằng smartphone để phê duyệt phiên đăng nhập không cần mật khẩu, tự động nhận diện vai trò. | 📱 Passwordless Auth |
| **Bảo Vệ Đa Website** | Điều phối 3 trạng thái linh hoạt cho từng domain: `Prevention` (Chặn), `Detection` (Cảnh báo), `Bypass` (Tắt). | 🌐 Multi-Site VHost |
| **Geo-Fencing Gateway** | Chặn/Bật theo mã quốc gia ISO (CN, RU, KP, IR, US...), tích hợp trực tiếp vào HAProxy Fast-Path ACL. | 🌐 L4/L7 Geo-Defense |
| **Báo Cáo An Ninh Tổng Hợp** | Executive Summary Report chuẩn ISO 27001 / SOC 2, xếp hạng an ninh Grade A+, biểu đồ phân bố đe dọa. | 📊 Executive Audit Ready |
| **Multi-Channel Webhook** | Đẩy cảnh báo an ninh thời gian thực đồng thời qua Discord Webhook, Slack Incoming Webhook và Telegram. | 💬 Instant Incident Alerts |
| **Chống Phình Đĩa 24/7** | Log Lifecycle Retention tự động xoay vòng cắt tỉa `audit.log` và SQLite định kỳ mỗi đêm. | 💾 Disk-Bloat Defense |
| **Hội Đồng Demo Hub** | Bộ kịch bản thực nghiệm 1-click dành riêng cho hội đồng nghiệm thu, minh họa trực quan mọi tiêu chí. | 🎓 Council Ready |

---

## 🚀 Khởi Chạy Nhanh (Quickstart)

### 1. Yêu cầu môi trường
* **Hệ điều hành**: Linux (Ubuntu 20.04/22.04/24.04, Debian 11/12, CentOS/RHEL 8/9).
* **Công cụ**: Docker 24.0+ và Docker Compose v2.20+.
* **Phần cứng đề xuất**: RAM tối thiểu 2 GB, ổ cứng trống từ 5 GB.

### 2. Triển khai chỉ với 1 lệnh
```bash
# Clone kho mã nguồn
git clone https://github.com/AiMung/Coraza_WAF_SPOA_HAProxy.git waf-project
cd waf-project

# Khởi chạy qua Menu Script điều hành
chmod +x waf.sh
./waf.sh
```
*Hoặc khởi chạy trực tiếp qua Docker Compose:*
```bash
# 1. Build giao diện React UI
cd frontend && npm install && npm run build && cd ..

# 2. Khởi động toàn bộ cụm 4 containers
docker compose up -d --build
```

---

## 🔑 Ma Trận Phân Quyền RBAC

Hệ thống được thiết kế theo nguyên tắc đặc quyền tối thiểu (Principle of Least Privilege):

| Tài khoản | Mật khẩu mặc định | Vai trò (Role) | Thẩm quyền vận hành an ninh |
| :--- | :--- | :--- | :--- |
| **`admin`** | `admin123` | 👑 **Super Admin** | Toàn quyền cấu hình WAF, quản trị tài khoản, xoay vòng lưu trữ, khôi phục cụm. |
| **`secops`** | `secops123` | 🛡️ **SecOps Analyst** | Thêm/Gỡ IP Blacklist/Whitelist, kích hoạt Custom Rules, điều phối WAF mode. |
| **`auditor`** | `auditor123` | 📋 **Security Auditor** | Xem báo cáo KPI, giám sát Attack Logs, xuất dữ liệu Forensics CSV/JSON (Chỉ đọc). |
| **Master PIN** | `888999` | 🔐 **Khẩn cấp** | Khóa phê duyệt xác thực khẩn cấp qua thiết bị di động. |

---

## 🌐 Danh Mục Cổng Dịch Vụ (Port Bindings)

| Cổng (Port) | Giao thức | Dịch vụ | Chức năng chi tiết |
| :--- | :--- | :--- | :--- |
| `80` | HTTP | **HAProxy Gateway** | Tiếp nhận lưu lượng người dùng, bảo vệ các ứng dụng Web. |
| `443` | HTTPS | **HAProxy TLS Gateway** | Cổng mã hóa bảo mật SSL/TLS. |
| `8080` | HTTP/WS | **WAF SOC Dashboard & API** | Giao diện quản trị aaWAF UI & WebSocket Telemetry. |
| `9000` | TCP (SPOA) | **Coraza SPOA Engine** | Luồng nhị phân giao tiếp nội bộ giữa HAProxy và Coraza WAF. |

---

## 🧪 Kịch Bản Kiểm Thử Hội Đồng (Council Demo Suite)

Hệ thống tích hợp sẵn nút **`🎓 Demo Hội Đồng`** trên thanh Header để thực nghiệm trực quan 4 kịch bản:

### Kịch bản 1: Cấm IP 20 Giây & Đếm Ngược Tự Động Phục Hồi (Auto Unban TTL)
```bash
# 1. Gửi request thử nghiệm (bị chặn ngay tại HAProxy Fast-Path)
curl -i http://192.168.246.100/
# -> HTTP/1.1 403 Forbidden (Header: X-Blocked-By: HAProxy-IP-Blacklist)

# 2. Sau đúng 20 giây đếm ngược: Hệ thống tự động gỡ cấm ngầm
curl -i http://192.168.246.100/
# -> HTTP/1.1 200 OK
```

### Kịch bản 2: Bắn Payload Tấn Công Thật (Coraza SPOA CRS v4.9)
```bash
# Tấn công SQL Injection (SQLi)
curl -i "http://192.168.246.100/?id=1'%20OR%201=1--"

# Tấn công Cross-Site Scripting (XSS)
curl -i "http://192.168.246.100/?q=<script>alert('WAF_TEST')</script>"

# Tấn công Path Traversal / LFI
curl -i "http://192.168.246.100/?file=../../../../etc/passwd"
```
*Tất cả request trên đều nhận mã `403 Forbidden` và xuất hiện lập tức trên màn hình Forensics Interception Logs.*

### Kịch bản 3: Tương Tác Cảnh Báo Telegram 1-Chạm
* Khi WAF phát hiện tấn công, bot gửi thông báo vào Telegram.
* Quản trị viên nhấn **`[🔴 Cấm IP 1 Giờ]`** trên điện thoại: IP lập tức bị khóa trên HAProxy trong 60 phút.

### Kịch bản 4: Chặn Quốc Gia Nguy Cơ Cao (Fast-Path Geo-Fencing)
* **Cách 1 (1-Chạm trên Web):** Truy cập website demo `https://<IP>/`, bấm **Probe 6: "🌐 Bắn Thử IP Nước Ngoài"** -> Nhận ngay mã `403 Forbidden` (`X-Blocked-By: aaWAF-Geo-Fencing`).
* **Cách 2 (Terminal cURL):**
  ```bash
  # Thử nghiệm với quốc gia bị cấm (Trung Quốc CN)
  curl -k -i https://192.168.246.100/ -H "X-Country-Code: CN"
  # -> HTTP/2 403 Forbidden (x-blocked-by: aaWAF-Geo-Fencing)

  # Thử nghiệm với quốc gia hợp lệ (Nhật Bản JP)
  curl -k -i https://192.168.246.100/ -H "X-Country-Code: JP"
  # -> HTTP/2 200 OK
  ```

---

## 📡 Tài Liệu API Tóm Tắt (RESTful Endpoints)

| Phương thức | Đường dẫn | Chức năng | Phân quyền yêu cầu |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/stats` | Thống kê lưu lượng, biểu đồ tấn công, KPI | Tất cả vai trò |
| `GET` | `/api/logs` | Truy vấn nhật ký sự kiện tấn công (kèm GeoIP) | Tất cả vai trò |
| `GET` | `/api/ip-rules` | Danh sách Blacklist & Whitelist IP | Tất cả vai trò |
| `POST` | `/api/ip-rules` | Thêm / Gia hạn quy tắc cấm IP | `superadmin`, `secops` |
| `DELETE` | `/api/ip-rules/:id` | Gỡ bỏ quy tắc IP | `superadmin`, `secops` |
| `GET` | `/api/sites` | Danh sách website mục tiêu được bảo vệ | Tất cả vai trò |
| `POST` | `/api/sites/:id/toggle`| Đổi chế độ WAF (prevention/detection/bypass) | `superadmin`, `secops` |
| `POST` | `/api/auth/login` | Xác thực đăng nhập hệ thống | Công khai |
| `POST` | `/api/auth/qr-approve`| Phê duyệt đăng nhập qua mã QR di động | Thiết bị quản trị |

---

## 📄 Bản Quyền & Giấy Phép (License & Contributing)

Phần mềm được phát hành theo giấy phép mã nguồn mở **[MIT License](LICENSE)**. Mọi đóng góp, báo cáo sự cố (Issues) và đề xuất tính năng mới (Pull Requests) đều được hoan nghênh nồng nhiệt!
