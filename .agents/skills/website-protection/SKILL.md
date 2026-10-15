---
name: website-protection
description: Quy chuẩn kiến trúc Reverse Proxy Gateway, điều phối VHost HAProxy, bảo vệ website đa mục tiêu (Multi-Site WAF Protection) qua Coraza SPOA với cơ chế 3 trạng thái (Prevention, Detection, Bypass) và công cụ xác thực WAF trực tiếp.
---

# Kỹ Năng Quản Lý & Bảo Vệ Website Đa Mục Tiêu (Website Protection & Reverse Proxy Gateway)

Skill này cung cấp các nguyên tắc kiến trúc, quy chuẩn mã nguồn, cấu hình HAProxy động và quy trình vận hành phân hệ **Bảo Vệ Website (Protected Sites / Virtual Hosts)** cho hệ thống **HAProxy Reverse Proxy Gateway + Coraza SPOA WAF**.

---

## 1. Bản chất Kiến trúc Reverse Proxy Gateway (Mọi request đi qua HAProxy)

### 1.1. Nguyên lý hoạt động
Khi thêm một website vào hệ thống WAF:
1. **Toàn bộ request từ người dùng/mạng ngoài (Client / Attacker)** trỏ DNS (bản ghi A hoặc CNAME) về địa chỉ IP của máy chủ HAProxy (Port 80/443).
2. **HAProxy** đóng vai trò là Reverse Proxy Gateway tập trung:
   - Nhận diện Website đích dựa trên Header `Host: <domain>` (ví dụ: `Host: crm.company.vn`).
   - Chạy bộ lọc Fast-Path IP Access Control (Whitelist/Blacklist).
   - Kiểm tra chế độ bảo vệ WAF của Domain:
     - **⚪ Bypass Mode:** Bỏ qua kiểm tra Coraza SPOE, chuyển tiếp thẳng vào origin.
     - **👁️ Detection Mode (Giám sát):** Gửi payload sang Coraza SPOA WAF để phát hiện mã độc và ghi log cảnh báo, nhưng KHÔNG chặn 403 (chuyển tiếp tới origin kèm header `X-WAF-Mode: Detection-Only`).
     - **🛡️ Prevention Mode (Chặn đứng):** Gửi payload sang Coraza SPOA WAF. Nếu phát hiện vi phạm luật CRS, chặn ngay lập tức với mã HTTP 403 Forbidden (`X-Blocked-By: Coraza-WAF-Shield`).
3. **Upstream Origin Server:** Máy chủ web thật (ví dụ: `http://192.168.1.50:8080` hoặc container `protected-app:80`) được đặt an toàn trong mạng nội bộ LAN / Docker Network, không bao giờ mở cổng trực tiếp ra Internet.

```
[Người dùng / Kẻ tấn công]
       │ (Request: Host: erp.company.com)
       ▼
┌────────────────────────────────────────────────────────────┐
│ HAProxy Reverse Proxy Gateway (Port 80/443)                │
│ • Nhận diện VHost: Host == erp.company.com                 │
│ • Kiểm tra Fast-Path IP Access Control (Blacklist/White)   │
│ • Phân luồng theo WAF Mode (Prevention / Detect / Bypass)  │
│ • Deep Packet Inspection qua Coraza SPOE (Port 9000)       │
└────────────────────────────────────────────────────────────┘
       │                                     │
   [An Toàn / Detection]                   [Tấn công & Prevention]
       │                                     ▼
       ▼                              [Trả HTTP 403 Forbidden]
┌──────────────────────────────────────┐  Header: X-Blocked-By: Coraza-WAF-Shield
│ Máy chủ Web gốc (Origin Server LAN)  │
│ 192.168.1.50:8080 / protected-app:80 │
└──────────────────────────────────────┘
```

---

## 2. Mô hình Dữ liệu (Database Schema)

Bảng SQLite `protected_sites`:
```sql
CREATE TABLE IF NOT EXISTS protected_sites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,                     -- Tên gợi nhớ (e.g., "Web Bán Hàng E-Commerce", "Cổng Dịch Vụ Khách Hàng")
    domain TEXT UNIQUE NOT NULL,            -- Hostname/Domain (e.g., "shop.mycompany.vn", "192.168.246.100")
    upstream_target TEXT NOT NULL,          -- Địa chỉ backend trong mạng LAN (e.g., "192.168.1.80:3000", "protected-app:80")
    port INTEGER DEFAULT 80,               -- Cổng lắng nghe ngoài của Gateway (80 / 443)
    ssl_enabled INTEGER DEFAULT 0,          -- 0: HTTP, 1: HTTPS (TLS Termination tại HAProxy)
    waf_mode TEXT DEFAULT 'prevention',     -- 'prevention' (Chặn 403), 'detection' (Chỉ ghi log), 'bypass' (Tắt WAF)
    status TEXT DEFAULT 'active',           -- 'active', 'disabled'
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
```

---

## 3. Quy chuẩn Điều Phối HAProxy & Cấu Hình Động (Dynamic VHost Template)

File cấu hình `/usr/local/etc/haproxy/haproxy.cfg` được tự động sinh (auto-sync) từ SQLite và áp dụng ngay lập tức qua tín hiệu SIGHUP mà không gián đoạn kết nối người dùng (`zero-downtime graceful reload`):

### 3.1. Cú pháp Phân Luồng Tri-State WAF trong HAProxy
```haproxy
frontend default
    bind *:80
    log-format "%ci:%cp [%t] %ft %b/%s %ST %B %{+Q}r %[var(txn.coraza.id)] spoa-error:%[var(txn.coraza.error)] waf-action:%[var(txn.coraza.action)]"

    # 1. IP Access Control Fast-Path
    acl is_whitelisted src -f /usr/local/etc/haproxy/rules/whitelist.ips
    acl is_blacklisted src -f /usr/local/etc/haproxy/rules/blacklist.ips
    http-request deny deny_status 403 hdr "X-Blocked-By" "HAProxy-IP-Blacklist" if is_blacklisted !is_whitelisted

    # 2. Coraza SPOE Engine Setup
    http-request set-var(txn.coraza.app) str(sample_app)
    filter spoe engine coraza config /usr/local/etc/haproxy/spoe-coraza.conf

    # 3. WAF Bypass ACL (lặp lại acl để tạo điều kiện OR)
    acl is_waf_bypass_mode hdr(host) -i trusted.domain.com
    http-request send-spoe-group coraza coraza-req if !is_whitelisted !is_waf_bypass_mode

    # 4. WAF Detection Mode ACL
    acl is_waf_detection_mode hdr(host) -i dev.domain.com

    # 5. Phân xử hành động WAF (Action Handlers)
    # Trong Detection mode: Bơm header cho upstream nhưng KHÔNG chặn 403
    http-request set-header X-WAF-Mode "Detection-Only" if is_waf_detection_mode
    http-request set-header X-WAF-Threat-Detected "True" if is_waf_detection_mode { var(txn.coraza.action) -m str deny }
    
    # Trong Prevention mode: Chặn đứng bằng HTTP 403
    http-request deny deny_status 403 hdr "X-Blocked-By" "Coraza-WAF-Shield" if { var(txn.coraza.action) -m str deny } !is_waf_detection_mode
    http-response deny deny_status 403 hdr "X-Blocked-By" "Coraza-WAF-Shield" if { var(txn.coraza.action) -m str deny } !is_waf_detection_mode

    # 6. Điều hướng Virtual Host (Dynamic Upstream Routing)
    acl host_site_1 hdr(host) -i shop.mycompany.vn
    use_backend backend_site_1 if host_site_1

backend backend_site_1
    mode http
    server origin_1 192.168.1.80:3000 check fall 3 rise 2
```

---

## 4. API Endpoints Phân Hệ Website Protection

| Phương thức | Đường dẫn | Chức năng | Mô tả chi tiết |
|---|---|---|---|
| `GET` | `/api/sites` | Lấy danh sách website | Kèm health status ping, độ trễ và số liệu đe dọa |
| `POST` | `/api/sites` | Thêm website mới | Validate domain trùng lặp, sync HAProxy cfg |
| `PUT` | `/api/sites/:id` | Sửa thông tin website | Cập nhật domain/upstream/waf_mode, reload HAProxy |
| `DELETE` | `/api/sites/:id` | Xóa website | Xóa khỏi DB và gỡ khỏi cấu hình HAProxy |
| `POST` | `/api/sites/:id/toggle` | Đổi WAF Mode | Nhận `{"waf_mode":"prevention"|"detection"|"bypass"}` hoặc luân phiên |
| `POST` | `/api/sites/:id/ping` | Kiểm tra Upstream | Ping kiểm tra tính khả dụng của máy chủ đích LAN |
| `POST` | `/api/sites/:id/test-waf` | Kiểm tra WAF Trực Tiếp | Bắn request chứa XSS probe với `Host: <site.domain>` vào HAProxy, đo mã trạng thái và trả kết quả chẩn đoán |

---

## 5. Quy Chuẩn Giao Diện Doanh Nghiệp (Enterprise SOC UX)

1. **Thanh Thống Kê KPI (4 Metric Strip Cards):**
   - **Tổng Website Bảo Vệ:** Tổng số site đang khai báo trên hệ thống.
   - **Máy Chủ Đích Trực Tuyến:** Tỷ lệ máy chủ origin ping thành công.
   - **Chế Độ Chặn (Prevention):** Số website đang ở trạng thái bảo vệ nghiêm ngặt (chặn đứng 403).
   - **Chế Độ Giám Sát (Detection):** Số website đang ở trạng thái log-only kiểm thử luật.
2. **Bộ Chuyển Đổi Trạng Thái 3 Cấp (Tri-State Segmented Switcher):**
   - Đặt trực tiếp trên từng hàng của bảng dữ liệu:
     - 🛡️ **Chặn** (Emerald Cyan - Prevention)
     - 👁️ **Giám Sát** (Amber Orange - Detection)
     - ⚪ **Tắt** (Muted Slate - Bypass)
   - Nhấn trực tiếp để chuyển chế độ ngay lập tức không cần mở modal phức tạp.
3. **Tổ Hợp Kiểm Thử Đa Chiều (Multi-Vector Defense Verification Suite):**
   - Mỗi website có nút `Kiểm tra WAF / Test WAF`.
   - Khi bấm, hệ thống thực thi chuỗi probe 5 vector tự động qua HAProxy và Coraza SPOA:
     1. `SQLi (CRS 942100)`: UNION SELECT authentication bypass probe.
     2. `XSS (CRS 941100)`: Inline script injection probe.
     3. `Path Traversal / LFI (CRS 930100)`: `/etc/passwd` directory traversal probe.
     4. `Scanner Fingerprint (CRS 913100)`: `sqlmap/1.7#dev` reconnaissance probe.
     5. `Legitimate Browser Pass-Through`: Benign Chrome request chứng minh 0 false-positives.
   - Modal hiển thị: 4 Thẻ KPI (Tỷ lệ phòng thủ `100%`, Xếp hạng `A+ Enterprise Shielded`, Độ trễ trung bình `ms`, Lưu lượng sạch `1/1 Pass`), Bảng chi tiết 5 probe kèm Payload/Headers/Verdict, và nút xuất báo cáo JSON.
4. **Giới Hạn Tần Suất Theo Website (Per-Site Wire-Speed Rate Limiting):**
   - Cấu hình `rate_limit_rpm` (Requests/Phút/IP) riêng biệt cho từng website.
   - HAProxy tạo stick-table L4/L7 độc lập trong backend block và trả HTTP 429 (`X-Blocked-By: aaWAF-Site-RateLimit`) khi vượt ngưỡng.
5. **Đường Dẫn HTTP Health Check Tùy Biến (Custom Health Check Path):**
   - Chỉ định `health_check_path` (e.g., `/health`, `/api/ping`).
   - HAProxy đồng bộ `option httpchk GET <path>`, backend Go ping định kỳ để cập nhật trạng thái trực tuyến.
6. **Hướng Dẫn Cấu Hình DNS Rõ Ràng (Reverse Proxy Onboarding Banner):**
   - Hiển thị tài liệu tóm tắt cơ chế trỏ bản ghi DNS A/CNAME về IP Gateway.
   - Giải thích rõ cơ chế giấu kín IP máy chủ gốc (Origin Concealment) để quản trị viên dễ dàng áp dụng cho website thật ngoài đời.
7. **Cài Đặt Chứng Chỉ SSL Tùy Biến (Custom Certificate & Private Key Upload):**
   - Hỗ trợ tải lên file `.crt/.pem` và `.key` hoặc dán trực tiếp chuỗi PEM qua giao diện.
   - Go backend xác thực cặp khóa bằng `tls.X509KeyPair` & `x509.ParseCertificate`, ghi bundle vào `/app/certs/<domain>.pem` và reload HAProxy zero-downtime.
8. **Trang Chặn 403 Forbidden Đẳng Cấp Cloudflare (High-Tech Block Page):**
   - File `/usr/local/etc/haproxy/errors/403.http` giao diện Cyber Shield Dark Mode sang trọng, hiệu ứng pulse glow đỏ, bảng đo dữ liệu (Target Domain, Client Ray ID, CRS Anomaly Score) và Accordion chẩn đoán kỹ thuật.
   - Kích hoạt qua cờ `default-errorfiles` trong toàn bộ cấu hình HAProxy.

---

## 6. Chuẩn Mực Giao Diện Sáng & Đẹp (Light SOC Command Theme)

1. **Loại Bỏ Khối Đen Cứng Nhắc (#0f172a):**
   - Khu vực hướng dẫn kịch bản LAN Demo, Modal Header và Khung xem trước payload cURL chuyển đổi sang nền Slate sáng sạch `#f8fafc` hoặc `#ffffff` với viền mảnh `#e2e8f0` và đổ bóng nhẹ `box-shadow: 0 1px 3px rgba(0,0,0,0.05)`.
   - Màu chữ văn bản kỹ thuật dùng `color: #0f172a`, mã nguồn dùng font `JetBrains Mono, monospace` với cú pháp màu hài hòa: cam hổ phách `#d97706`, xanh lục ngọc `#059669`, xanh dương `#0284c7`, đỏ `#dc2626`.
2. **Huy Hiệu Trạng Thái Pastel Chuẩn Quốc Tế:**
   - Multi-Tenant: Nền xanh lam nhạt `#eff6ff`, chữ `#1d4ed8`, viền `#bfdbfe`.
   - Origin Health: Nền xanh ngọc nhạt `#ecfdf5`, chữ `#047857`, viền `#a7f3d0`.
   - Prevention (Zero Bypass): Nền hồng đỏ nhạt `#fef2f2`, chữ `#b91c1c`, viền `#fecaca`.
   - Detection (Safe Dry-Run): Nền vàng hổ phách `#fffbeb`, chữ `#b45309`, viền `#fde68a`.
   - Rate Limit Badge: Nền xanh ngọc nhạt `#eff6ff`, chữ `#1d4ed8`, viền `#bfdbfe` (`⚡ 120 RPM`).
   - Custom Health Check: Nền xanh ngọc `#f0fdf4`, chữ `#15803d`, viền `#bbf7d0` (`🩺 /health`).

---

## 7. Quy Chuẩn Song Ngữ & Quốc Tế Hóa (Bilingual Standard: EN Default)

1. **Mặc Định Tiếng Anh (`lang === 'en'`):**
   - Toàn bộ giao diện mặc định hiển thị bằng tiếng Anh chuyên ngành an ninh mạng quốc tế.
2. **Đồng Bộ Hai Chiều Qua `useLanguage()`:**
   - Mọi chuỗi giao diện (KPI title, table columns, badges, tooltips, dialogs, toasts) bắt buộc phải sử dụng hàm `t('ws_*')` hoặc điều kiện `lang === 'vi' ? ... : ...`.
   - Không được để sót bất kỳ chuỗi tiếng Việt cố định nào khi người dùng chuyển sang ngôn ngữ tiếng Anh `[🇬🇧 EN]`.
3. **Bộ Từ Khóa Chuẩn:**
   - *Prevention Mode* ⇋ *Chế Độ Chặn (Prevention)*
   - *Detection Mode* ⇋ *Chế Độ Giám Sát (Detection)*
   - *Bypass Mode* ⇋ *Bỏ Qua / Tắt WAF (Bypass)*
   - *Origin Upstream Server* ⇋ *Máy Chủ Web Gốc (Upstream Target)*
   - *Live WAF Verification Suite* ⇋ *Tổ Hợp Kiểm Thử WAF Đa Chiều*
   - *Defense Success Rate* ⇋ *Tỷ Lệ Phòng Thủ Thành Công*

---

## 8. Cụm Ứng Dụng Web Mẫu & Kịch Bản Báo Cáo Bảo Vệ Đồ Án (Demo Web Suite & Council Runbook)

### 8.1. Danh Mục Các Trang Web Demo Có Sẵn Trong `protected-app`
1. **Hub Trung Tâm (`/index.html`):** Bảng điều khiển tích hợp ma trận nút bấm thử nghiệm và hướng dẫn các bước demo.
2. **Web Bán Hàng E-Commerce (`/shop.html`):** Demo cho **Prevention Mode** (nhập SQLi vào ô tìm kiếm sản phẩm sẽ bị 403 Forbidden).
3. **Cổng Thông Tin Nội Bộ HR Portal (`/portal.html`):** Demo cho **Detection Mode** (thử tải file `../../../../etc/passwd` request vẫn qua được nhưng Telegram reo chuông).
4. **Health Check JSON API (`/health`):** Demo tính năng Health Check Path đo độ trễ wire-speed ~1.2 ms.

### 8.2. Kịch Bản Diễn Tập 5 Bước Trước Hội Đồng
- **Bước 1 (Overview Walkthrough):** Mở Overview chỉ vào thanh Dual-Layer WAF Health (HAProxy L4, Coraza L7, GeoIP) $\rightarrow$ giải thích luồng lưu lượng.
- **Bước 2 (Multi-Vector Verification):** Mở Website Protection $\rightarrow$ bấm nút `Test WAF` $\rightarrow$ giải thích 5 vector probe với tỷ lệ bảo vệ 100% $\rightarrow$ tải file báo cáo JSON.
- **Bước 3 (Live Attack trên Web Thật):** Mở `/shop.html` $\rightarrow$ gõ `1' UNION SELECT null,username,password FROM users--` vào ô tìm kiếm $\rightarrow$ trang lỗi đỏ 403 Forbidden của HAProxy xuất hiện.
- **Bước 4 (Tri-State Switcher):** Quay lại Dashboard gạt sang `Detection Mode` $\rightarrow$ F5 lại trang shop $\rightarrow$ request lọt qua, mở `Interception Logs` thấy sự cố được lưu trữ thời gian thực.
- **Bước 5 (Rate Limiting HTTP 429):** Sửa website đặt `Rate Limit: 10 RPM` $\rightarrow$ F5 liên tục 11 lần $\rightarrow$ mã lỗi 429 xuất hiện, chứng minh khả năng chặn flood ở tầng wire-speed.

---

## 9. Kiến Trúc Mạng Liên Máy Cho Buổi Demo Báo Cáo (Multi-Machine Network Architecture)

### 9.1. Phân Tích Hiện Trạng Mạng Của Máy Ảo
- Hiện tại máy ảo đặt card mạng **NAT** với IP tĩnh `192.168.246.100/24`, default gateway `192.168.246.2` (dải `VMnet8` mặc định của VMware).
- Máy ảo có thể ping ra `8.8.8.8` vì VMware thực hiện **Source NAT (SNAT)** thông qua card mạng vật lý của laptop chủ.
- **Vấn đề cốt lõi khi kết nối với máy của bạn bè:**
  - Máy tính của người bạn (kết nối chung Wi-Fi/LAN, ví dụ dải `192.168.1.0/24`) **KHÔNG THỂ ping hay truy cập trực tiếp vào `192.168.246.100`** vì mạng NAT là mạng ảo cô lập bên trong máy tính chủ, router Wi-Fi không hề biết đường định tuyến tới mạng `192.168.246.0/24`.

```
[Máy Bạn Bè: Web Gốc]                 [Router Wi-Fi / Hotspot]              [Laptop Chủ Của Bạn]
  IP: 192.168.1.120      <─────────>       Dải: 192.168.1.0/24     <─────────>  IP Wi-Fi: 192.168.1.15
                                                                                   │
                                                                           [VMware NAT Virtual Switch]
                                                                                   │ (Cô lập!)
                                                                           [Máy Ảo aaWAF]
                                                                             IP: 192.168.246.100
                                                                             (Máy bạn KHÔNG THẤY được!)
```

### 9.2. Hai Phương Án Triển Khai Thực Tế

#### 🌟 Phương Án A (Khuyên Dùng Nhất - Chuẩn Chuyên Ngành): Chuyển Sang Card Bridged (Cầu Nối)
- **Nguyên lý:** Card mạng ảo của máy ảo gắn thẳng vào card Wi-Fi/LAN vật lý của máy chủ. Máy ảo trở thành một thiết bị độc lập trong mạng LAN, nhận IP cùng dải với máy bạn bè (ví dụ `192.168.1.150`).
- **Ưu điểm:**
  - Hai máy nhìn thấy nhau 2 chiều trong suốt (Direct L2/L3 Bridging).
  - Không cần sửa cấu hình NAT hay mở port rườm rà.
  - Phù hợp nhất khi mang lên giảng đường / hội đồng: Cả 2 laptop chỉ cần cùng bắt chung Wi-Fi trường học hoặc 1 điểm phát sóng Hotspot từ điện thoại di động (4G Phone Hotspot).
- **Các bước thực hiện:**
  1. Trong VMware: Vào **VM Settings** $\rightarrow$ **Network Adapter** $\rightarrow$ Chọn **Bridged (Replicate physical network connection state)**.
  2. Trong máy ảo Linux: Do trước đó bạn gán IP tĩnh `192.168.246.100`, bạn cần chuyển netplan sang cấp phát IP tự động (DHCP) từ router Wi-Fi:
     ```bash
     # Sửa file netplan (ví dụ /etc/netplan/00-installer-config.yaml)
     network:
       version: 2
       ethernets:
         ens33: # (hoặc tên card mạng tương ứng: ip link)
           dhcp4: true
     # Áp dụng cấu hình:
     sudo netplan apply
     ```
  3. Kiểm tra IP mới: `ip a` (ví dụ nhận được `192.168.1.150`). Ping thử sang máy bạn `ping 192.168.1.120`.

#### 🛠️ Phương Án B (Giữ Nguyên IP Tĩnh NAT): Cấu Hình Port Forwarding Trên VMware
- Nếu bạn không muốn đổi IP tĩnh `192.168.246.100` của máy ảo:
  1. Mở VMware trên máy chủ Windows: Chọn menu **Edit** $\rightarrow$ **Virtual Network Editor**.
  2. Chọn card **VMnet8 (NAT)** $\rightarrow$ Bấm **NAT Settings**.
  3. Bấm **Add** để mở chuyển tiếp cổng:
     - Host Port: `80` $\rightarrow$ Virtual Machine IP: `192.168.246.100`, Port: `80`
     - Host Port: `8080` $\rightarrow$ Virtual Machine IP: `192.168.246.100`, Port: `8080`
  4. Lúc này, máy bạn bè truy cập vào IP Wi-Fi của máy laptop thật của bạn (ví dụ `http://192.168.1.15:80`), VMware sẽ tự động forward vào WAF `192.168.246.100`.
  5. Đồng thời từ trong máy ảo `192.168.246.100`, WAF vẫn trỏ được ra ngoài máy bạn `192.168.1.120:80` qua default gateway NAT.

---

## 10. Kịch Bản Thao Tác Thêm Mới Website & Demo Bảo Vệ Máy Bạn (Council Demo Runbook)

1. **Bước 1 (Thêm Website Mới Trên Giao Diện):**
   - Vào trang **Website Protection** trên aaWAF Dashboard.
   - Bấm nút **+ Thêm Website Mới (Add Protected Site)**.
   - Điền thông tin:
     - **Tên Gợi Nhớ:** `Cổng Dịch Vụ Của Bạn Tôi (Partner Web App)`
     - **Tên Miền (Domain):** `ban-than.com` (hoặc nhập chính IP Gateway của máy WAF, e.g. `192.168.1.150`).
     - **Máy Chủ Đích (Upstream Target):** `192.168.1.120:80` (IP máy bạn đang host web).
     - **Chế Độ WAF:** `🛡️ Chặn Đứng (Prevention)`.
     - **Giới Hạn Tần Suất:** `60` requests/phút.
     - **Đường Dẫn Health Check:** `/` (hoặc `/health`).
   - Bấm **Thêm Website**.
2. **Bước 2 (Kiểm Tra Đồng Bộ HAProxy):**
   - Hệ thống tự động ghi cấu hình vào SQLite và gọi `SIGHUP` reload HAProxy trong `< 10ms`.
   - Bấm nút **Ping** bên cạnh website vừa tạo: Hệ thống hiển thị huy hiệu `ONLINE` kèm độ trễ mạng TCP (e.g. `~1.8 ms`), chứng minh WAF đã kết nối thông suốt tới máy bạn.
3. **Bước 3 (Thực Hiện Tấn Công Thử Nghiệm Từ Máy Thứ 3 Hoặc Máy Của Bạn):**
   - Người bạn hoặc bất kỳ ai trong mạng truy cập vào WAF:
     ```bash
     # Truy cập bình thường:
     curl -i http://<IP_MAY_WAF>/
     # Thử tấn công SQLi:
     curl -i "http://<IP_MAY_WAF>/?id=1'%20UNION%20SELECT%20null,username,password%20FROM%20users--"
     ```
   - Kết quả: HAProxy trả về mã **HTTP 403 Forbidden** kèm header `X-Blocked-By: Coraza-WAF-Shield`. Máy chủ thật của người bạn hoàn toàn không phải chịu bất kỳ tải độc hại nào!



