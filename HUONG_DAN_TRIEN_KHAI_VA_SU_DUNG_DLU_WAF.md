# TÀI LIỆU HƯỚNG DẪN TRIỂN KHAI VÀ SỬ DỤNG HỆ THỐNG
## DLU-WAF ENTERPRISE (aaWAF)
### Hệ thống Tường lửa Ứng dụng Web Phân tán (HAProxy + Coraza SPOA + Go + React)

---

## MỤC LỤC
1. [GIỚI THIỆU CHUNG](#1-giới-thiệu-chung)
2. [GIAI ĐOẠN 1: THIẾT LẬP MÁY ẢO (VIRTUAL MACHINE SETUP)](#2-giai-đoạn-1-thiết-lập-máy-ảo-virtual-machine-setup)
   - 2.1. Yêu cầu cấu hình phần cứng
   - 2.2. Hướng dẫn tạo máy ảo trên VMware / VirtualBox / Proxmox
   - 2.3. Cài đặt hệ điều hành Ubuntu Server
   - 2.4. Cấu hình mạng IP tĩnh và SSH
3. [GIAI ĐOẠN 2: CÀI ĐẶT MÔI TRƯỜNG & CHUẨN BỊ (PREREQUISITES)](#3-giai-đoạn-2-cài-đặt-môi-trường--chuẩn-bị-prerequisites)
   - 3.1. Cập nhật hệ thống & cài các gói bổ trợ
   - 3.2. Cài đặt Docker & Docker Compose
   - 3.3. Cấu hình Firewall UFW & Giải phóng xung đột cổng 80/443
4. [GIAI ĐOẠN 3: TRIỂN KHAI VÀ KHỞI CHẠY DỰ ÁN](#4-giai-đoạn-3-triển-khai-và-khởi-chạy-dự-án)
   - 4.1. Đưa mã nguồn lên máy ảo
   - 4.2. Phân quyền và cấu trúc thư mục
   - 4.3. Khởi động hệ thống (1 Lệnh duy nhất)
   - 4.4. Kiểm tra trạng thái hoạt động (Health Check)
5. [GIAI ĐOẠN 4: ĐĂNG NHẬP VÀ QUẢN TRỊ TÀI KHOẢN BAN ĐẦU](#5-giai-đoạn-4-đăng-nhập-và-quản-trị-tài-khoản-ban-đầu)
   - 5.1. Lấy mật khẩu khởi tạo của Super Admin
   - 5.2. Đăng nhập giao diện Web Dashboard
   - 5.3. Đổi mật khẩu và mở khóa tài khoản (CLI)
6. [GIAI ĐOẠN 5: HƯỚNG DẪN SỬ DỤNG CÁC PHÂN HỆ DASHBOARD](#6-giai-đoạn-5-hướng-dẫn-sử-dụng-các-phân-hệ-dashboard)
   - 6.1. Màn hình Overview (Tổng quan an ninh SOC)
   - 6.2. Phân hệ Interception Logs (Nhật ký đánh chặn & Pháp chứng số)
   - 6.3. Phân hệ Website Protection (Bảo vệ đa mục tiêu Multi-Site VHost)
   - 6.4. Phân hệ Custom Rules (Tùy biến luật & Vá lỗ hổng ảo Virtual Patching)
   - 6.5. Phân hệ IP Access Control (Blacklist / Whitelist & TTL)
   - 6.6. Phân hệ Geo-Fencing (Rào chắn địa lý quốc gia)
   - 6.7. Cấu hình Cảnh báo Telegram Bot thông minh
7. [GIAI ĐOẠN 6: KỊCH BẢN KIỂM THỬ THỰC HÀNH (PENETRATION TESTING)](#7-giai-đoạn-6-kịch-bản-kiểm-thử-thực-hành-penetration-testing)
   - 7.1. Chạy bài kiểm thử tự động
   - 7.2. Kiểm thử thủ công từng loại tấn công OWASP Top 10
8. [GIAI ĐOẠN 7: BẢO TRÌ, SAO LƯU & XỬ LÝ SỰ CỐ (TROUBLESHOOTING)](#8-giai-đoạn-7-bảo-trì-sao-lưu--xử-lý-sự-cố-troubleshooting)

---

## 1. GIỚI THIỆU CHUNG

**DLU-WAF (aaWAF Enterprise)** là giải pháp Tường lửa ứng dụng web cấp doanh nghiệp, áp dụng mô hình xử lý ngoại tuyến bất đồng bộ (**Out-of-Process Asynchronous Stream Processing**). Hệ thống bao gồm 4 khối chính:
1. **HAProxy 2.8 Reverse Proxy:** Cổng Ingress Gateway tiếp nhận lưu lượng HTTP/HTTPS (Port 80/443), phân luồng Virtual Host và áp dụng lọc IP nhanh tầng 1.
2. **Coraza SPOA Engine:** Lõi phân tích an ninh viết bằng Golang, tích hợp bộ luật chuẩn quốc tế **OWASP Core Rule Set (CRS v4.9.0)** và thư viện `libinjection` chống SQLi/XSS.
3. **Go Management API Server (Port 8080):** Tiếp nhận log audit thời gian thực, quản lý cơ sở dữ liệu SQLite WAL, điều phối đồng bộ cấu hình và kích hoạt cảnh báo Telegram.
4. **React Enterprise SOC Dashboard:** Giao diện quản trị đồ họa trực quan (Web UI) hỗ trợ Dark Mode và song ngữ Anh - Việt.

---

## 2. GIAI ĐOẠN 1: THIẾT LẬP MÁY ẢO (VIRTUAL MACHINE SETUP)

### 2.1. Yêu cầu cấu hình phần cứng khuyến nghị
* **Hệ điều hành khách (Guest OS):** Ubuntu Server 22.04 LTS hoặc 24.04 LTS (x86_64).
* **CPU:** Tối thiểu 2 vCPU (Khuyến nghị 4 vCPU cho môi trường tải cao).
* **RAM:** Tối thiểu 2 GB (Khuyến nghị **4 GB RAM** để build và chạy đa luồng mượt mà).
* **Dung lượng ổ cứng (Disk):** Tối thiểu 30 GB SSD.
* **Chế độ mạng (Network Adapter):** 
  - Chọn **Bridged Adapter** (Cầu nối mạng) để máy ảo nhận một địa chỉ IP riêng cùng dải với mạng LAN/Wifi của máy thật (thuận tiện cho việc truy cập Dashboard và test từ các máy khác).
  - Hoặc chọn **NAT** (nếu dùng NAT, cần cấu hình Port Forwarding các cổng: 80, 443, 8080, 8404).

---

### 2.2. Hướng dẫn tạo máy ảo trên VMware / VirtualBox / Proxmox

#### Cách làm trên VMware Workstation:
1. Mở VMware $\rightarrow$ Chọn **Create a New Virtual Machine** $\rightarrow$ Chọn **Typical (recommended)** $\rightarrow$ **Next**.
2. Chọn **Installer disc image file (iso)** $\rightarrow$ Duyệt tới tệp ISO `ubuntu-22.04.x-live-server-amd64.iso`.
3. Đặt tên máy ảo: `DLU-WAF-Server`.
4. Cấp ổ đĩa: **30 GB** $\rightarrow$ Chọn *Store virtual disk as a single file*.
5. Nhấn **Customize Hardware...**:
   - **Memory:** Kéo lên **2048 MB** (hoặc **4096 MB**).
   - **Processors:** Chọn **2 Cores** (bật tính năng *Virtualize Intel VT-x/AMD-V*).
   - **Network Adapter:** Chọn **Bridged: Connected directly to the physical network**.
6. Nhấn **Finish** và bật máy ảo.

---

### 2.3. Cài đặt hệ điều hành Ubuntu Server
1. Khi màn hình khởi động GRUB hiện lên, chọn **Try or Install Ubuntu Server**.
2. Chọn ngôn ngữ: **English** $\rightarrow$ Bàn phím: **English (US)**.
3. Kiểu cài đặt: Chọn **Ubuntu Server (minimized)** hoặc **Ubuntu Server** tiêu chuẩn.
4. **Network connections:** Máy sẽ tự nhận IP qua DHCP (ghi lại IP này, ví dụ: `192.168.1.50`).
5. **Storage configuration:** Chọn *Use an entire disk* $\rightarrow$ Bỏ chọn *Set up this disk as an LVM group* (hoặc để mặc định) $\rightarrow$ **Done** $\rightarrow$ **Continue**.
6. **Profile setup:**
   - *Your name:* `admin`
   - *Your server's name:* `dlu-waf-node1`
   - *Pick a username:* `wafadmin` (hoặc tên bạn muốn)
   - *Choose a password:* Nhập mật khẩu quản trị máy ảo (nhớ kỹ mật khẩu này).
7. **SSH Setup:** Tích chọn `[X] Install OpenSSH server` (Bắt buộc để kết nối từ xa qua Mobaxterm/PuTTY).
8. **Featured Server Snaps:** Nhấn **Done** (bỏ qua, không cài thêm snap nào).
9. Chờ quá trình cài hoàn tất $\rightarrow$ Chọn **Reboot Now** $\rightarrow$ Rút đĩa ISO ảo (nhấn Enter khi được nhắc).

---

### 2.4. Cấu hình mạng IP tĩnh và SSH (Tùy chọn khuyến nghị)
Đăng nhập vào máy ảo với user đã tạo, kiểm tra địa chỉ IP:
```bash
ip addr show
```
*(Khuyến nghị sử dụng các công cụ như PuTTY, MobaXterm hoặc Terminal trên máy thật để SSH vào máy ảo giúp copy/paste lệnh dễ dàng):*
```bash
ssh wafadmin@192.168.1.50
```

---

## 3. GIAI ĐOẠN 2: CÀI ĐẶT MÔI TRƯỜNG & CHUẨN BỊ (PREREQUISITES)

### 3.1. Cập nhật hệ thống
Chạy lệnh cập nhật danh mục gói phần mềm của hệ điều hành:
```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y curl wget git nano unzip tar ufw jq htop net-tools
```

---

### 3.2. Cài đặt Docker Engine & Docker Compose chính chủ
Hệ thống DLU-WAF cần Docker để khởi chạy các vi dịch vụ. Bạn có thể cài nhanh bằng script chuẩn của Docker:

```bash
# 1. Tải và chạy script cài đặt Docker chính chủ từ Docker Inc.
curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh

# 2. Thêm người dùng hiện tại vào nhóm docker (để chạy docker không cần gõ sudo)
sudo usermod -aG docker $USER

# 3. Kích hoạt và bật tự khởi động cho dịch vụ Docker
sudo systemctl enable docker
sudo systemctl start docker

# 4. Kiểm tra phiên bản Docker & Docker Compose
docker --version
docker compose version
```
*(Nếu hệ thống báo chưa nhận nhóm docker, bạn chỉ cần gõ `newgrp docker` hoặc đăng xuất SSH rồi đăng nhập lại).*

---

### 3.3. Cấu hình Firewall UFW & Giải phóng xung đột cổng 80/443
WAF cần chiếm giữ cổng **80 (HTTP)** và **443 (HTTPS)** để làm Gateway tiếp nhận traffic.

1. **Kiểm tra xem máy ảo có cài sẵn Apache2 hay Nginx làm kẹt cổng không:**
   ```bash
   sudo ss -tlpn | grep -E ':(80|443) '
   ```
   *Nếu thấy apache2 hoặc nginx đang chạy, hãy tắt và vô hiệu hóa:*
   ```bash
   sudo systemctl stop apache2 2>/dev/null || true
   sudo systemctl disable apache2 2>/dev/null || true
   sudo systemctl stop nginx 2>/dev/null || true
   sudo systemctl disable nginx 2>/dev/null || true
   ```

2. **Mở các cổng cần thiết trên tường lửa máy ảo (UFW):**
   ```bash
   sudo ufw allow 22/tcp      # Cổng SSH điều khiển từ xa
   sudo ufw allow 80/tcp      # Cổng Web Ingress (WAF Gateway)
   sudo ufw allow 443/tcp     # Cổng Web HTTPS Ingress (SSL/TLS WAF)
   sudo ufw allow 8080/tcp    # Cổng Go Backend API & Web SOC Dashboard
   sudo ufw allow 8404/tcp    # Cổng HAProxy Stats giám sát hiệu năng
   sudo ufw --force enable
   sudo ufw status
   ```

---

## 4. GIAI ĐOẠN 3: TRIỂN KHAI VÀ KHỞI CHẠY DỰ ÁN

### 4.1. Đưa mã nguồn lên máy ảo
Bạn có thể chuyển file nén phát hành `aawaf-enterprise-release.tar.gz` (hoặc thư mục dự án) vào máy ảo bằng lệnh `scp` từ máy thật:

```bash
# Thực hiện từ máy tính của bạn (nơi chứa file nén dự án):
scp aawaf-enterprise-release.tar.gz wafadmin@192.168.1.50:/home/wafadmin/
```

Trên máy ảo, giải nén và truy cập thư mục dự án:
```bash
cd /home/wafadmin
tar -xzvf aawaf-enterprise-release.tar.gz
# Hoặc nếu là thư mục waf-project:
cd waf-project/
```

---

### 4.2. Phân quyền thực thi cho các script
Cấp quyền thực thi cho bộ công cụ điều khiển:
```bash
chmod +x *.sh
```

Cấu trúc các tệp quan trọng trong dự án:
* `waf.sh`: Trình điều khiển trung tâm (CLI Control Center & Interactive Menu).
* `docker-compose.yml`: Khai báo 4 cụm container (`haproxy`, `coraza-spoa`, `backend`, `protected-app`).
* `haproxy/`: Chứa `haproxy.cfg`, bộ lọc SPOE `coraza-spoe.cfg`, danh sách `blacklist.acl`, `whitelist.acl`.
* `coraza-spoa/`: Chứa file cấu hình Coraza WAF và bộ quy tắc OWASP Core Rule Set (`rules/`).
* `backend/`: Mã nguồn Go Backend API Server, CSDL SQLite (`waf.db`), cơ sở dữ liệu GeoIP.
* `frontend/dist/`: Bản build sẵn của React Dashboard (không cần cài NodeJS trên máy ảo).

---

### 4.3. Khởi động hệ thống (Chỉ 1 Lệnh duy nhất)

Chạy lệnh khởi động qua script điều khiển:
```bash
./waf.sh start
```
*Script sẽ tự động:*
1. Kiểm tra môi trường Docker và tài nguyên máy ảo (CPU, RAM, Disk).
2. Tự động kiểm tra và giải phóng cổng 80/443 nếu bị chiếm.
3. Kéo/Build các Docker Container theo đúng kiến trúc.
4. Tạo CSDL SQLite WAL và sinh mật khẩu quản trị an toàn ngẫu nhiên.
5. In ra màn hình bảng thông tin địa chỉ truy cập Dashboard.

---

### 4.4. Kiểm tra trạng thái hoạt động (Health Check)
Gõ lệnh sau để xem tình trạng sức khỏe của từng thành phần:
```bash
./waf.sh status
```

Màn hình sẽ hiển thị:
* **Container `haproxy`:** Running (Port 80, 443, 8404) $\rightarrow$ **HEALTHY**
* **Container `coraza-spoa`:** Running (SPOP Port 9000) $\rightarrow$ **HEALTHY**
* **Container `waf-backend`:** Running (API Port 8080) $\rightarrow$ **HEALTHY**
* **Container `protected-app`:** Running (Nginx Web mẫu) $\rightarrow$ **HEALTHY**

---

## 5. GIAI ĐOẠN 4: ĐĂNG NHẬP VÀ QUẢN TRỊ TÀI KHOẢN BAN ĐẦU

### 5.1. Lấy thông tin tài khoản Super Admin
Hệ thống aaWAF Enterprise áp dụng quy chuẩn an ninh Zero-Touch Bootstrap, tự động sinh mật khẩu ngẫu nhiên bảo mật cao (16 ký tự) trong lần đầu khởi chạy.

Để xem mật khẩu Admin, chạy lệnh:
```bash
./waf.sh password
```
*Kết quả mẫu:*
```
======================================================
  aaWAF Enterprise · Master Administrator Credentials
======================================================
  Tài khoản: admin
  Mật khẩu : aB7#kL9$mP2!qR8x
======================================================
```

---

### 5.2. Đăng nhập giao diện Web Dashboard
1. Mở trình duyệt web trên máy tính của bạn (Chrome, Edge, Firefox).
2. Truy cập vào địa chỉ:
   ```
   http://<IP_MÁY_ẢO>:8080
   ```
   *(Ví dụ: `http://192.168.1.50:8080`)*
3. Nhập thông tin đăng nhập:
   - **Tên đăng nhập:** `admin`
   - **Mật khẩu:** *(Mật khẩu vừa lấy từ lệnh `./waf.sh password`)*
4. Nhấn **Đăng nhập (Sign In)** để vào giao diện chính.

---

### 5.3. Các lệnh quản lý tài khoản hữu ích từ CLI
* **Đặt mật khẩu quản trị tự chọn:**
  ```bash
  ./waf.sh reset-password admin MatKhauMoiCuaBan123@
  ```
* **Mở khóa tài khoản khi bị khóa do gõ sai quá 5 lần (Brute-force Lockout):**
  ```bash
  ./waf.sh unlock admin
  ```
* **Xem danh sách toàn bộ tài khoản:**
  ```bash
  ./waf.sh users
  ```

---

## 6. GIAI ĐOẠN 5: HƯỚNG DẪN SỬ DỤNG CÁC PHÂN HỆ DASHBOARD

Sau khi đăng nhập thành công, bạn sẽ thấy thanh điều hướng bên trái gồm 8 phân hệ chính:

```
┌────────────────────────────────────────────────────────┐
│  aaWAF ENTERPRISE · CONTROL CENTER                     │
├────────────────────────────────────────────────────────┤
│  📊  Overview               (Tổng quan an ninh)         │
│  🛡️   Interception Logs      (Nhật ký ngăn chặn & Pháp chứng)│
│  🌐  Website Protection     (Bảo vệ Multi-Site VHost)  │
│  📜  Custom Rules           (Tùy biến luật & Virtual Patch)│
│  🚫  IP Access Control      (Quản lý Blacklist/Whitelist)│
│  🌍  Geo-Fencing            (Rào chắn địa lý quốc gia) │
│  ⚙️   Settings & Telegram    (Cài đặt & Bot báo động)   │
└────────────────────────────────────────────────────────┘
```

---

### 6.1. Màn hình Overview (Tổng quan an ninh SOC)
* **Thẻ chỉ số tổng hợp (KPI Cards):**
  - **Total Requests:** Tổng lưu lượng truy cập đi qua cổng WAF.
  - **Blocked Attacks:** Số đòn tấn công độc hại đã bị Coraza phát hiện và chặn đứng.
  - **Active Protection:** Trạng thái bảo vệ thời gian thực (Hiển thị *Protected* xanh lá).
  - **System Health:** Tình trạng CPU, RAM và Uptime của cụm HAProxy & Coraza.
* **Biểu đồ lưu lượng 24h (Traffic Analysis):** Phân biệt rõ giữa luồng truy cập hợp lệ (màu xanh dương) và các cuộc tấn công bị triệt tiêu (màu đỏ).
* **Phân bố loại tấn công (Attack Types Distribution):** Biểu đồ tròn trực quan hóa tỷ lệ các đòn tấn công: SQL Injection, XSS, Path Traversal, Bot Scanners, RCE.
* **Bản đồ nguồn gốc tấn công (Top Attacking Countries):** Danh sách các quốc gia xuất phát nhiều yêu cầu độc hại nhất kèm cờ hiệu quốc gia và số lần vi phạm.

---

### 6.2. Phân hệ Interception Logs (Nhật ký đánh chặn & Pháp chứng số)
Đây là công cụ quan trọng nhất dành cho chuyên viên an ninh mạng (SOC Analyst):
* **Bảng danh sách sự kiện tấn công (Live Feed):** Cập nhật tức thời qua WebSocket khi có một gói tin độc hại bị chặn mà không cần tải lại trang.
* **Tìm kiếm & Bộ lọc thông minh:** Cho phép lọc theo Địa chỉ IP, URI mục tiêu, Rule ID vi phạm, Mức độ nghiêm trọng (`CRITICAL`, `HIGH`, `MEDIUM`).
* **Xem chi tiết pháp chứng (Threat Forensics Ultra):** Nhấn vào một sự kiện để mở Modal điều tra:
  - **Target Info:** Phương thức HTTP (GET/POST), URI, User-Agent, Thời gian chính xác đến mili-giây.
  - **Violation Details:** Tên bộ luật CRS bị kích hoạt, điểm phạt bất thường (Anomaly Score), thông điệp cảnh báo.
  - **Payload Inspector:** Xem trực tiếp đoạn mã độc mà kẻ tấn công gửi lên ở 2 chế độ:
    + *Decoded Viewer:* Đoạn mã đã được bóc tách và giải mã ký tự đặc biệt.
    + *Hex Viewer:* Mã nhị phân nguyên bản phục vụ lập báo cáo điều tra chứng cứ số.
* **Xuất báo cáo:** Hỗ trợ nút **Export CSV / JSON** để tải dữ liệu về máy phục vụ làm báo cáo thực tập hoặc nộp cho cơ quan.

---

### 6.3. Phân hệ Website Protection (Bảo vệ đa mục tiêu Multi-Site VHost)
Cho phép bảo vệ cùng lúc nhiều máy chủ web khác nhau của thư viện/nhà trường:
1. **Thêm website mới cần bảo vệ:**
   - Nhấn nút **+ Add Website**.
   - **Domain / Host Header:** Nhập tên miền (ví dụ: `thuvien.dlu.edu.vn` hoặc `opac.dlu.edu.vn`).
   - **Upstream Target:** Nhập địa chỉ IP và Port của máy chủ web nội bộ thật (ví dụ: `192.168.1.100:80`).
   - **WAF Mode (Chế độ WAF):**
     + `Prevention` *(Mặc định - Khuyến nghị):* Phát hiện và chặn đứng lập tức (Trả về mã lỗi 403 Forbidden).
     + `Detection`: Chỉ ghi log cảnh báo, không chặn (dùng để theo dõi kiểm thử xem có chặn nhầm tính năng nào không).
     + `Bypass`: Tắt WAF tạm thời cho website này, chuyển tiếp toàn bộ traffic nguyên vẹn.
   - Nhấn **Save Website**.
2. **Kiểm tra WAF tức thì (Smoke Test WAF):**
   - Trên danh sách website, mỗi trang đều có nút **Smoke Test**. Khi nhấn, hệ thống sẽ tự động bắn một request kiểm tra xem WAF có đang chắn trước website thành công hay không.

---

### 6.4. Phân hệ Custom Rules (Tùy biến luật & Vá lỗ hổng ảo Virtual Patching)
Cho phép quản trị viên tự bổ sung luật ModSecurity SecRule mà không cần can thiệp vào mã nguồn website:
1. Nhấn nút **+ Create Custom Rule**.
2. **Rule Description:** Nhập mô tả (Ví dụ: *Vá lỗ hổng CVE-2026 thư viện số*).
3. **Cú pháp SecRule:** Nhập luật theo chuẩn ModSecurity RFC. Ví dụ chặn truy cập file `.env` hoặc file cấu hình:
   ```modsecurity
   SecRule REQUEST_URI "@contains /.env" \
       "id:100005,phase:1,deny,status:403,log,msg:'Block unauthorized access to .env config'"
   ```
4. Nhấn nút **Verify Syntax** để hệ thống kiểm tra cú pháp xem có bị lỗi chính tả không.
5. Nhấn **Save & Deploy**: Hệ thống tự động ghi vào `/etc/coraza-spoa/rules/custom_rules.conf` và nạp lại luật trong vòng **0.5 giây (Zero-Downtime)**.

---

### 6.5. Phân hệ IP Access Control (Blacklist / Whitelist & TTL)
Quản trị danh sách địa chỉ IP được phép hoặc bị cấm truy cập:
1. **Chặn IP độc hại (Add Blacklist):**
   - Nhập IP (ví dụ: `192.168.1.200` hoặc dải mạng `10.0.0.0/24`).
   - **Lý do (Reason):** Nhập lý do (ví dụ: *IP dò quét lỗ hổng liên tục*).
   - **Thời gian hiệu lực (TTL):** 
     + Chọn `1 Hour`, `24 Hours`, `7 Days`, hoặc `Permanent` (Vĩnh viễn).
     + *Điểm ưu việt:* Khi hết thời gian TTL, hệ thống có daemon chạy ngầm tự động xóa IP này khỏi danh sách và gỡ lệnh chặn, quản trị viên không cần phải nhớ để xóa thủ công!
2. **Danh sách trắng (Whitelist):**
   - Thêm IP của máy quản trị viên hoặc các dịch vụ tích hợp tin cậy để không bao giờ bị WAF kiểm tra hay chặn nhầm.

---

### 6.6. Phân hệ Geo-Fencing (Rào chắn địa lý quốc gia)
Bảo vệ hệ thống dựa trên vị trí địa lý của địa chỉ IP:
* **Chế độ 1 - Default Allow (Mặc định cho phép):** Mọi quốc gia đều truy cập được, chỉ chặn danh sách một số quốc gia được chỉ định (Blacklist Countries).
* **Chế độ 2 - Default Deny / VN Only (Chỉ cho phép Việt Nam):** Cực kỳ hữu dụng cho các dịch vụ nội bộ trường học/thư viện. Hệ thống chỉ cho phép các IP đến từ **Việt Nam (VN)** truy cập, toàn bộ các truy vấn xuất phát từ nước ngoài sẽ bị ngắt kết nối ngay tại cửa ngõ HAProxy.

---

### 6.7. Cấu hình Cảnh báo Telegram Bot thông minh
Nhận tin nhắn báo động tức thì về điện thoại di động khi có tấn công nguy hiểm:
1. **Tạo Bot Telegram:** Mở Telegram $\rightarrow$ Tìm bot `@BotFather` $\rightarrow$ Gõ `/newbot` $\rightarrow$ Đặt tên và lấy chuỗi **Bot Token** (dạng `123456789:ABCdefGHI...`).
2. **Lấy Chat ID:** Nhắn tin bất kỳ cho bot vừa tạo, sau đó mở bot `@userinfobot` để xem số **Id** của bạn (dạng `987654321`).
3. **Cấu hình trên Dashboard:**
   - Vào mục **Settings** $\rightarrow$ Kéo xuống phần **Telegram Alerts**.
   - Dán **Bot Token** và **Chat ID** vào ô tương ứng $\rightarrow$ Bật công tắc **Enable Telegram Notification**.
   - Nhấn **Send Test Alert**: Điện thoại của bạn sẽ rung lên nhận ngay tin nhắn mẫu!
4. **Tương tác 2 chiều với Bot:** Bạn có thể chat trực tiếp với bot bằng các lệnh:
   - `/status`: Kiểm tra nhanh tình trạng hệ thống WAF.
   - `/stats`: Xem số đòn tấn công trong ngày.
   - `/block <IP>`: Ra lệnh cấm một IP ngay từ điện thoại.
   - `/unblock <IP>`: Gỡ cấm cho một IP.

---

## 7. GIAI ĐOẠN 6: KỊCH BẢN KIỂM THỬ THỰC HÀNH (PENETRATION TESTING)

Để chứng minh hệ thống hoạt động hiệu quả cho buổi báo cáo hoặc hội đồng chấm thi, hãy thực hiện các bài test sau:

### 7.1. Chạy bài kiểm thử tự động (1-Click Test Suite)
Mở cửa sổ dòng lệnh trên máy chủ hoặc máy client, chạy lệnh:
```bash
./waf.sh test
# Hoặc chạy script chuyên dụng:
./test_waf.sh
```
*Hệ thống sẽ tự động bắn 5 kịch bản tấn công mẫu và in ra kết quả:*
```
[1/5] Testing SQL Injection Attack Payload...      ==> [ BLOCKED: 403 Forbidden ] (Rule 942100)
[2/5] Testing Cross-Site Scripting (XSS)...       ==> [ BLOCKED: 403 Forbidden ] (Rule 941100)
[3/5] Testing Path Traversal / LFI...             ==> [ BLOCKED: 403 Forbidden ] (Rule 930100)
[4/5] Testing Vulnerability Scanner User-Agent... ==> [ BLOCKED: 403 Forbidden ] (Rule 913100)
[5/5] Testing Legitimate Normal Request...        ==> [ PASSED: 200 OK ]
```

---

### 7.2. Kiểm thử thủ công bằng cURL & Trình duyệt

#### Bài test 1: Tấn công SQL Injection (SQLi)
* Chạy lệnh từ terminal:
  ```bash
  curl -i "http://<IP_MÁY_ẢO>:80/index.html?id=1'%20OR%20'1'='1"
  ```
* **Kết quả nhận được:**
  ```http
  HTTP/1.1 403 Forbidden
  content-type: text/html
  x-blocked-by: Coraza-WAF-Shield
  
  <html><head><title>403 Forbidden</title></head>
  <body><h1>403 Forbidden - Blocked by aaWAF Enterprise</h1></body></html>
  ```

#### Bài test 2: Tấn công Cross-Site Scripting (XSS)
* Chạy lệnh gửi payload script độc:
  ```bash
  curl -i -X POST "http://<IP_MÁY_ẢO>:80/feedback" -d "comment=<script>alert('pwned')</script>"
  ```
* **Kết quả:** Nhận ngay mã lỗi `403 Forbidden`.

#### Bài test 3: Tấn công Path Traversal (Đọc trộm file hệ thống)
* Chạy lệnh:
  ```bash
  curl -i "http://<IP_MÁY_ẢO>:80/download?file=../../../../etc/passwd"
  ```
* **Kết quả:** Bị chặn với mã `403 Forbidden`.

#### Bài test 4: Dò quét lỗ hổng bằng công cụ tự động (Scanner Detection)
* Giả mạo User-Agent của công cụ quét lỗ hổng Sqlmap:
  ```bash
  curl -i -H "User-Agent: sqlmap/1.7#stable" "http://<IP_MÁY_ẢO>:80/"
  ```
* **Kết quả:** Bị chặn ngay từ tầng bắt đầu phiên làm việc (`403 Forbidden`).

#### Bài test 5: Truy cập bình thường của người dùng (Valid Request)
* Mở trình duyệt gõ: `http://<IP_MÁY_ẢO>:80/`
* **Kết quả:** Trang web mở lên bình thường với mã `200 OK`.
* **Quan sát Dashboard:** Mở mục **Interception Logs**, bạn sẽ thấy các dòng log màu đỏ xuất hiện tức thì, cung cấp đầy đủ thông tin chi tiết về từng đòn tấn công vừa thử nghiệm!

---

## 8. GIAI ĐOẠN 7: BẢO TRÌ, SAO LƯU & XỬ LÝ SỰ CỐ (TROUBLESHOOTING)

### 8.1. Các lệnh vận hành thường dùng
| Nhu cầu thao tác | Câu lệnh thực hiện |
|:---|:---|
| **Khởi động hệ thống** | `./waf.sh start` |
| **Dừng hệ thống an toàn** | `./waf.sh stop` |
| **Khởi động lại toàn bộ** | `./waf.sh restart` |
| **Kiểm tra trạng thái (Status)**| `./waf.sh status` |
| **Xem log trực tiếp của Backend** | `./waf.sh logs backend` |
| **Xem log trực tiếp của Coraza SPOA** | `./waf.sh logs spoa` |
| **Xem log trực tiếp của HAProxy** | `./waf.sh logs haproxy` |
| **Mở Menu tương tác đồ họa CLI** | `./waf.sh` *(Không tham số)* |

---

### 8.2. Giải phóng bộ nhớ đệm và dọn rác đĩa cứng
Khi chạy lâu hoặc sau khi build Docker nhiều lần, bạn có thể chạy lệnh dọn dẹp để giải phóng dung lượng:
```bash
./waf.sh clean
```

### 8.3. Xử lý sự cố thường gặp (FAQ)
1. **Hỏi: Không truy cập được Web Dashboard ở cổng 8080?**
   - *Cách xử lý:* Kiểm tra firewall của máy ảo bằng `sudo ufw status`. Nếu UFW đang bật, chạy lệnh `sudo ufw allow 8080/tcp`. Nếu dùng VirtualBox/VMware ở chế độ NAT, cần kiểm tra xem đã cấu hình Port Forwarding cổng 8080 từ máy host vào máy khách chưa.
2. **Hỏi: Bị khóa tài khoản vì nhập sai mật khẩu nhiều lần?**
   - *Cách xử lý:* Đăng nhập SSH vào máy chủ và gõ lệnh: `./waf.sh unlock admin`.
3. **Hỏi: Muốn khôi phục hệ thống về trạng thái ban đầu (Factory Reset)?**
   - *Cách xử lý:* Chạy lệnh `./waf.sh reset` $\rightarrow$ Nhập `YES` để xác nhận. Hệ thống sẽ làm sạch CSDL và khởi tạo lại trạng thái mới tinh.

---
**TÀI LIỆU KỸ THUẬT ĐƯỢC XÂY DỰNG CHO DỰ ÁN DLU-WAF ENTERPRISE**  
*Tác giả: Nguyễn Ái Mừng – Khóa K46 – Khoa Công nghệ Thông tin – Trường Đại học Đà Lạt*
