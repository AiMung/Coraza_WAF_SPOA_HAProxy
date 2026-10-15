---
name: ip-access-control
description: Quy chuẩn kiến trúc phòng thủ 2 tầng, đồng bộ cấu hình, đếm ngược TTL, Live IP Inspector và kịch bản demo phân hệ IP Access Control (Blacklist / Whitelist) trên Coraza WAF và HAProxy.
---

# Kỹ Năng Quản Lý Danh Sách IP Truy Cập (IP Access Control Ultra Engine)

Skill này cung cấp các nguyên tắc kiến trúc, quy chuẩn mã nguồn, cơ chế đồng bộ hóa thời gian thực (Zero-Downtime Reload) và quy trình vận hành phân hệ **Kiểm Soát Truy Cập IP (Blacklist, Whitelist & Geo-Fencing)** cho hệ thống **HAProxy Reverse Proxy + Coraza SPOA WAF Enterprise**.

---

## 1. Kiến Trúc Phòng Thủ 2 Tầng (Two-Tier Enforcement Architecture)

Để đảm bảo hiệu năng tối đa và bảo vệ hệ thống trước các cuộc tấn công DoS, Brute-Force và Web Scanners, phân hệ IP Access Control hoạt động theo 2 tầng độc lập:

```
[Client Request từ Internet]
              │
              ▼
┌────────────────────────────────────────────────────────┐
│ TẦNG 1: HAProxy Fast-Path (L4/L7 Reverse Proxy Gate)   │
│ • File Whitelist: /usr/local/etc/haproxy/rules/whitelist.ips │
│ • File Blacklist: /usr/local/etc/haproxy/rules/blacklist.ips │
│ ────────────────────────────────────────────────────── │
│ ➔ IF IP in Whitelist: Cho phép đi thẳng vào Web App,   │
│                       BỎ QUA TOÀN BỘ kiểm tra WAF.     │
│ ➔ IF IP in Blacklist: TỪ CHỐI NGAY LẬP TỨC (HTTP 403), │
│                       Header: X-Blocked-By: HAProxy-IP-Blacklist │
│                       Thời gian xử lý: < 0.1ms,        │
│                       KHÔNG tốn tài nguyên gọi SPOE.   │
└────────────────────────────────────────────────────────┘
              │ (Chỉ gửi traffic của IP chưa rõ danh tính)
              ▼
┌────────────────────────────────────────────────────────┐
│ TẦNG 2: Coraza SPOA WAF Engine (Deep Inspection L7)   │
│ • Luật dự phòng: /etc/coraza-spoa/rules/ip_rules.conf  │
│ • Phân tích URI, Body, Header theo OWASP CRS v4.9      │
│ • Ghi nhận đầy đủ Transaction ID, GeoIP và Audit Log  │
└────────────────────────────────────────────────────────┘
```

---

## 2. Quy Chuẩn Đồng Bộ & Nạp Cấu Hình (Dynamic Reloading)

Khi người dùng Thêm, Xóa, Gia hạn hoặc Xóa hàng loạt quy tắc IP trên Dashboard:
1. Go Backend cập nhật bảng SQLite `ip_rules`.
2. Hàm `services.SyncIPRulesToFile()` ghi nội dung cập nhật ra các file:
   - `/usr/local/etc/haproxy/rules/blacklist.ips`
   - `/usr/local/etc/haproxy/rules/whitelist.ips`
   - `/etc/coraza-spoa/rules/ip_rules.conf`
3. Backend tự động gửi tín hiệu `SIGHUP` tới container HAProxy (`docker kill --signal=HUP haproxy`).
4. HAProxy thực hiện **Graceful Reload** trong mili-giây:
   - Worker mới nạp ngay bảng IP mới vào RAM.
   - Các kết nối người dùng hiện tại không bị ngắt quãng.

---

## 3. Cơ Chế Đếm Ngược TTL & Tự Động Gỡ Cấm (Auto-Unban Daemon)

- **Các mốc thời hạn được hỗ trợ:** `15m` (khuyên dùng để tránh False Positive), `30m`, `1h`, `6h`, `24h` / `1d`, `7d`, và `permanent` (cấm vĩnh viễn - `expires_at = NULL`).
- **Daemon tự động gỡ cấm (`StartIPRulesExpirationDaemon`):**
  - Chạy nền trong Go Backend với chu kỳ quét mỗi **5 giây**.
  - Tự động xóa các bản ghi có `expires_at <= CURRENT_TIMESTAMP`.
  - Tự động đồng bộ lại file rules và reload HAProxy để phục hồi quyền truy cập tức thì cho người dùng.
- **Frontend Live Sync:** Bảng hiển thị đồng hồ đếm ngược thời gian thực `HH:mm:ss`, tự đổi màu đỏ/vàng khi sắp hết hạn và tự động loại khỏi bảng khi chạm `00:00:00`.

---

## 4. Công Cụ Chẩn Đoán Quyền Truy Cập IP (Live IP Access Inspector)

Trên trang giao diện `BlackWhiteList.jsx`:
- Tích hợp thanh chẩn đoán IP thời gian thực:
  - Nhập bất kỳ IP nào -> Bấm **"Kiểm Tra Quyền"**.
  - Hỗ trợ phân tích cả dải mạng CIDR (ví dụ: `192.168.1.0/24` -> `256 địa chỉ`).
  - Tích hợp thông tin GeoIP (Quốc gia, Thành phố) và nút tra cứu **AbuseIPDB**.
  - Hiển thị tức thì kết luận:
    - 🟢 `ĐƯỢC PHÉP TRUY CẬP (WHITELIST BYPASS)`
    - 🔴 `BỊ CHẶN ĐỨNG (FAST-PATH 403 FORBIDDEN)` kèm đồng hồ đếm ngược thời gian cấm còn lại.
    - 🔵 `LƯU LƯỢNG TIÊU CHUẨN (CORAZA DEEP INSPECTION)`
  - Cung cấp nút thao tác nhanh: Chặn 15 phút, Thêm vào Whitelist, hoặc Gỡ cấm ngay lập tức.

---

## 5. Thao Tác Hàng Loạt (Batch Multi-Select Operations)

- Cho phép quản trị viên tích chọn nhiều IP bằng Checkbox.
- Thanh công cụ nổi (Floating Action Bar) xuất hiện ở đáy màn hình:
  - **Gỡ cấm hàng loạt (Batch Unban)**: Xóa đồng thời nhiều IP khỏi danh sách cấm và reload HAProxy.
  - **Gia hạn hàng loạt (Batch Extend)**: Tăng thời hạn cấm cho toàn bộ các IP được chọn thêm 15m/1h/24h.
  - **Sao chép hàng loạt (Batch Copy)**: Copy danh sách IP được chọn vào Clipboard.
  - **Xuất danh sách (Export Text)**: Xuất file txt phục vụ cấu hình firewall ngoại vi.

---

## 6. Kịch Bản Diễn Tập & Bảo Vệ Đồ Án Tốt Nghiệp (Graduation Defense Protocol)

| Bước | Hành động | Lệnh thực thi / Thao tác | Hiện tượng kiểm chứng |
|---|---|---|---|
| **1** | Test Tấn công chưa Whitelist | `curl -i "http://192.168.246.100/?search=<script>alert(1)</script>"` | `HTTP 403 Forbidden` (`X-Blocked-By: Coraza-WAF-Shield`) |
| **2** | Thêm IP vào Whitelist | Dashboard ➔ Thêm Whitelist IP máy test | Bảng Whitelist tăng +1 IP, HAProxy reload |
| **3** | Test lại Tấn công | Chạy lại lệnh curl ở bước 1 | `HTTP 200 OK` (Bypass WAF thành công!) |
| **4** | Thêm IP vào Blacklist | Chuyển IP sang Blacklist (15 phút) | Bảng Blacklist hiển thị đồng hồ đếm ngược `14:59` |
| **5** | Test Request Sạch | `curl -i "http://192.168.246.100/?page=home"` | `HTTP 403 Forbidden` (`X-Blocked-By: HAProxy-IP-Blacklist`) - Trả lời trong $< 0.1ms$ |
| **6** | Soi IP bằng Live Inspector | Nhập IP vào ô Live Inspector | Hiển thị bảng kết luận màu đỏ cảnh báo Fast-Path Block |
| **7** | Bật Sơ Đồ Kiến Trúc | Bấm nút `[🏛️ Sơ Đồ Kiến Trúc Phòng Thủ 2 Tầng]` | Modal sơ đồ động mô phỏng luồng request trước Hội đồng |
