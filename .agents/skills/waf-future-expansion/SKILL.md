---
name: waf-future-expansion
description: Hướng dẫn kỹ thuật và đặc tả phát triển nâng cấp (Phase 2 & Phase 3 Roadmap) cho hệ thống aaWAF Enterprise gồm RBAC, Rule Exclusions, Offline GeoIP, SIEM Forwarder, và Interactive Telegram Callbacks.
---

# WAF Enterprise Future Expansion — Hướng Dẫn Phát Triển Nâng Cấp

Skill này quy định đặc tả kỹ thuật, cấu trúc cơ sở dữ liệu và quy trình lập trình cho các phân hệ nâng cấp nhằm duy trì và phát triển **aaWAF Enterprise** theo chuẩn giải pháp thương mại quy mô lớn (Tier-1 Enterprise WAF).

---

## 1. Phân Hệ Phân Quyền Người Dùng Đa Cấp (Granular RBAC) — [ĐÃ TRIỂN KHAI]

### Trạng thái: ✅ Đã hoàn thành & Hoạt động ổn định
Hệ thống hỗ trợ 3 vai trò phân cấp rõ ràng:
- `superadmin`: Toàn quyền quản trị hạ tầng, xoay vòng log, cấu hình bảo mật.
- `secops`: Vận hành an ninh SOC, thêm/gỡ IP, bật tắt rules, giám sát vi phạm.
- `auditor`: Chuyên viên kiểm toán an ninh, xem thống kê và xuất forensics (Chỉ đọc).

### Cơ chế xác thực nâng cao:
- Mật khẩu mã hóa BCrypt.
- Xác thực không mật khẩu (Passwordless) bằng mã QR động qua Smartphone với Master PIN khẩn cấp `888999`.

---

## 2. Phân Hệ Vòng Đời IP, Gia Hạn Lệnh Cấm & Silent Auto-Purge — [ĐÃ TRIỂN KHAI]

### Trạng thái: ✅ Đã hoàn thành & Hoạt động ổn định
- Thời hạn cấm IP phong phú: `20s` (Demo Hội đồng), `5m`, `15m`, `30m`, `1h`, `6h`, `24h`, `7d`, `permanent`, và tùy chỉnh tự do (`giây`, `phút`, `giờ`, `ngày`).
- Modal Gia Hạn Cấm (Extend Ban Modal) cho phép cộng dồn thời gian vào thời hạn còn lại hoặc tính lại từ đầu.
- **Quy chuẩn UX Zero-Petty-Bug**:
  - Khi đếm ngược hết hạn: Hệ thống kích hoạt **Silent Auto-Purge**, âm thầm gỡ bỏ trên HAProxy và phát Toast thông báo nhẹ, **không bật popup confirm**.
  - Nút **[Hủy bỏ]** chỉ hiển thị khi người dùng chủ động bấm vào nút [🗑️ Thùng rác] để xóa sớm thủ công.

---

## 3. Tích Hợp Cơ Sở Dữ Liệu GeoIP Cục Bộ (Offline MaxMind DB) — [ĐÃ TRIỂN KHAI]

### Trạng thái: ✅ Đã hoàn thành & Hoạt động ổn định
- Nhúng tệp cơ sở dữ liệu `GeoLite2-City.mmdb` trực tiếp vào thư mục `/app/data/GeoLite2-City.mmdb`.
- Thư viện Go: `github.com/oschwald/geoip2-golang`.
- Tra cứu trực tiếp trên RAM: thời gian phản hồi **< 0.05ms/IP**, hoạt động 100% không cần kết nối Internet, đảm bảo an toàn thông tin và không lộ lọt địa chỉ IP ra bên ngoài.

---

## 4. Cảnh Báo Telegram Nâng Cao Với Nút Thao Tác Trực Tiếp — [ĐÃ TRIỂN KHAI]

### Trạng thái: ✅ Đã hoàn thành & Hoạt động ổn định
- Mẫu tin nhắn cảnh báo đính kèm hàng nút tương tác Inline Buttons:
  - `[🔴 Cấm IP 1 Giờ]` : Chạm phát cấm ngay 1h, HAProxy ngắt kết nối tức thì.
  - `[🟢 Bỏ Qua]` : Chạm để bỏ qua thông báo an toàn.
  - `[⚡ Cấm 20s (Demo)]` : Kích hoạt cấm 20 giây phục vụ minh họa.
  - `[⚪ Whitelist IP]` : Đưa IP tin cậy vào danh sách miễn trừ.
  - `[📊 Thống Kê WAF]` & `[🔍 5 Tấn Công Gần Nhất]`.
- Bot cập nhật trực tiếp nội dung tin nhắn và gửi Popup Alert xác nhận trên điện thoại quản trị viên.

---

## 5. Phân Hệ Triệt Tiêu Cảnh Báo Giả (False-Positive Suppressor / Rule Exclusions) — [ĐÃ TRIỂN KHAI]

### Trạng thái: ✅ Đã hoàn thành & Hoạt động ổn định
- Thao tác 1-chạm: Tại màn hình *Interception Logs* -> *Threat Forensic Inspection Modal*, bấm `[🛡️ Tạo Ngoại Lệ (Suppress)]`.
- Tự động điền Rule ID, domain, target path và lưu vào bảng `rule_exclusions`.
- Engine tự động sinh chỉ thị Coraza động trong `/etc/coraza-spoa/rules/exclusions.conf`:
  ```apache
  SecRule REQUEST_URI "@beginsWith /admin/editor" \
      "id:300001,phase:2,pass,nolog,msg:'Exclusion for rule 941100 on /admin/editor',ctl:ruleRemoveById=941100"
  ```
- Gửi tín hiệu `SIGHUP` nạp lại Coraza SPOA tức thì không gián đoạn dịch vụ.

---

## 6. Bộ Lọc Ngưỡng Tần Suất & Chống HTTP Flood L7 (Rate Limiting) — [ĐÃ TRIỂN KHAI]

### Trạng thái: ✅ Đã hoàn thành & Hoạt động ổn định
- Thuật toán Sliding Window đếm số request theo từng URI nhạy cảm trên bộ nhớ RAM.
- Cấu hình số request cho phép trong cửa sổ thời gian (VD: 5 req / 60 giây).
- Xử phạt tự động:
  - `block_15m`: Tự động cấm IP 15 phút, đồng bộ HAProxy ACL và SQLite.
  - `block_1h`: Tự động cấm IP 1 giờ.
  - `http_429`: Phản hồi tức thì mã lỗi HTTP 429 Too Many Requests.

---

## 7. Bộ Đẩy Nhật Ký Ra SIEM / SOC Doanh Nghiệp (External SIEM Forwarder) — [ĐÃ TRIỂN KHAI]

### Trạng thái: ✅ Đã hoàn thành & Hoạt động ổn định
- Kênh đệm bất đồng bộ Goroutine Non-blocking Queue (`buffer 2000 events`).
- Hỗ trợ đầy đủ UDP Syslog & TCP Syslog tới cổng SIEM doanh nghiệp (mặc định port 514).
- 2 Định dạng chuẩn quốc tế:
  - **CEF**: Tương thích hoàn hảo Splunk Enterprise, IBM QRadar, Micro Focus ArcSight.
  - **JSON RFC 5424**: Tương thích Elasticsearch, Graylog, Wazuh.
- Tích hợp công cụ Test Ping SIEM ngay trên tab SIEM Forwarder trong Settings.

---

## 8. Tự Động Cấp Phát & Gia Hạn SSL/TLS (Let's Encrypt ACME Integration) — [ĐÃ TRIỂN KHAI]

### Trạng thái: ✅ Đã hoàn thành & Hoạt động ổn định
- Tích hợp cơ chế ACME v2 HTTP-01 Challenge cấp phát chứng chỉ số miễn phí cho mọi tên miền.
- Đóng gói định dạng PEM tương thích HAProxy TLS Termination.
- Hỗ trợ tùy chọn tự động cấp chứng chỉ khi tạo website và nút `[Tái Ký / Cấp Mới Let's Encrypt]` trong giao diện Website Protection.
