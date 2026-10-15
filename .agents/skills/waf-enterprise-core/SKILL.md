---
name: waf-enterprise-core
description: Cẩm nang toàn diện về kiến trúc, Scope & Spec, quy trình phát triển, vận hành và bàn giao hệ thống Coraza WAF SPOA HAProxy Enterprise.
---

# WAF Enterprise Core — Cẩm Nang Phát Triển & Bàn Giao

Skill này định nghĩa chuẩn mực kiến trúc, luồng dữ liệu, quy tắc bảo mật và kịch bản vận hành cho hệ thống **aaWAF Enterprise (Coraza SPOA + HAProxy + Go Gin + React)**.

## 1. Bản Đồ Ngữ Cảnh Dự Án (Project Map)

- **Cấu hình Reverse Proxy:** `haproxy/haproxy.cfg`, `haproxy/coraza-spoe.cfg`, `haproxy/blacklist.acl`, `haproxy/whitelist.acl`
- **Bộ máy WAF Coraza:** `coraza-spoa/Dockerfile`, `coraza-spoa/config.yaml`, `coraza-spoa/coraza.conf`, `coraza-spoa/rules/custom_rules.conf`
- **Go Backend Server:**
  - Điểm vào: `backend/main.go`
  - Cơ sở dữ liệu: `backend/database/db.go` (SQLite WAL mode)
  - Handlers: `backend/handlers/` (`auth.go`, `sites.go`, `rules.go`, `ip_rules.go`, `logs.go`, `telegram.go`, `settings.go`...)
  - Dịch vụ nền: `backend/services/` (`log_watcher.go`, `haproxy_syslog.go`, `ip_expiration.go`, `log_retention.go`, `telegram.go`, `sites_sync.go`...)
- **Giao diện Dashboard:**
  - Điểm vào: `frontend/src/App.jsx`, `frontend/src/index.css`
  - Điều hướng: `frontend/src/components/Sidebar.jsx`, `frontend/src/components/Header.jsx`
  - Đa ngôn ngữ: `frontend/src/i18n/LanguageContext.jsx` (VI / EN)
  - Các trang chức năng: `frontend/src/pages/` (`Overview.jsx`, `AttackLogs.jsx`, `Sites.jsx`, `Rules.jsx`, `BlackWhiteList.jsx`, `BotDefense.jsx`, `TelegramSettings.jsx`, `Settings.jsx`)

## 2. Quy Tắc Bất Biến Khi Can Thiệp Mã Nguồn

1. **Tuyệt đối không gián đoạn dịch vụ (Zero-Downtime Reload):**
   - Khi sửa đổi danh sách site hoặc IP rule, backend tự động ghi ra file đĩa và gọi lệnh reload HAProxy/Coraza mềm (`kill -USR2` hoặc `haproxy -sf`). Không bao giờ restart container thô bạo.
2. **Bảo toàn tính toàn vẹn dữ liệu SQLite:**
   - Luôn sử dụng query có tham số `?` để chống SQL Injection.
   - Thao tác ghi dữ liệu từ goroutine ngầm (Syslog, Log Watcher, Cron) cần đảm bảo connection pool không bị nghẽn (`WAL` mode).
3. **Quy chuẩn Đa Ngôn Ngữ (Bilingual i18n):**
   - Mọi chuỗi văn bản mới trên giao diện React PHẢI có cả bản dịch tiếng Việt và tiếng Anh trong `frontend/src/i18n/LanguageContext.jsx`.
4. **Phòng chống Phình Bộ Nhớ & Ổ Đĩa:**
   - Log vật lý `/var/log/coraza/audit.log` được kiểm soát bởi trần cắt tỉa (50MB).
   - Tự động nén sao lưu lạnh Gzip định kỳ có đầy đủ thông tin metadata.

## 3. Checklist Nghiệm Thu Bàn Giao (Handover Checklist)

| Hạng mục kiểm tra | Lệnh xác thực | Tiêu chí đạt |
|---|---|---|
| **Trạng thái Docker Stack** | `./waf.sh status` | 4/4 container đều `Up`, không có container nào `Exited` |
| **Kiểm tra cổng dịch vụ** | `curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/api/stats` | Trả về `200 OK` |
| **Kiểm tra chặn SQLi** | `curl -i "http://localhost/?id=1'%20OR%201=1--"` | Trả về `403 Forbidden`, header `x-blocked-by: Coraza-WAF-Shield` |
| **Kiểm tra chặn XSS** | `curl -i "http://localhost/?q=<script>alert(1)</script>"` | Trả về `403 Forbidden` |
| **Kiểm tra chặn LFI** | `curl -i "http://localhost/?file=../../../../etc/passwd"` | Trả về `403 Forbidden` |
| **Kiểm tra Smoke Test** | `curl -i "http://localhost/?testwaf=attack"` | Trả về `403 Forbidden` |
| **Kiểm tra WebSocket Stream** | Mở trang `/logs` trên trình duyệt | Gửi attack curl, dòng log xuất hiện ngay lập tức không cần F5 |
| **Kiểm tra IP Blacklist** | Thêm IP máy test vào Blacklist | Truy cập web lập tức bị chặn tại HAProxy layer 1 |
