---
name: log-lifecycle-management
description: Quy chuẩn kiến trúc quản lý vòng đời nhật ký (Log Retention Policy), tự động xoay vòng cắt tỉa file audit.log (Log Rotation), dọn dẹp SQLite định kỳ và đặc tả kỹ thuật chống phình đĩa cho hệ thống aaWAF Enterprise.
---

# Quy Chuẩn Quản Lý Vòng Đời Nhật Ký & Chống Phình Đĩa (Log Lifecycle Management)

Skill này đặc tả toàn bộ kiến trúc, thông số kỹ thuật (Scope & Spec), kịch bản vận hành nền (Background Daemon) và tiêu chuẩn nghiệm thu không lỗi vặt cho phân hệ **Quản Lý Vòng Đời Nhật Ký (Log Retention & Disk Storage Guard)** trên hệ thống **Coraza WAF + HAProxy + Go Engine**.

---

## 1. Bối Cảnh & Vấn Đề Kỹ Thuật (Problem Statement)

Hệ thống WAF hoạt động liên tục trong môi trường doanh nghiệp sẽ ghi nhận hàng chục ngàn đến hàng triệu sự kiện tấn công (Web Scanners, Bot Crawlers, SQLi, XSS, DDoS).
- **Vấn đề 1:** File vật lý `/var/log/coraza/audit.log` phình to nhanh chóng (vượt 100MB - 1GB), gây cạn kiệt dung lượng ổ đĩa (Disk Full 100%) và nghẽn I/O hệ thống.
- **Vấn đề 2:** Bảng SQLite `attack_logs` lưu trữ không giới hạn theo thời gian làm tăng dung lượng file `waf.db`, làm chậm các câu truy vấn thống kê Telemetry và Search Forensics.
- **Mục tiêu:** Cung cấp cơ chế tự động dọn dẹp theo chính sách ngày cấu hình (7, 14, 30, 60, 90, 120 ngày), cắt tỉa xoay vòng file audit.log, và cung cấp nút can thiệp tức thì trên giao diện quản trị.

---

## 2. Kiến Trúc Phân Hệ (Architecture & Data Flow)

```
┌────────────────────────────────────────────────────────┐
│                   Web Dashboard UI                     │
│  • Cấu hình số ngày lưu trữ: 7 / 14 / 30 / 60 / 120 d  │
│  • Thống kê dung lượng: DB Size (MB), Audit Log (MB)   │
│  • Nút bấm thủ công: [Dọn Dẹp Ngay] & [Xóa Toàn Bộ]   │
└───────────────────────────┬────────────────────────────┘
                            │ REST API (/api/logs/prune, /api/logs/storage-stats)
                            ▼
┌────────────────────────────────────────────────────────┐
│             Go Backend Log Lifecycle Engine            │
│  1. Đọc cấu hình 'log_retention_days' từ Settings      │
│  2. Background Daemon chạy định kỳ mỗi 1 giờ           │
│  3. Dọn dẹp bảng SQLite:                               │
│     DELETE FROM attack_logs WHERE                      │
│     timestamp < datetime('now', '-' || ? || ' days')   │
│  4. Cắt tỉa file vật lý /var/log/coraza/audit.log      │
│     khi vượt ngưỡng 50MB (giữ lại 10,000 dòng mới)     │
│  5. Thu hồi không gian đĩa SQLite (PRAGMA optimize)    │
└────────────────────────────────────────────────────────┘
```

---

## 3. Đặc Tả Kỹ Thuật (Technical Specification)

### 3.1. Cấu Hình & Lưu Trữ (Settings Schema)
- Khóa cấu hình trong bảng `settings`:
  - `log_retention_days`: Mặc định `30` (các giá trị hợp lệ: `7`, `14`, `30`, `60`, `90`, `120`, `0` = vô hạn).
  - `max_audit_log_size_mb`: Mặc định `50` (ngưỡng cắt tỉa file vật lý `audit.log`).

### 3.2. Background Daemon (`services.StartLogRetentionDaemon()`)
- Chu kỳ kiểm tra: Mỗi 1 giờ (hoặc ngay khi khởi động backend).
- Cơ chế thực thi an toàn:
  1. Kiểm tra giá trị `log_retention_days`. Nếu $> 0$, thực thi lệnh xóa các log có `timestamp < datetime('now', '-X days')`.
  2. Kiểm tra kích thước file `/var/log/coraza/audit.log`. Nếu kích thước $> \text{max\_size}$, tiến hành cắt tỉa giữ lại các dòng gần nhất (Tail Truncation) và bảo toàn tính toàn vẹn JSON của file.
  3. Ghi log kiểm toán thao tác: `[Log Retention] Cleaned X old attack logs, recovered disk space`.

### 3.3. API Endpoints
1. `GET /api/logs/storage-stats`:
   - Trả về: `db_size_mb`, `audit_log_size_mb`, `total_logs`, `oldest_log_date`, `retention_days`.
2. `POST /api/logs/prune`:
   - Tham số: `{"days": 30}` (hoặc lấy mặc định từ settings).
   - Trả về: `{"success": true, "deleted_count": N, "message": "..."}`.
3. `POST /api/logs/clear-all`:
   - Xóa trắng toàn bộ bảng `attack_logs` và làm rỗng file `audit.log` khi cần giải phóng đĩa khẩn cấp.

### 3.4. Giao Diện Người Dùng (Frontend UI & i18n)
- Thẻ quản lý chuyên biệt: **Quản Lý Vòng Đời Nhật Ký (Log Retention & Disk Storage Policy)**.
- Hiển thị 3 chỉ số Telemetry lưu trữ dạng Pill:
  - Dung lượng Database SQLite (MB)
  - Dung lượng File Audit Log (MB)
  - Tổng số sự kiện lưu trữ
- Bộ chọn mốc thời gian giữ log (7 ngày, 14 ngày, 30 ngày, 60 ngày, 90 ngày, 120 ngày, Vĩnh viễn).
- Nút tác vụ nhanh:
  - `[Dọn dẹp log cũ ngay]` (Prune Old Logs)
  - `[Xóa toàn bộ log]` (Emergency Clear All Logs)

---

## 4. Tiêu Chuẩn Nghiệm Thu (Acceptance Criteria)

| STT | Kịch Bản Kiểm Thử | Tiêu Chuẩn Nghiệm Thu |
| :---: | :--- | :--- |
| **1** | `GET /api/logs/storage-stats` | Trả về HTTP 200, đầy đủ thông tin dung lượng MB và số lượng log. |
| **2** | `POST /api/logs/prune` | Xóa thành công các log cũ hơn số ngày chỉ định, trả về số lượng bản ghi đã xóa. |
| **3** | Lưu cấu hình `log_retention_days` | Lưu bền vững vào SQLite `settings`, tải lại trang không bị mất cấu hình. |
| **4** | Daemon tự động dọn dẹp | Tự động chạy nền không làm gián đoạn các kết nối WAF / WebSocket. |
| **5** | Đa ngôn ngữ (i18n) | Toàn bộ nhãn, thông báo và tooltip hiển thị chuẩn song ngữ Tiếng Việt & English. |
