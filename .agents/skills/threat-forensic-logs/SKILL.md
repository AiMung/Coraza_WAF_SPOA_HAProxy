---
name: threat-forensic-logs
description: Quy chuẩn kiến trúc nhật ký ngăn chặn (Interception Logs), điều tra pháp chứng mã độc đa tầng (Threat Forensics Ultra), phân tích Payload đa định dạng (Hex/Base64/Decoded/Highlighter), hồ sơ kẻ tấn công (Attacker Dossier) và triệt tiêu cảnh báo giả cho aaWAF Enterprise.
---

# Kỹ Năng Nhật Ký Ngăn Chặn & Giám Định Pháp Chứng Mã Độc Siêu Cấp (Threat Forensics & Interception Intelligence Ultra)

Tài liệu này đặc tả các nguyên tắc kiến trúc, quy chuẩn giao diện điều tra, thuật toán phân tích payload đa tầng và kịch bản vận hành phân hệ **Nhật Ký Ngăn Chặn Sự Cố (Interception Logs)** đạt chuẩn bảo mật quốc tế (ngang tầm Cloudflare Security Analytics & Datadog Cloud SIEM) cho hệ thống **HAProxy Reverse Proxy + Coraza SPOA WAF Enterprise**.

---

## 1. Nguyên Tắc Giám Định Pháp Chứng Siêu Cấp (Enterprise Ultra Forensics)

1. **Bảo toàn bằng chứng & Chuỗi giám hộ (Evidence Integrity & Chain of Custody):**
   - Mọi bản ghi sự cố đều phải lưu vết: Transaction ID (`txn_id`), Thời gian chính xác đến mili-giây, IP nguồn, Header HTTP, Mã quy tắc CRS (`rule_id`), Chuỗi thông điệp luật (`rule_msg`), và Payload thô vi phạm (`raw_payload`).
2. **Bộ Giám Định Payload Đa Tầng (Multi-Format Payload Engine):**
   - Không chỉ hiển thị plain text, hệ thống phải hỗ trợ 4 chế độ phân tích:
     - **URL Decoded**: Tự động giải mã nhiều lớp chống kỹ thuật che giấu Double URL Encoding.
     - **Raw**: Xem chuỗi dữ liệu gốc chính xác từng byte nhận từ client.
     - **Base64 Decoded**: Tự động giải mã chuỗi Base64 thường gặp trong các payload Webshell / PHP Injection.
     - **Hex Dump Viewer**: Bảng hiển thị Offset - Hex bytes - ASCII printables chuẩn giám định an ninh mạng.
   - **Threat Keyword Highlighter**: Tự động bôi màu đỏ/vàng làm nổi bật các từ khóa độc hại nguy hiểm (`UNION SELECT`, `<script>`, `../..`, `/etc/passwd`, `eval()`).
3. **Hồ Sơ Kẻ Tấn Công & Threat Intelligence (Attacker Dossier):**
   - Click vào IP kẻ tấn công mở ngay popover hồ sơ: tổng số lần tấn công, các website đã nhắm tới, vector thường dùng, và liên kết tra cứu 1-chạm tới **AbuseIPDB**, **VirusTotal**, **Shodan**.
4. **Dòng Thời Gian Tấn Công Tương Tác (Interactive Threat Timeline):**
   - Biểu đồ phân bố tấn công theo giờ không chỉ để xem mà còn hỗ trợ click vào cột mốc giờ để lọc tức thì danh sách sự cố thuộc khung giờ đó.
5. **Cơ Chế Điều Khiển Dòng Dữ Liệu Thời Gian Thực (Stream Flow Controls):**
   - Hỗ trợ công tắc **Live Tail (Auto-Pulse)** chớp sáng khi có log mới, và chế độ **Freeze View (Tạm dừng cuộn)** để chuyên viên an tâm phân tích mà không bị đẩy hàng do log mới tràn về.
6. **Khả Năng Chia Sẻ & Trích Xuất Báo Cáo 1-Chạm:**
   - Hỗ trợ Permalink `?incident=ID` mở thẳng modal sự cố.
   - Nút **[📋 Sao Chép Báo Cáo SOC]** định dạng sẵn Markdown để dán vào Jira, Slack, Telegram.
7. **Phản Ứng Nhanh & Triệt Tiêu Cảnh Báo Giả (Actionable Remediation):**
   - **`[🚫 Khóa IP Nhanh]`**: Đẩy vào Blacklist HAProxy với các mốc TTL (20s Demo, 15m, 1h, 24h, Permanent).
   - **`[🛡️ Tạo Ngoại Lệ]`**: Sinh chỉ thị Coraza `ruleRemoveTargetById` (Target-Specific) hoặc `ruleRemoveById` (Path-Wide) để loại trừ triệt để False Positive.

---

## 2. Kiến Trúc Điều Phối Dữ Liệu Sự Cố (Log Processing Pipeline)

```
[Coraza SPOA Engine & HAProxy Gateway]
        │ (Phát hiện tấn công L7 & Chặn L4 Geo-Fencing)
        ▼
[File audit.log & HAProxy Syslog UDP] (Định dạng JSON RFC 5424)
        │
        ▼ (Goroutine Log Watcher Tailer)
[SQLite Database: attack_logs] (Lưu trữ lâu dài, index theo timestamp & target_host)
        │
        ▼ (REST API: /api/logs?site=...&type=...&severity=... & WebSocket Live Hub)
[Frontend: InterceptionLogs.jsx]
        ├── Interactive Threat Timeline Chart (Click to zoom/filter hour)
        ├── Stream Flow Switch (Live Tail Pulse vs Freeze View)
        ├── Multi-Site Dynamic Selector & Quick Triage Chips
        ├── Real-Time Table (Compact/Cozy View, Batch Actions, Smart Export)
        ├── Attacker Reputation Popover (AbuseIPDB, VirusTotal, Shodan Links)
        └── Advanced Forensic Modal:
              ├── 4-Mode Payload Inspector (Decoded / Raw / Base64 / Hex Dump)
              ├── Threat Signature Syntax Highlighter
              ├── cURL & Python Sandbox Reproduction
              └── Remediation Bar (Ban IP TTL, Suppress Rule, Whitelist)
```

---

## 3. Ma Trận Quy Tắc & Phân Loại Mức Độ Nguy Hiểm (Severity Matrix)

| Mức Độ | Dải Mã Luật OWASP CRS | Các Dạng Tấn Công Điển Hình | Biện Pháp Xử Lý Khuyến Nghị |
| :---: | :---: | :--- | :--- |
| 🔴 **CRITICAL** | `942000 - 942999`<br>`932000 - 932999` | **SQL Injection (SQLi)**, **Remote Code Execution (RCE)** | Khóa IP vĩnh viễn hoặc cách ly 24 giờ. Rà soát ngay mã nguồn ứng dụng. |
| 🌐 **GEO-FENCE** | `999990` | **Geo-Fencing Policy Violation** (Truy cập từ quốc gia bị cấm) | Kiểm tra danh sách cấm quốc gia tại Gateway L4/L7 HAProxy Fast-Path. |
| 🟠 **HIGH** | `941000 - 941999`<br>`930000 - 930999` | **Cross-Site Scripting (XSS)**, **Path Traversal / LFI** | Khóa IP 1 giờ. Nếu phát hiện do trình soạn thảo CMS kích hoạt nhầm, tạo Rule Exclusion. |
| 🟡 **MEDIUM** | `920000 - 920999`<br>`913000 - 913999` | **Protocol Violation**, **Scanner Probing** (sqlmap, nikto, masscan) | Kích hoạt HAProxy Scanner Shield tự động ngắt kết nối. |
| 🔵 **LOW** | `901000 - 901999` | **Header Anomaly**, User-Agent trống | Ghi nhận giám sát, không áp dụng chế tài tức thì. |

---

## 4. Kịch Bản Diễn Tập Mẫu 5 Phút Trước Hội Đồng (Defense Council Protocol)

1. **Bước 1 (Chọn Website & Lọc Theo Dòng Thời Gian):**
   - Tại thanh bộ lọc của trang **Interception Logs**, chọn website: `shop.aimung.com`.
   - Click vào cột cao nhất trên biểu đồ **Tần Suất Chặn Theo Giờ** $\rightarrow$ Danh sách sự cố lập tức lọc theo khung giờ bùng phát tấn công.
2. **Bước 2 (Mở Giám Định Chi Tiết & Bật Phân Tích Payload):**
   - Click vào sự cố SQLi mới nhất (vừa tiêm từ `shop.html`).
   - Modal **Threat Forensic Inspection** mở ra:
     - Chỉ vào phần **Payload**: Click chuyển đổi giữa **[URL Decoded]**, **[Raw]**, và **[Hex Dump]**.
     - Nhấn mạnh phần **Keyword Highlighter**: Chuỗi `UNION SELECT` hoặc `' OR '1'='1` tự động được tô viền đỏ rực rỡ, giúp giám khảo thấy rõ bản chất mã độc trong tích tắc.
3. **Bước 3 (Tra Cứu Hồ Sơ Kẻ Tấn Công):**
   - Chỉ vào popover kẻ tấn công: Cho thấy IP này đã có bao nhiêu lần tấn công trong hệ thống, kèm nút mở nhanh AbuseIPDB / VirusTotal để chứng minh đây là nguồn IP nguy hiểm.
4. **Bước 4 (Sao Chép Báo Cáo SOC 1-Chạm):**
   - Bấm nút **[📋 Sao Chép Báo Cáo SOC]** $\rightarrow$ Dán vào cửa sổ chat hoặc ghi chú để chứng minh quy trình bàn giao sự cố chuyên nghiệp.
5. **Bước 5 (Xử Lý 1-Chạm: Khóa IP hoặc Triệt Tiêu Cảnh Báo Giả):**
   - Trình diễn nút **[🚫 Chặn 20s Demo]** $\rightarrow$ Xem đồng hồ đếm ngược.
   - Trình diễn nút **[🛡️ Tạo Ngoại Lệ (Suppress)]** $\rightarrow$ Cấp độ *Target-Specific* giữ an toàn cho toàn bộ hệ thống mà không chặn nhầm người dùng hợp lệ.

---

## 5. Quy Chuẩn Bóc Tách HTTP Headers & Query Params (HTTP Packet Dissector)

1. **Phân Tích Tham Số (Query String Dissector):**
   - Tách chuỗi URL Query `?k=v` thành bảng khóa-giá trị độc lập.
   - Bôi màu đỏ viền cảnh báo các tham số bị tiêm nhiễm mã độc (ví dụ `q`, `id`, `user`).
2. **Bóc Tách Request Headers Đa Tầng:**
   - Trích xuất tự động: `Host`, `User-Agent`, `Accept`, `Referer`, `Cookie`, `X-Forwarded-For`, `Authorization`.
   - Cung cấp nút sao chép nhanh toàn bộ Header để tiện dán vào Postman hoặc cURL.
3. **Raw HTTP Request Envelope:**
   - Dựng lại khung gói tin HTTP chuẩn RFC 7230 để chuyên viên giám định theo phong cách Wireshark / Burp Suite.

---

## 6. Ma Trận Ánh Xạ Chuẩn An Ninh Quốc Tế MITRE ATT&CK

| Vector Tấn Công | Mã Kỹ Thuật MITRE ATT&CK | Tên Kỹ Thuật Quốc Tế | Mức Độ Rủi Ro (CVSS) |
| :--- | :---: | :--- | :---: |
| **SQL Injection (SQLi)** | `T1190` | Exploit Public-Facing Application | 9.8 (Critical) |
| **Cross-Site Scripting (XSS)** | `T1059.007` | Command & Scripting Interpreter: JavaScript | 7.2 (High) |
| **Path Traversal / LFI** | `T1083` | File and Directory Discovery | 7.5 (High) |
| **Remote Code Execution (RCE)** | `T1203` | Exploitation for Client / Server Execution | 9.8 (Critical) |
| **Geo-Fencing Violation** | `T1590` | Gather Victim Network Information | 5.3 (Medium) |
| **Automated Bot / Scanner** | `T1595` | Active Scanning | 5.3 (Medium) |

---

## 7. Bộ Câu Hỏi Vấn Đáp Hội Đồng Về Phân Hệ Giám Định (Council Defense FAQ)

- **Q1: "Tại sao cần phân tích cả Raw, Base64 và Hex Dump mà không chỉ hiển thị URL thông thường?"**
  - *Trả lời:* "Thưa Thầy Cô, hacker hiện đại thường dùng kỹ thuật Obfuscation (che giấu mã độc) như Double URL Encoding, lồng chuỗi Base64 hoặc chèn các ký tự Null-byte `\x00` để vượt qua bộ lọc đơn giản. Bộ phân tích 4 chế độ của chúng em giúp chuyên viên SOC nhìn thấu cấu trúc byte nhị phân thực tế của gói tin, không thể bị qua mặt."
- **Q2: "Chế độ Freeze View có làm mất log của hệ thống hay không?"**
  - *Trả lời:* "Dạ không thưa Thầy Cô. Backend Go và HAProxy vẫn tiếp tục ghi nhận log vào SQLite và file `audit.log`. Chế độ Freeze View chỉ đóng băng tạm thời trạng thái cuộn của giao diện người dùng để chuyên viên tập trung điều tra mà không bị log mới đẩy trôi màn hình. Khi mở khóa, hệ thống tự động đồng bộ đầy đủ các log vừa nhận."

