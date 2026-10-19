---
name: custom-waf-rules
description: Quy chuẩn kiến trúc Tùy biến Luật WAF (Custom Rules), Vá lỗ hổng khẩn cấp (Virtual Patching CVE), biên dịch cú pháp ModSecurity SecRule chuẩn RFC, bộ lọc tự động chuẩn hóa Severity và cơ chế Zero-Downtime Hot Reload cho hệ thống aaWAF Enterprise.
---

# Kỹ Năng Tùy Biến Luật & Động Cơ Vá Lỗ Hổng Khẩn Cấp (Custom Rules & Virtual Patching Engine)

Tài liệu này đặc tả toàn bộ phạm vi phát triển (Scope), đặc tả kỹ thuật (Technical Specifications), quy chuẩn cú pháp ModSecurity / Coraza SecRule và kịch bản diễn tập thực tế cho phân hệ **Tùy Chỉnh Luật WAF (Custom Rules & Virtual Patching)** trong hệ thống **HAProxy Reverse Proxy + Coraza SPOA WAF Enterprise**.

---

## 1. Phạm Vi Phát Triển (Scope of Work)

Phân hệ Tùy Chỉnh Luật WAF giải quyết bài toán cốt lõi: **Vá lỗ hổng bảo mật dạng Zero-Day / 1-Day ngay lập tức ở tầng mạng (Virtual Patching)** mà không cần can thiệp hay sửa đổi mã nguồn của ứng dụng backend (Zero Code Touch).

### Luồng Dữ Liệu & Kiến Trúc Đồng Bộ Thời Gian Thực:
```
┌────────────────────────────────────────────────────────┐
│ 1. Quản Trị Viên (SOC Admin / SecOps Analyst)         │
│ • Thao tác trên giao diện: CustomRules.jsx             │
│ • Chọn mẫu 1-chạm Virtual Patching hoặc soạn SecRule  │
└────────────────────────────────────────────────────────┘
                           │
                           ▼ (REST API: POST/PUT/DELETE /api/custom-rules)
┌────────────────────────────────────────────────────────┐
│ 2. Go Backend Management Gateway (waf-backend)         │
│ • Validate & Chuẩn hóa cú pháp: SanitizeSecRule()      │
│ • Lưu trữ bảng SQLite: custom_rules (enabled=1/0)      │
│ • Ghi tệp cấu hình: /etc/coraza-spoa/rules/custom_rules.conf │
└────────────────────────────────────────────────────────┘
                           │
                           ▼ (Tín hiệu POSIX: docker kill --signal=HUP coraza-spoa)
┌────────────────────────────────────────────────────────┐
│ 3. Coraza SPOA WAF Engine (Deep Inspection L7)         │
│ • Nhận SIGHUP: Biên dịch in-memory tập luật mới       │
│ • Zero-Downtime Reload: Không ngắt kết nối client      │
│ • Áp dụng ngay lập tức: Phase 1 (Headers) & Phase 2 (Body) │
└────────────────────────────────────────────────────────┘
```

---

## 2. Đặc Tả Kỹ Thuật Cú Pháp SecRule (Technical Specifications)

### 2.1. Cấu Trúc Chỉ Thị Chuẩn ModSecurity / Coraza
Mọi luật WAF tùy biến phải tuân theo cấu trúc cú pháp:
```apache
SecRule VARIABLES "OPERATOR" "ACTIONS"
```

1. **Variables (Biến số thu thập):**
   * `REQUEST_URI` / `REQUEST_LINE`: Đường dẫn URL và dòng request đầu tiên.
   * `ARGS` / `ARGS_NAMES`: Toàn bộ tham số truy vấn (GET query string & POST form body).
   * `REQUEST_HEADERS` / `REQUEST_HEADERS:User-Agent`: Header HTTP hoặc tiêu đề cụ thể.
   * `REQUEST_BODY`: Nội dung phần thân của request (JSON, XML, Form-Data).
   * `REMOTE_ADDR`: Địa chỉ IP nguồn của client.

2. **Operators (Toán tử kiểm tra):**
   * `@rx <regex>`: So khớp biểu thức chính quy (hỗ trợ cờ không phân biệt hoa thường `(?i)`).
   * `@streq <string>`: So khớp chuỗi chính xác 100%.
   * `@beginsWith <prefix>`: Kiểm tra tiền tố URL hoặc tham số.
   * `@contains <substr>`: Kiểm tra chuỗi con xuất hiện.
   * `@ipMatchFromFile <file>`: So khớp danh sách dải IP/CIDR.

3. **Actions (Hành vi & Thuộc tính):**
   * `id:<number>`: Mã định danh duy nhất (khuyến nghị dải ID: `1001 - 9999` cho Custom Rules).
   * `phase:<1|2>`: 
     * `phase:1` (Request Headers): Phù hợp chặn User-Agent, URI, Token Header.
     * `phase:2` (Request Body): Phù hợp phân tích POST body, tham số sâu, JSON payload.
   * `deny,status:403`: Từ chối truy cập và trả về mã lỗi HTTP 403 Forbidden.
   * `log,auditlog`: Kích hoạt ghi log sự cố vào Coraza audit log và đẩy sang SQLite `attack_logs`.
   * `msg:'<Nội dung thông điệp>'`: Thông điệp hiển thị trên Dashboard và thông báo Telegram.
   * `tag:'<tag1>',tag:'<tag2>'`: Nhãn phân loại sự cố (vd: `rce`, `sqli`, `cve-2022-22965`).
   * `severity:'<SEVERITY>'`: Mức độ nghiêm trọng chuẩn RFC.

### 2.2. Chuẩn Hóa Mức Độ Nghiêm Trọng (RFC Severity Standardization)
> [!CRITICAL]
> **Quy Tắc Sống Còn:** Coraza WAF v2/v3 **chỉ chấp nhận** các token RFC sau:
> * `CRITICAL` (Cấp 2 - Nguy cơ RCE, SQLi, Chiếm quyền hệ thống)
> * `ERROR` (Cấp 3 - Lỗi bảo mật nghiêm trọng, XSS, Bypass Auth)
> * `WARNING` (Cảnh báo cấp 4 - Quét thông tin, User-Agent khả nghi)
> * `NOTICE` (Thông báo cấp 5 - Dò đường dẫn, Lỗi định dạng)
> 
> Tuyệt đối **KHÔNG sử dụng** `HIGH`, `MEDIUM`, `LOW`. Sử dụng các từ này sẽ khiến Coraza báo lỗi biên dịch cú pháp `unknown severity: HIGH` và từ chối nạp cấu hình!

### 2.3. Tầng Tự Động Chuẩn Hóa Cú Pháp (Defense-in-Depth Sanitizer)
Mọi luật lưu vào database và ghi ra file đều được đi qua bộ chuẩn hóa [backend/services/rules_sync.go](file:///home/nguyenaimung/waf-project/backend/services/rules_sync.go):
```go
func SanitizeSecRule(rule string) string {
    r := rule
    r = reSevHigh.ReplaceAllString(r, "severity:'CRITICAL'")
    r = reSevMed.ReplaceAllString(r, "severity:'WARNING'")
    r = reSevLow.ReplaceAllString(r, "severity:'NOTICE'")
    return r
}
```

---

## 3. Danh Mục 7 Mẫu Virtual Patching 1-Chạm (Rule Catalog)

| Mã Rule | Tên Lỗ Hổng / Kịch Bản | Vector Tấn Công | Cú Pháp SecRule Chuẩn |
| :---: | :--- | :--- | :--- |
| **1008** | **Spring4Shell RCE (CVE-2022-22965)** | Ghi đè ClassLoader AccessLogValve | `SecRule ARGS\|ARGS_NAMES "@rx (?i)(?:class\.module\.classLoader\|classLoader\.resources)" "id:1008,phase:2,deny,status:403,log,auditlog,msg:'Virtual Patch: Spring4Shell ClassLoader Execution CVE-2022-22965',tag:'cve-2022-22965',tag:'rce',severity:'CRITICAL'"` |
| **1006** | **Log4j RCE (CVE-2021-44228)** | JNDI LDAP Injection Lookup | `SecRule REQUEST_LINE\|ARGS\|ARGS_NAMES\|REQUEST_COOKIES\|REQUEST_HEADERS "@rx (?i)\${(?:jndi\|lower\|upper\|sys\|env):" "id:1006,phase:2,deny,status:403,log,auditlog,msg:'Virtual Patch: Log4j Remote Code Execution CVE-2021-44228 Attempt',tag:'cve-2021-44228',tag:'rce',severity:'CRITICAL'"` |
| **1003** | **Deep SQL Injection** | UNION SELECT, sys.tables, sleep() | `SecRule ARGS\|REQUEST_URI\|REQUEST_BODY "@rx (?i)(union\s+select\|select\s+.*\s+from\|or\s+1\s*=\s*1\|information_schema\|sys\.tables)" "id:1003,phase:2,deny,status:403,log,auditlog,msg:'Generic SQL Injection Pattern Matched',tag:'sqli',severity:'CRITICAL'"` |
| **1004** | **Cross-Site Scripting (XSS)** | `<script>`, event handlers `onerror=`, `alert()` | `SecRule ARGS\|REQUEST_URI\|REQUEST_BODY "@rx (?i)(<script\b\|javascript:\|onerror\s*=\|onload\s*=\|alert\(document\.cookie)" "id:1004,phase:2,deny,status:403,log,auditlog,msg:'Generic Cross-Site Scripting (XSS) Matched',tag:'xss',severity:'CRITICAL'"` |
| **1005** | **Path Traversal & LFI** | `../../`, `/etc/passwd`, `win.ini` | `SecRule ARGS\|REQUEST_URI "@rx (?i)(\.\./\|\.\.\\|/etc/passwd\|/etc/shadow\|/windows/win\.ini\|/boot\.ini)" "id:1005,phase:1,deny,status:403,log,auditlog,msg:'Path Traversal / Local File Inclusion (LFI) Attempt',tag:'lfi',severity:'CRITICAL'"` |
| **1007** | **Scanner Bot Probing** | sqlmap, nikto, masscan, acunetix | `SecRule REQUEST_HEADERS:User-Agent "@rx (?i)(sqlmap\|nikto\|masscan\|acunetix\|nessus\|nmap\|zgrab\|gobuster\|dirbuster\|wpscan)" "id:1007,phase:1,deny,status:403,log,auditlog,msg:'Security Scanner Tool Blocked',tag:'scanner-drop',severity:'CRITICAL'"` |
| **1009** | **API Header Enforcement** | Yêu cầu bắt buộc Header `X-API-Key` | `SecRule REQUEST_URI "@beginsWith /api/" "id:1009,phase:1,chain,deny,status:401,log,auditlog,msg:'API Security: Missing API Authorization Token',tag:'api-protection',severity:'CRITICAL'"\n  SecRule &REQUEST_HEADERS:X-API-Key "@eq 0"` |

---

## 4. Kịch Bản Diễn Tập Báo Cáo Hội Đồng (Graduation Defense Protocol)

Để minh họa khả năng bảo vệ của phân hệ Custom Rules trước hội đồng chấm đồ án:

### Bước 1: Thử nghiệm tấn công chưa có luật (hoặc đang tắt luật)
1. Trên giao diện Dashboard, tắt công tắc Rule **1008**.
2. Thực hiện request mô phỏng tấn công:
   ```bash
   curl -k -i -X POST "https://192.168.246.100/" -d "class.module.classLoader.resources=exploit"
   ```
3. **Hiện tượng kiểm chứng:** Ứng dụng trả về `HTTP/2 200 OK` (Lưu lượng được thả cho qua bình thường).

### Bước 2: Kích hoạt luật Virtual Patch 1-chạm
1. Trên giao diện Dashboard, bấm nút gạt **Kích hoạt (Enable)** Rule **1008**.
2. Kiểm tra log backend: Coraza nhận tín hiệu `SIGHUP` và in dòng:
   ```text
   INF Received SIGHUP, reloading configuration...
   INF Configuration successfully reloaded
   ```

### Bước 3: Thử nghiệm lại cuộc tấn công
1. Chạy lại cùng lệnh curl trên:
   ```bash
   curl -k -i -X POST "https://192.168.246.100/" -d "class.module.classLoader.resources=exploit"
   ```
2. **Hiện tượng kiểm chứng:**
   * Ngay lập tức trả về **HTTP/2 403 Forbidden**.
   * Trả về giao diện chặn **DLU WAF Shield** kèm mã định danh Ray ID động.
   * Trên tab **Nhật Ký Ngăn Chặn (Interception Logs)**: Xuất hiện bản ghi màu đỏ với Rule ID `1008`, Severity `CRITICAL`, Tag `cve-2022-22965, rce`.

---

## 5. Tiêu Chuẩn Nghiệm Thu Không Lỗi Vặt (Zero-Petty-Bug Acceptance Standard)

* [x] **Zero Syntax Crash:** Không có bất kỳ ngoại lệ nào làm Coraza thoát tiến trình (Exit code 1).
* [x] **Zero-Downtime Reload:** Thay đổi luật chỉ gửi SIGHUP nạp in-memory, tuyệt đối không restart container làm ngắt kết nối người dùng.
* [x] **Bilingual Support (i18n):** 100% nhãn, mô tả và thông điệp hỗ trợ cả Tiếng Việt 🇻🇳 và Tiếng Anh 🇬🇧.
* [x] **Multi-format Export:** Cho phép xuất dữ liệu ra file `.conf` Apache ModSecurity tiêu chuẩn và định dạng JSON cấu trúc.
* [x] **Live Synchronized Hits:** Dải 4 thẻ KPI phản ánh chuẩn xác số lượng luật kích hoạt, tạm dừng và tổng lượt chặn.

---

## 6. Tính Năng Mở Rộng Nâng Cao (Phase 2 Features — Production Ready)

Để đạt điểm tối đa khi bảo vệ trước Hội đồng Giám khảo, hệ thống đã hoàn thiện trọn vẹn 3 tính năng cấp tiến:

### 6.1. Hộp Cát Thử Nghiệm Payload Trực Tiếp (Interactive Rule Simulator / Payload Tester)
* **API:** `POST /api/custom-rules/test-eval`
* **Cơ chế:** Nhập một chuỗi payload mẫu (ví dụ: `admin ' UNION SELECT 1,2,3--` hoặc payload vô hại) và bấm nút **"Chạy Thử Nghiệm"**.
* **Đặc tả hoạt động:**
  - Bộ giả lập trích xuất toán tử (`@rx`, `@contains`, `@beginsWith`, `@streq`) từ chỉ thị SecRule.
  - Đánh giá trực tiếp payload với biểu thức quy tắc.
  - Trả về kết quả trực quan ngay trong Modal:
    - **Khớp & Chặn (Matched - Blocked):** Hiển thị nhãn đỏ `403 Forbidden`, chỉ rõ phân đoạn chuỗi vi phạm (Matched Substring highlight) và lý do chặn.
    - **An toàn (Benign - Allowed):** Hiển thị nhãn xanh `Allowed / Passed`, chứng minh luật không gây nghẽn với lưu lượng hợp lệ.

### 6.2. Bộ Soạn Thảo Trực Quan Không Viết Code (Visual No-Code Rule Wizard)
* **Giao diện:** Nút chuyển đổi 2 chế độ linh hoạt:
  - 🪄 **Trình Tạo Trực Quan (No-Code Wizard):** Dành cho quản trị viên mới làm quen:
    - Chọn Trường kiểm tra (Inspect Target): URL Path, Query Param, Request Header, Request Body, User-Agent, Cookie.
    - Chọn Toán tử so khớp (Condition): Chứa chuỗi (`@contains`), Khớp biểu thức chính quy (`@rx`), Bắt đầu bằng (`@beginsWith`), Bằng chính xác (`@streq`).
    - Nhập giá trị kiểm tra, mức độ nghiêm trọng và hành vi can thiệp.
    - **Live Preview:** Tự động sinh cú pháp SecRule chuẩn RFC thời gian thực phía dưới để quản trị viên đối chiếu.
  - 💻 **Chỉ Thị SecRule Nâng Cao (Raw SecRule Code):** Dành cho chuyên gia bảo mật viết chỉ thị SecRule phức tạp với đầy đủ cú pháp chuỗi (`chain`), macro biến đổi `t:none,t:lowercase`.

### 6.3. Áp Dụng Luật Theo Từng Website Riêng Biệt (Per-Site Custom Rules / Scope Selector)
* **Database Schema:** Cột `site_domain TEXT DEFAULT '*'` trong bảng `custom_rules`.
* **Cơ chế hoạt động:**
  - Trong Modal Thêm / Chỉnh sửa: Có trường dropdown **Phạm vi bảo vệ (Scope / Website)** nạp danh sách tự động từ danh mục website đang được bảo vệ (`sites` table) và tùy chọn `* (Tất cả Website - Global)`.
  - Trên Bảng Quản trị: Có bộ lọc **Lọc theo Website (All / Global / Domain cụ thể)** để SecOps dễ dàng quản lý ma trận luật theo từng microservice / vhost.
  - Khi đồng bộ file `custom_rules.conf`: Tự động gắn tag và chú thích phạm vi từng luật, hỗ trợ điều phối chính sách bảo mật đa mục tiêu (Multi-tenant Multi-site WAF).

