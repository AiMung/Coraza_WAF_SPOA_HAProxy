---
name: demo-attack-showcase
description: Quy chuẩn kiến trúc ứng dụng web demo (protected-app), ma trận kịch bản tấn công OWASP Top 10 (SQLi, XSS, Path Traversal, Brute-force), quick-probe chips 1-chạm và quy trình diễn tập báo cáo đồ án tốt nghiệp DLU WAF.
---

# Kỹ Năng Ứng Dụng Web Demo & Trình Diễn Tấn Công (Demo App & Attack Showcase Hub)

Tài liệu này đặc tả quy chuẩn phát triển ứng dụng web mẫu (`protected-app`) nằm sau hệ thống phòng thủ đa tầng **HAProxy Reverse Proxy + Coraza SPOA WAF**, cung cấp ma trận kịch bản tấn công OWASP Top 10 với giao diện tương tác 1-chạm (*Quick-Probe Chips*) phục vụ diễn tập thực chiến và báo cáo đồ án tốt nghiệp.

---

## 1. Nguyên Tắc Thiết Kế Web Demo Doanh Nghiệp (Enterprise Testbed)

1. **Tính chân thực (High Realism):**
   - Ứng dụng mô phỏng đầy đủ các phân hệ kinh doanh thực tế: Cửa hàng điện tử (E-Commerce Store), Cổng quản trị nội bộ (Corporate Intranet Portal), và Trang đăng nhập tập trung (Corporate SSO / Auth Portal).
2. **Cơ chế 1-Chạm (1-Click Quick Probes):**
   - Không yêu cầu người báo cáo phải mở terminal hoặc nhớ chuỗi payload phức tạp.
   - Mỗi form nhập liệu (Search, Login, Document Viewer) đều có các nút chip màu sắc đi kèm để tự động điền payload và kích hoạt kiểm thử tức thì.
3. **Phản hồi trực quan nhất quán (Unified WAF Branding):**
   - Khi gửi payload tấn công ở chế độ **Prevention Mode**: Lập tức chuyển hướng tới trang lỗi chuẩn hóa **403 Crimson Red** với **DLU Ray ID** và thông điệp *Yêu Cầu Bị Từ Chối Bởi DLU WAF*.
   - Khi gửi payload ở chế độ **Detection Mode**: Request đi qua an toàn tới backend nhưng Telegram reo chuông báo động và xuất hiện bản ghi trong **Interception Logs**.
   - Khi spam tần suất cao: Trả về trang **429 Amber Gold** (*Vượt Quá Tần Suất Truy Cập*) với header `Retry-After: 60`.
   - Khi máy chủ gốc gián đoạn: Trả về trang **503 Indigo Blue** (*Máy Chủ Tạm Thời Gián Đoạn*).

---

## 2. Kiến Trúc Các Trang Ứng Dụng Demo (`protected-app`)

```
                          ┌────────────────────────┐
                          │   HAProxy Port 80/443  │
                          └───────────┬────────────┘
                                      │
            ┌─────────────────────────┴─────────────────────────┐
            │                                                   │
            ▼                                                   ▼
┌───────────────────────┐                           ┌───────────────────────┐
│ /index.html (Hub)     │                           │ /shop.html (Store)    │
│ - Điều phối kịch bản  │                           │ - Prevention Mode     │
│ - Sơ đồ kiến trúc     │                           │ - SQLi Union Extract  │
│ - Bảng SLA thời gian  │                           │ - Reflected XSS       │
└───────────────────────┘                           └───────────────────────┘
            │                                                   │
            ▼                                                   ▼
┌───────────────────────┐                           ┌───────────────────────┐
│ /login.html (SSO)     │                           │ /portal.html (Docs)   │
│ - Prevention Mode     │                           │ - Detection Mode      │
│ - SQLi Auth Bypass    │                           │ - Path Traversal LFI  │
│ - Brute-Force Burst   │                           │ - Webshell Upload     │
└───────────────────────┘                           └───────────────────────┘
```

---

## 3. Ma Trận Kịch Bản Tấn Công (OWASP Top 10 Attack Matrix)

### 3.1. Kịch bản 1: SQL Injection Vượt Mặt Đăng Nhập (Auth Bypass)
- **Vị trí:** `/login.html` $\rightarrow$ Trường *Tài khoản (Username)*.
- **Payload 1-chạm:**
  ```sql
  admin' OR '1'='1' --
  ```
- **Hành vi WAF:** Coraza CRS v4 kích hoạt luật `942100` (*SQL Injection Attack Detected via libinjection*) và `942260` (*Detects basic SQL authentication bypass attempts*).
- **Phản hồi:** HAProxy ngắt kết nối lập tức, trả về `HTTP/2 403 Forbidden` giao diện DLU WAF.

### 3.2. Kịch bản 2: SQL Injection Khai Thác Dữ Liệu (Union Extraction)
- **Vị trí:** `/shop.html` $\rightarrow$ Thanh tìm kiếm `?q=`.
- **Payload 1-chạm:**
  ```sql
  1' UNION SELECT null,username,password FROM users--
  ```
- **Hành vi WAF:** CRS kích hoạt luật `942190` (*Select statement with union command*) và `942200`.
- **Phản hồi:** Trả về `403 Forbidden` mang thương hiệu DLU aaWAF.

### 3.3. Kịch bản 3: Tấn Công XSS (Cross-Site Scripting)
- **Vị trí:** `/shop.html` $\rightarrow$ Thanh tìm kiếm `?q=`.
- **Payload 1-chạm:**
  ```html
  <script>alert('DLU-WAF-Protected')</script>
  ```
- **Hành vi WAF:** CRS kích hoạt luật `941100` (*XSS Filter - Category 1: Script Tag Vector*).
- **Phản hồi:** Trả về `403 Forbidden`.

### 3.4. Kịch bản 4: Duyệt Thư Mục Hệ Thống (Path Traversal / LFI)
- **Vị trí:** `/portal.html` $\rightarrow$ Tham số tải file `?doc=`.
- **Payload 1-chạm:**
  ```
  ../../../../etc/passwd
  ```
- **Chế độ kiểm thử:** **Detection Mode** (Giám sát).
- **Hành vi WAF:** Coraza nhận diện vi phạm luật `930100` (*Path Traversal Attack (/../)*). Vì site đang ở chế độ Detection, HAProxy chèn header `X-WAF-Mode: Detection-Only` và cho request đi qua (200 OK), đồng thời backend bắn cảnh báo khẩn về Telegram bot của quản trị viên.

### 3.5. Kịch bản 5: Giới Hạn Tần Suất & Chống HTTP Flood (Rate Limiting)
- **Vị trí:** Mọi trang trên web demo (hoặc nút bấm *"Thử Spam 15 Requests"* trên `/login.html`).
- **Cấu hình WAF:** `RateLimitRPM: 120` (bình thường) hoặc hạ xuống `10 RPM` khi diễn tập demo.
- **Hành vi:** HAProxy theo dõi số lượng request qua stick-table `sc1_http_req_rate`. Khi vượt ngưỡng, trả về:
  ```http
  HTTP/2 429 Too Many Requests
  Retry-After: 60
  X-Blocked-By: aaWAF-Site-RateLimit
  ```
  kèm giao diện màu vàng hổ phách DLU WAF Rate Limit Shield.

### 3.6. Kịch bản 6: Chặn Quốc Gia Nguy Cơ Cao (Fast-Path Geo-Fencing)
- **Vị trí:** `/index.html` $\rightarrow$ Nút **Probe 6: "🌐 Bắn Thử IP Nước Ngoài"** hoặc Header **"🎓 Demo Hội Đồng"** $\rightarrow$ Tab **6. Chặn Quốc Gia Geo-Fencing**.
- **Hành vi WAF:** HAProxy Fast-Path L4/L7 đối chiếu mã quốc gia với `blocked_countries.lst`. Nếu bị cấm (ví dụ Trung Quốc `CN`), lập tức ngắt kết nối với `403 Forbidden` (`X-Blocked-By: aaWAF-Geo-Fencing`), ghi nhận sự kiện vào nhật ký với Rule ID `999990`.
- **Điểm nhấn:** Không tốn tài nguyên giải mã payload của Coraza WAF (Zero-Overhead).

---

## 4. Kịch Bản Diễn Tập 6 Phút Hoàn Chỉnh (Live Presentation Script)

| Thời Gian | Thao Tác Thực Hiện | Điểm Nhấn Báo Cáo Với Hội Đồng |
| :--- | :--- | :--- |
| **Phút 1** | Mở `/index.html` giới thiệu kiến trúc bảo vệ đa website. Bật nút **"Chuông SOC"** trên thanh Header. | Trình diễn kiến trúc Reverse Proxy Gateway giấu kín máy chủ gốc và hệ thống cảnh báo âm thanh thời gian thực qua Web Audio API. |
| **Phút 2** | Vào `/shop.html`, bấm chip **[SQLi Union]** và **[XSS Script]**. | Chỉ vào trang lỗi 403 DLU WAF: Tối giản, không lộ bí mật WAF nội bộ, có mã **DLU Ray ID** để tra soát. Chuông SOC phát âm báo cảnh báo nguy hiểm. |
| **Phút 3** | Bấm **"🎓 Demo Hội Đồng"** trên Header $\rightarrow$ Chạy Kịch bản 1: **Cấm IP 20s (Auto Unban)**. | Cho hội đồng thấy đồng hồ đếm ngược TTL và tự động giải phóng IP sau 20s mà không cần can thiệp thủ công. |
| **Phút 4** | Chọn Kịch bản 6: **Chặn Quốc Gia Geo-Fencing** $\rightarrow$ Bấm thử cờ Trung Quốc (403) và Nhật Bản (200). | Minh chứng phân loại vị trí địa lý ở tầng Gateway với độ trễ < 0.1ms. |
| **Phút 5** | Mở trang **Cài Đặt** $\rightarrow$ Tab **Sức Khỏe & Cứu Hộ** $\rightarrow$ Chỉ vào bảng **Số Liệu Đo Đạc Thực Nghiệm Hiệu Năng**. | Đưa ra số liệu khoa học định lượng: Throughput 4,850+ RPS, Độ trễ Fast-Path 0.11ms, Bộ nhớ tiêu hao chỉ ~45MB. |
| **Phút 6** | Bấm **"Báo Cáo An Ninh Tổng Hợp"** trên Header $\rightarrow$ Xuất báo cáo Grade A+ Enterprise (ISO 27001/SOC 2). | Khẳng định tính tuân thủ pháp lý và sẵn sàng chuyển giao cho doanh nghiệp. |

