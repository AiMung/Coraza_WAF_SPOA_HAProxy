---
name: enterprise-soc-tuning
description: Quy chuẩn kỹ thuật tinh chỉnh luật WAF cấp chuyên sâu (Fine-grained CRS Tuning), triệt tiêu cảnh báo giả theo tham số (Target-Specific Suppression), bảo mật nội tại HAProxy Stats và tự động hóa kiểm thử tích hợp (CI/CD Test Harness) cho aaWAF Enterprise.
---

# Kỹ Năng Tinh Chỉnh WAF Cấp Doanh Nghiệp (Enterprise SOC Tuning & Deep Hardening)

Skill này quy định quy trình vận hành và đặc tả kỹ thuật cho các kỹ sư SOC và quản trị viên hệ thống để tinh chỉnh và vận hành hệ thống **HAProxy + Coraza SPOA WAF** đạt chuẩn Enterprise cấp cao nhất, loại trừ triệt để tình trạng chặn nhầm (False Positive) mà không làm suy yếu hàng rào bảo mật.

---

## 1. Nguyên Tắc Tinh Chỉnh Cảnh Báo Giả (False-Positive Tuning Hierarchy)

Trong môi trường doanh nghiệp quy mô lớn, việc "tắt nguyên một mã luật cho một đường dẫn" (`ctl:ruleRemoveById`) tiềm ẩn rủi ro rất lớn vì kẻ tấn công có thể lợi dụng kẽ hở này để tấn công qua các tham số khác trên cùng URL. Do đó, hệ thống tuân thủ **Tháp Ưu Tiên Tinh Chỉnh 3 Cấp Độ (3-Tier Suppression Hierarchy)**:

```
          ▲
         / \     [Cấp 1: Target-Specific] -> Loại trừ riêng tham số bị kích hoạt nhầm
        /   \                                (VD: ctl:ruleRemoveTargetById=941100;ARGS:comment)
       /     \   -----------------------------------------------------------------
      /       \  [Cấp 2: Path-Specific]   -> Loại trừ mã luật cho riêng URL chỉ định
     /         \                             (VD: SecRule REQUEST_URI "@beginsWith /editor" ... ctl:ruleRemoveById=941100)
    /           \-----------------------------------------------------------------
   /             \ [Cấp 3: Global Disabled] -> Tắt toàn hệ thống (Cực kỳ hạn chế, cần SuperAdmin duyệt)
  /_______________\
```

### 1.1. Cấu trúc chỉ thị Coraza cho Cấp 1 (Khuyến nghị chuẩn Enterprise)
Khi chuyên viên phát hiện một tham số form hợp lệ (ví dụ trình soạn thảo văn bản chứa thẻ HTML bị nhận nhầm là XSS rule 941100):
```apache
# Ngoại lệ theo tham số cụ thể: Chỉ bỏ qua luật 941100 đối với biến ARGS:editor_content
SecRule REQUEST_URI "@beginsWith /admin/posts/edit" \
    "id:350001,phase:2,pass,nolog,\
     msg:'Fine-grained Exclusion for rule 941100 on editor_content',\
     ctl:ruleRemoveTargetById=941100;ARGS:editor_content"
```

### 1.2. Kịch bản thao tác 1-chạm từ Threat Forensics
1. Tại bảng sự cố **Interception Logs**, click vào bản ghi vi phạm.
2. Tại modal **Threat Forensic Inspection**, hệ thống tự động bóc tách:
   - Target Domain: `shop.aimung.com`
   - Target URI: `/checkout`
   - Matched Rule ID: `942100`
   - Matched Variable / Parameter: `ARGS:coupon_code` (tự động nhận diện từ `rule_msg` hoặc `raw_payload`).
3. Chọn tùy chọn:
   - `[●] Chỉ miễn trừ tham số này (An toàn nhất - Khuyến nghị)`
   - `[○] Miễn trừ toàn bộ URL này`
4. Bấm **[Áp Dụng Ngoại Lệ]**: Engine Coraza nạp lại chỉ trong 0.1 giây không gián đoạn kết nối người dùng.

---

## 2. Bảo Mật Nội Tại HAProxy Stats & Quản Lý Socket Runtime

1. **Ủy quyền truy cập HAProxy Stats:**
   - Cổng giám sát 8404 bắt buộc cấu hình xác thực HTTP Basic Auth:
     ```haproxy
     listen stats
         bind 0.0.0.0:8404
         mode http
         stats enable
         stats uri /stats
         stats refresh 5s
         stats auth admin:${HAPROXY_STATS_PASSWORD:-aaWAF_Stats_Secret_2026!}
         stats admin if TRUE
     ```
2. **Đồng bộ hóa trong Go Backend:**
   - Client HTTP trong `backend/handlers/sites.go` khi gọi `http://haproxy:8404/stats;csv` phải đính kèm Header:
     `req.SetBasicAuth("admin", os.Getenv("HAPROXY_STATS_PASSWORD"))`.

---

## 3. Quy Chuẩn Kiểm Thử Tích Hợp Tự Động (CI/CD Integration Test Harness)

Mọi bản build hoặc nâng cấp phiên bản đều phải vượt qua bộ kiểm thử tự động `./test_api.sh`:
1. **Bootstrap Authentication Flow:**
   - Kịch bản kiểm thử gửi POST `/api/auth/login` với thông tin quản trị viên.
   - Nhận về JWT Token hợp lệ.
   - Inject tự động `Authorization: Bearer $JWT_TOKEN` vào tất cả các lời gọi API tiếp theo.
2. **Bộ Tiêu Chí Nghiệm Thu Tự Động (Automated Acceptance Checklist):**
   - Test 1: Hệ thống Telemetry, CPU Cores, RAM, Disk Uptime trả về số thực (200 OK).
   - Test 2: Mô phỏng SQLi/XSS gắn nhãn chính xác GeoIP & CRS rule (200 OK).
   - Test 3: Thêm / Xóa / Gia hạn IP Blacklist với TTL phản ánh tức thì trên HAProxy Map.
   - Test 4: Tạo / Gỡ bỏ Rule Exclusion và kiểm chứng phản hồi WAF.
   - Test 5: WebSocket broadcast sự kiện thời gian thực độ trễ < 50ms.

---

## 4. Đo Đạc Độ Trễ Kiểm Tra WAF (Inspection Latency Telemetry)

1. **Khái niệm:** Thời gian phụ trội (Overhead Latency) mà engine Coraza SPOA tiêu tốn để phân tích toàn diện một HTTP Request qua hàng nghìn luật OWASP CRS.
2. **Ngưỡng SLA Doanh Nghiệp (Enterprise SLA Thresholds):**
   - `P50 (Median)`: $< 1.5\text{ ms}$
   - `P95`: $< 5.0\text{ ms}$
   - `P99`: $< 15.0\text{ ms}$
3. Nếu độ trễ vượt quá ngưỡng P95, hệ thống phát tín hiệu cảnh báo trên KPI Card và đề xuất tối ưu hóa Custom Rules hoặc tăng số luồng SPOA workers.
