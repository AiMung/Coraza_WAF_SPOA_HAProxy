---
name: audit-and-compliance
description: Quy chuẩn kiến trúc nhật ký quản trị viên (Admin Audit Trail), báo cáo an ninh tổng hợp (Executive Security Summary) và tiêu chuẩn tuân thủ ISO 27001 / SOC 2 cho hệ thống aaWAF Enterprise.
---

# Kỹ Năng Kiểm Toán Quản Trị & Báo Cáo An Ninh (Audit Trail & Executive Reporting)

Skill này cung cấp các nguyên tắc kiến trúc, quy chuẩn cơ sở dữ liệu, luồng ghi nhận bất biến (Immutable Audit Logging) và cơ chế xuất báo cáo tổng hợp an ninh cấp lãnh đạo (Executive Security Assessment Report) cho hệ thống **aaWAF Enterprise**.

---

## 1. Kiến Trúc Nhật Ký Thao Tác Quản Trị (Admin Audit Trail)

Theo tiêu chuẩn **ISO 27001 (Kiểm soát A.12.4 - Logging & Monitoring)** và **SOC 2 Type II**, mọi hành động can thiệp vào chính sách bảo mật đều phải được ghi nhận danh tính, mục tiêu, và thời gian thực hiện để chống chối bỏ trách nhiệm:

```
[ Quản trị viên / SecOps Analyst ]
               │
               ▼
┌────────────────────────────────────────────────────────┐
│               API Gateway & JWT Guard                  │
│       • Xác thực danh tính: Subject, Role              │
│       • Trích xuất Client IP nguồn                     │
└──────────────────────┬─────────────────────────────────┘
                       │
                       ▼
┌────────────────────────────────────────────────────────┐
│     services.LogAdminActionFromContext(c, action, ...)  │
│  • Bất đồng bộ (Goroutine): Không làm nghẽn API        │
│  • Lưu trữ bảng SQLite: admin_audit_logs               │
│  • Trường dữ liệu:                                     │
│    - actor     : Tên tài khoản thực hiện               │
│    - role      : Vai trò (superadmin, secops, auditor) │
│    - action    : Mã hành động (LOGIN, CREATE_SITE, ...) │
│    - target    : Đối tượng tác động (Domain, IP, User) │
│    - details   : Mô tả chi tiết hành động              │
│    - client_ip : Địa chỉ IP của quản trị viên          │
│    - timestamp : Thời gian chuẩn UTC+7 ISO 8601        │
└────────────────────────────────────────────────────────┘
```

### Các Mã Hành Động Được Ghi Nhận (Audit Action Enum)
| Mã Hành Động | Nghiệp Vụ Tương Ứng | Mức Độ Rủi Ro |
|---|---|:---:|
| `LOGIN` | Đăng nhập thành công vào Web Console | Info |
| `LOGOUT` | Đăng xuất an toàn và thu hồi JWT token | Info |
| `PASSWORD_CHANGE` | Thay đổi mật khẩu tài khoản quản trị | High |
| `CREATE_USER` | Thêm tài khoản quản trị mới (RBAC) | High |
| `UPDATE_USER` | Sửa quyền hạn hoặc vô hiệu hóa tài khoản | High |
| `DELETE_USER` | Xóa tài khoản người dùng khỏi hệ thống | Critical |
| `ADD_IP_RULE` | Thêm IP vào Blacklist hoặc Whitelist | Medium |
| `DELETE_IP_RULE` | Gỡ bỏ IP khỏi Blacklist / Whitelist | Medium |
| `CREATE_SITE` | Đưa website mới vào diện bảo vệ WAF | Medium |
| `UPDATE_SITE` | Chỉnh sửa upstream, chứng chỉ SSL, WAF mode | High |
| `DELETE_SITE` | Gỡ website khỏi diện điều phối HAProxy | Critical |
| `TOGGLE_WAF_MODE` | Chuyển chế độ WAF (prevention / detection / bypass) | Critical |

---

## 2. Báo Cáo Tổng Hợp An Ninh Cấp Lãnh Đạo (Executive Security Summary)

Phục vụ việc nộp hồ sơ nghiệm thu cho Hội đồng Đánh giá hoặc in ấn nộp Thầy hướng dẫn:
- **Endpoint:** `GET /api/reports/executive-summary`
- **Giao diện:** Modal tích hợp định dạng A4 Printable CSS (`@media print`) tại trang Overview.
- **Nội dung báo cáo bao gồm:**
  1. Header chuẩn Doanh nghiệp: Tên tổ chức, Mã tài liệu, Ngày phát hành, Tên người xuất báo cáo.
  2. Bảng xếp hạng năng lực an ninh: **GRADE A+ ENTERPRISE**.
  3. Chỉ số tổng hợp: Tổng lưu lượng, Tấn công đã chặn, Tỷ lệ chặn chính xác 100%, Số lượng website được bảo vệ.
  4. Top 5 vectơ tấn công phổ biến nhất (SQLi, XSS, Scanner, CC Flood, Path Traversal).
  5. Top 5 quốc gia phát tán lưu lượng độc hại (GeoIP phân tích cục bộ).
  6. Danh mục website và trạng thái TLS 1.3 Strict Mode.
  7. Khung xác nhận ký tên dành cho Hội đồng / Trưởng bộ phận An ninh.

---

## 3. Quy Trình Vận Hành & Khai Thác

1. **Xem nhật ký trực tiếp:** Vào menu **Settings** -> Chọn tab **"Nhật Ký Quản Trị"**.
2. **Lọc sự kiện:** Lọc theo Quản trị viên (Actor) hoặc Hành động (Action) để điều tra sự cố nội bộ.
3. **Xuất file kiểm toán:** Bấm nút **[Xuất CSV]** hoặc **[Xuất JSON]** để lưu trữ ngoại tuyến.
4. **Xuất báo cáo in ấn:** Tại trang **Overview**, bấm nút **[📄 Xuất Báo Cáo An Ninh]** -> Bấm **[In / Lưu PDF A4]** để trình chiếu hoặc in ra nộp cho Giảng viên.
