---
name: geo-fencing-protection
description: Quy chuẩn kiến trúc rào chắn địa lý (Geo-Fencing), điều phối chính sách chặn/cho phép theo quốc gia (Default-Allow vs Default-Deny VN Only), tích hợp MaxMind GeoIP2 và kịch bản demo hội đồng đồ án.
---

# Kỹ Năng Rào Chắn Địa Lý Quốc Gia (Geo-Fencing Enterprise Protection)

Skill này cung cấp các nguyên tắc kiến trúc, quy chuẩn cấu hình và kịch bản diễn tập cho phân hệ **Rào Chắn Địa Lý (Geo-Fencing & Country Shield)** tích hợp trên hệ thống **HAProxy Reverse Proxy + Coraza SPOA WAF Enterprise**.

---

## 1. Kiến Trúc Hoạt Động Của Rào Chắn Địa Lý

```
[Request Từ Khách Truy Cập]
             │
             ▼
┌────────────────────────────────────────────────────────┐
│ HAProxy / Coraza GeoIP Resolution                      │
│ • Cơ sở dữ liệu: GeoLite2-Country.mmdb / Offline GeoIP │
│ • Input: Client Source IP (REMOTE_ADDR / X-Forwarded)  │
│ • Output: Mã quốc gia 2 ký tự ISO 3166-1 (VN, US, CN...)│
└────────────────────────────────────────────────────────┘
             │
             ▼
┌────────────────────────────────────────────────────────┐
│ Kiểm Tra Chính Sách Geo-Fencing Đang Có Hiệu Lực       │
│                                                        │
│ ➔ Chế độ 1: BLACKLIST THEO QUỐC GIA (Default Allow)   │
│    Cho phép toàn cầu, CHẶN các nước trong danh sách đen │
│                                                        │
│ ➔ Chế độ 2: VN-ONLY / WHITELIST QUỐC GIA (Default Deny)│
│    Chỉ cho phép IP thuộc lãnh thổ Việt Nam (VN),        │
│    chặn đứng toàn bộ IP xuất phát từ nước ngoài.        │
└────────────────────────────────────────────────────────┘
             │
      ┌──────┴──────┐
   Bị Chặn       Được Phép
      │             │
      ▼             ▼
[HTTP 403 / Drop] [Chuyển Vào Coraza WAF L7 Deep Inspection]
```

---

## 2. Quy Chuẩn Presets Theo Khối Khu Vực (Regional Clusters)

Hệ thống phân chia các khối quốc gia phổ biến phục vụ quản trị an ninh mạng:
- **Khối Nguy Cơ An Ninh Cao (High Cyber-Threat Origin):** Trung Quốc (CN), Nga (RU), Triều Tiên (KP), Iran (IR), Syria (SY).
- **Khối Châu Âu (Europe):** Đức (DE), Pháp (FR), Anh (GB), Hà Lan (NL), Ukraine (UA).
- **Khối Châu Mỹ (Americas):** Hoa Kỳ (US), Canada (CA), Brazil (BR).
- **Chính sách VN-Only (Bảo vệ cổng nội địa):** Cấm truy cập từ tất cả các quốc gia ngoại trừ Việt Nam (VN).

---

## 3. Quy Trình Vận Hành & Đồng Bộ

1. Quản trị viên thay đổi quy tắc quốc gia trên Dashboard (`BlackWhiteList.jsx` tab Geo-Fencing).
2. Go Backend lưu vào bảng `geo_rules` (SQLite) và cập nhật bộ nhớ cache `activeGeoRules`.
3. Hàm `services.SyncGeoRulesToHAProxy()` đồng bộ danh sách mã quốc gia bị cấm ra file quy tắc của HAProxy / Coraza và phát tín hiệu `SIGHUP` để nạp tức thì.
4. Gói tin vi phạm bị chặn trả về mã `HTTP 403 Forbidden` kèm nhãn sự cố `GEO-FENCE`.

---

## 4. Kịch Bản Diễn Tập Bảo Vệ Đồ Án (5-Minute Defense Protocol)

| Bước | Thao tác trên Dashboard | Lệnh cURL / Kiểm chứng | Kết quả & Lời thoại |
|---|---|---|---|
| **1** | Bật Tab Geo-Fencing | Quan sát danh sách quốc gia đang bị chặn | Trình bày bảng điều khiển trực quan với cờ quốc gia và phạm vi áp dụng |
| **2** | Bấm chặn nhanh một quốc gia (vd: US) | `curl -H "X-Forwarded-For: 34.120.50.1" http://192.168.246.100/` | Trả về `403 Forbidden` do IP thuộc dải IP Hoa Kỳ bị rào chắn chặn |
| **3** | Kiểm tra bằng Live IP Inspector | Gõ IP `34.120.50.1` vào thanh kiểm tra | Hiển thị cảnh báo màu cam: `🌐 BỊ CHẶN THEO VÙNG ĐỊA LÝ (Hoa Kỳ - US)` |
| **4** | Tạm dừng quy tắc (Toggle Pause) | Bấm nút Pause trên dòng quy tắc US | Chạy lại lệnh cURL, kết nối được khôi phục thành công |
