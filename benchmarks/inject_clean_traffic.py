#!/usr/bin/env python3
"""
aaWAF Enterprise — Clean Traffic Generator (Bơm Lưu Lượng Sạch Hợp Lệ)
Mục đích:
- Sinh lưu lượng người dùng hợp lệ (HTTP GET 200 OK) qua HAProxy Gateway
- Phục vụ đo đạc hiệu năng thực tế và cân bằng biểu đồ SOC Dashboard (Overview)
- Giúp tỷ lệ chặn WAF (Blocked Rate) về mức chuẩn thực tế (10% - 15%)
"""

import sys
import time
import random
import argparse
import urllib.request
import concurrent.futures

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36 Edg/127.0.0.0"
]

CLEAN_PATHS = [
    "/",
    "/index.html",
    "/login.html",
    "/portal.html",
    "/shop.html",
    "/health",
    "/?lang=vi",
    "/?ref=dlu_portal",
    "/index.html?tab=features",
    "/portal.html?section=news",
    "/shop.html?category=textbooks",
    "/shop.html?sort=popular",
    "/login.html?redirect=/portal.html"
]

def send_clean_request(target_url):
    path = random.choice(CLEAN_PATHS)
    ua = random.choice(USER_AGENTS)
    url = f"{target_url.rstrip('/')}{path}"
    
    req = urllib.request.Request(url, headers={
        "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7",
        "Connection": "keep-alive"
    })
    
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            code = resp.status
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception:
        code = 0
    t1 = time.time()
    return code, (t1 - t0) * 1000.0

def main():
    parser = argparse.ArgumentParser(description="aaWAF Clean Traffic Generator")
    parser.add_argument("--url", default="http://127.0.0.1", help="Target WAF URL (default: http://127.0.0.1)")
    parser.add_argument("--count", type=int, default=5000, help="Total clean requests to send (default: 5000)")
    parser.add_argument("--concurrency", type=int, default=30, help="Concurrent worker threads (default: 30)")
    args = parser.parse_args()

    print("=" * 78)
    print(f"🚀 BẮT ĐẦU BƠM LƯU LƯỢNG SẠCH (CLEAN TRAFFIC) VÀO: {args.url}")
    print(f"📦 Tổng số request dự kiến: {args.count:,} reqs | Số luồng đồng thời: {args.concurrency}")
    print("=" * 78)

    t_start = time.time()
    status_counts = {}
    success_count = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as executor:
        futures = [executor.submit(send_clean_request, args.url) for _ in range(args.count)]
        
        for i, f in enumerate(concurrent.futures.as_completed(futures), 1):
            code, lat = f.result()
            status_counts[code] = status_counts.get(code, 0) + 1
            if code == 200:
                success_count += 1
            
            if i % 500 == 0 or i == args.count:
                elapsed = time.time() - t_start
                qps = i / elapsed if elapsed > 0 else 0
                pct = (i / args.count) * 100.0
                print(f"  👉 Tiến độ: {i:6,}/{args.count:,} ({pct:5.1f}%) | Tốc độ: {qps:6.1f} req/s | Thành công 200 OK: {success_count:,}")

    t_total = time.time() - t_start
    overall_qps = args.count / t_total if t_total > 0 else 0

    print("\n" + "=" * 78)
    print(f"🎉 HOÀN TẤT BƠM LƯU LƯỢNG SẠCH THÀNH CÔNG TRONG {t_total:.2f} GIÂY!")
    print(f"⚡ Throughput trung bình: {overall_qps:.1f} Requests/giây")
    print("📊 Phân bố mã trạng thái HTTP nhận được:")
    for code, count in sorted(status_counts.items()):
        status_label = "200 OK (Hợp lệ qua WAF)" if code == 200 else f"HTTP {code}"
        print(f"   • {status_label}: {count:,} requests ({(count/args.count)*100:.1f}%)")
    print("=" * 78)
    print("💡 Mẹo: Hãy tải lại trang Dashboard (Overview) để thấy chỉ số và biểu đồ cập nhật!")

if __name__ == "__main__":
    main()

