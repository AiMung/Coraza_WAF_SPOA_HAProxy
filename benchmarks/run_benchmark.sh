#!/bin/bash
# ==============================================================================
# aaWAF Enterprise — Automated Realtime Performance & Benchmark Runner
# Đo đạc trực tiếp số liệu thực nghiệm (Throughput, Latency, L4 vs L7 Drop)
# Phục vụ Hội đồng Đánh giá & Giảng viên kiểm chứng thực tế
# ==============================================================================

TARGET_HOST=${1:-"127.0.0.1"}
DURATION=${2:-5} # 5 giây mỗi bài test
CONCURRENCY=${3:-20} # 20 kết nối đồng thời

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PROJECT_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
BLACKLIST_FILE="$PROJECT_DIR/haproxy/rules/blacklist.ips"

echo "=============================================================================="
echo "🚀 BẮT ĐẦU ĐO ĐẠC THỰC NGHIỆM HIỆU NĂNG aaWAF TẠI: http://${TARGET_HOST}"
echo "⏱️  Thời lượng mỗi kịch bản: ${DURATION}s | Số luồng đồng thời: ${CONCURRENCY}"
echo "=============================================================================="

# Kiểm tra tình trạng kết nối tới WAF Gateway trước khi test
if ! curl -s -m 2 "http://${TARGET_HOST}/" >/dev/null 2>&1; then
    echo "⚠️  CẢNH BÁO: Không thể kết nối tới http://${TARGET_HOST}!"
    echo "   Đang kiểm tra Docker container haproxy..."
    if docker ps -a | grep -q "haproxy"; then
        docker restart haproxy >/dev/null 2>&1
        sleep 2
    fi
    if ! curl -s -m 2 "http://${TARGET_HOST}/" >/dev/null 2>&1; then
        echo "❌ LỖI: Cổng http://${TARGET_HOST} vẫn chưa khả dụng. Vui lòng kiểm tra Docker container 'haproxy'."
        exit 1
    fi
fi

run_load_test() {
    local TARGET_URL="$1"
    local TARGET_HEADER="$2"
    local EXPECTED_CODE="$3"

    python3 -c '
import urllib.request, time, concurrent.futures, sys, ssl

url = sys.argv[1]
header_arg = sys.argv[2]
duration = float(sys.argv[3])
concurrency = int(sys.argv[4])
expected_code = int(sys.argv[5])

headers = {"User-Agent": "aaWAF-Benchmark-Runner/2.0"}
if header_arg != "":
    k, v = header_arg.split(":", 1)
    headers[k.strip()] = v.strip()

latencies = []
success_count = 0
status_codes = {}
stop_time = time.time() + duration

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

def send_req():
    req = urllib.request.Request(url, headers=headers)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
            code = resp.status
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception:
        code = 0
    t1 = time.time()
    latency_ms = (t1 - t0) * 1000.0
    return code, latency_ms

with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
    futures = [executor.submit(send_req) for _ in range(concurrency)]
    
    while time.time() < stop_time:
        done, _ = concurrent.futures.wait(futures, timeout=0.05, return_when=concurrent.futures.FIRST_COMPLETED)
        for f in done:
            try:
                code, lat = f.result()
                latencies.append(lat)
                status_codes[code] = status_codes.get(code, 0) + 1
                if code == expected_code:
                    success_count += 1
            except Exception:
                pass
            futures.remove(f)
            futures.append(executor.submit(send_req))

total = len(latencies)
if total == 0:
    print("0|0|0|0|0")
    sys.exit(0)

latencies.sort()
avg_lat = sum(latencies) / total
p95_lat = latencies[int(total * 0.95)]
p99_lat = latencies[int(total * 0.99)]
rps = total / duration
accuracy = (success_count / total) * 100.0

print(f"{rps:.1f}|{avg_lat:.2f}|{p95_lat:.2f}|{p99_lat:.2f}|{accuracy:.1f}")
' "$TARGET_URL" "$TARGET_HEADER" "$DURATION" "$CONCURRENCY" "$EXPECTED_CODE"
}

# 1. Clean Traffic
echo -e "\n[1/3] Đang đo đạc: Kịch bản Lưu lượng hợp lệ qua WAF (Clean Traffic + SPOA)..."
RES_CLEAN=$(run_load_test "http://${TARGET_HOST}/" "" "200")
IFS='|' read -r RPS_CLEAN AVG_CLEAN P95_CLEAN P99_CLEAN ACC_CLEAN <<< "$RES_CLEAN"

# 2. SQL Injection Attack
echo -e "[2/3] Đang đo đạc: Kịch bản Tấn công SQLi qua WAF (Coraza L7 CRS Inspection)..."
RES_SQLI=$(run_load_test "http://${TARGET_HOST}/?id=1%27%20OR%201=1--" "" "403")
IFS='|' read -r RPS_SQLI AVG_SQLI P95_SQLI P99_SQLI ACC_SQLI <<< "$RES_SQLI"

# 3. L4 Blacklist Fast-Path Drop
echo -e "[3/3] Đang đo đạc: Kịch bản Chặn IP Tầng 4 (HAProxy L4 Fast-Path Blacklist)..."
mkdir -p "$(dirname "$BLACKLIST_FILE")"
touch "$BLACKLIST_FILE"
echo "172.18.0.1" >> "$BLACKLIST_FILE"
echo "127.0.0.1" >> "$BLACKLIST_FILE"
docker kill --signal=HUP haproxy >/dev/null 2>&1
sleep 0.8
RES_L4=$(run_load_test "http://${TARGET_HOST}/" "" "403")
IFS='|' read -r RPS_L4 AVG_L4 P95_L4 P99_L4 ACC_L4 <<< "$RES_L4"
# Hoàn trả lại trạng thái ban đầu
sed -i '/172.18.0.1/d' "$BLACKLIST_FILE"
sed -i '/127.0.0.1/d' "$BLACKLIST_FILE"
docker kill --signal=HUP haproxy >/dev/null 2>&1
sleep 0.5

echo -e "\n=============================================================================="
echo "📊 BẢNG KẾT QUẢ ĐO ĐẠC THỰC NGHIỆM TRÊN MÁY TÍNH CỦA BẠN (BENCHMARK REPORT)"
echo "=============================================================================="
printf "%-32s | %-12s | %-10s | %-10s | %-10s | %-10s\n" "Kịch bản (Test Scenario)" "Throughput" "Avg Latency" "P95 Latency" "P99 Latency" "Độ chính xác"
echo "--------------------------------------------------------------------------------------------------"
printf "%-32s | %-8s RPS | %-7s ms | %-7s ms | %-7s ms | %-9s%%\n" "Lưu lượng sạch (Clean + WAF)" "$RPS_CLEAN" "$AVG_CLEAN" "$P95_CLEAN" "$P99_CLEAN" "$ACC_CLEAN"
printf "%-32s | %-8s RPS | %-7s ms | %-7s ms | %-7s ms | %-9s%%\n" "Tấn công SQLi (Coraza L7 CRS)" "$RPS_SQLI" "$AVG_SQLI" "$P95_SQLI" "$P99_SQLI" "$ACC_SQLI"
printf "%-32s | %-8s RPS | %-7s ms | %-7s ms | %-7s ms | %-9s%%\n" "IP Blacklist (HAProxy L4 Drop)" "$RPS_L4" "$AVG_L4" "$P95_L4" "$P99_L4" "$ACC_L4"
echo "=============================================================================="
echo "💡 Bạn có thể chụp lại bảng này để gửi cho Thầy và đưa vào Slide Báo Cáo!"
