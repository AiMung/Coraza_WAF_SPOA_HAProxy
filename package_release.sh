#!/usr/bin/env bash
# ==============================================================================
# DLU WAF ENTERPRISE · KỊCH BẢN ĐÓNG GÓI TỰ ĐỘNG (1-CLICK RELEASE PACKAGER)
# Tạo file lưu trữ nén sạch .tar.gz sẵn sàng chuyển giao sang máy ảo khác
# ==============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

OFFLINE_MODE=false
for arg in "$@"; do
  if [[ "$arg" == "--offline" ]]; then
    OFFLINE_MODE=true
  fi
done

echo -e "${CYAN}╔══════════════════════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║     DLU WAF ENTERPRISE · BẮT ĐẦU ĐÓNG GÓI PHÁT HÀNH (RELEASE)    ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════════════════════════════╝${NC}"
echo

# 1. Kiểm tra và Build Frontend React (Vite)
echo -e "${CYAN}[1/6] Kiểm tra và build giao diện React (Vite)...${NC}"
if [[ -f "$ROOT/frontend/node_modules/vite/bin/vite.js" ]]; then
  (cd "$ROOT/frontend" && node node_modules/vite/bin/vite.js build)
else
  echo -e "${YELLOW}Không tìm thấy Vite local, kiểm tra thư mục dist đã có chưa...${NC}"
  if [[ ! -d "$ROOT/frontend/dist" ]] || [[ ! -f "$ROOT/frontend/dist/index.html" ]]; then
    echo -e "${RED}Lỗi: Thư mục frontend/dist chưa được build!${NC}"
    exit 1
  fi
fi
echo -e "${GREEN}✓ Frontend dist đã sẵn sàng (người nhận không cần cài NodeJS).${NC}"

# 2. Chuẩn bị thư mục đóng gói tạm thời
STAGE_DIR="/tmp/dlu-waf-enterprise"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

echo -e "\n${CYAN}[2/6] Sao chép mã nguồn và cấu hình sản phẩm...${NC}"
# Sao chép các tệp gốc
cp "$ROOT/docker-compose.yml" "$STAGE_DIR/"
cp "$ROOT/waf.sh" "$STAGE_DIR/"
cp "$ROOT/test_waf.sh" "$STAGE_DIR/"
cp "$ROOT/test_api.sh" "$STAGE_DIR/"
cp "$ROOT/tunnel.sh" "$STAGE_DIR/"
cp "$ROOT/BAO_CAO_THUC_TAP_NGHE_NGHIEP_DLU.docx" "$STAGE_DIR/" 2>/dev/null || true
cp "$ROOT/HUONG_DAN_TRIEN_KHAI_VA_SU_DUNG_DLU_WAF.docx" "$STAGE_DIR/" 2>/dev/null || true
cp "$ROOT/HUONG_DAN_TRIEN_KHAI_VA_SU_DUNG_DLU_WAF.md" "$STAGE_DIR/" 2>/dev/null || true
chmod +x "$STAGE_DIR"/*.sh

# Sao chép các thư mục dịch vụ
mkdir -p "$STAGE_DIR/backend"
cp "$ROOT/backend/Dockerfile" "$STAGE_DIR/backend/"
cp "$ROOT/backend/go.mod" "$STAGE_DIR/backend/"
cp "$ROOT/backend/go.sum" "$STAGE_DIR/backend/"
cp "$ROOT/backend/"*.go "$STAGE_DIR/backend/"
cp -r "$ROOT/backend/database" "$STAGE_DIR/backend/"
cp -r "$ROOT/backend/handlers" "$STAGE_DIR/backend/"
cp -r "$ROOT/backend/services" "$STAGE_DIR/backend/"
mkdir -p "$STAGE_DIR/backend/data" # Thư mục data trắng tinh, KHÔNG sao chép database cũ!
if [[ -f "$ROOT/backend/data/GeoLite2-City.mmdb" ]]; then
  cp "$ROOT/backend/data/GeoLite2-City.mmdb" "$STAGE_DIR/backend/data/"
fi

cp -r "$ROOT/coraza-spoa" "$STAGE_DIR/"
cp -r "$ROOT/haproxy" "$STAGE_DIR/"
cp -r "$ROOT/protected-app" "$STAGE_DIR/"
cp -r "$ROOT/landing" "$STAGE_DIR/" 2>/dev/null || true
mkdir -p "$STAGE_DIR/releases" && touch "$STAGE_DIR/releases/.gitkeep"

# Sao chép bản build frontend (chỉ dist, KHÔNG sao chép node_modules nặng nề)
mkdir -p "$STAGE_DIR/frontend"
cp -r "$ROOT/frontend/dist" "$STAGE_DIR/frontend/"
cp "$ROOT/frontend/package.json" "$STAGE_DIR/frontend/" 2>/dev/null || true

echo -e "${GREEN}✓ Đã sao chép cấu trúc dự án sạch (Clean Slate: 0 log cũ, 0 db cũ).${NC}"

# 3. Tạo file README.txt hướng dẫn 1-click
echo -e "\n${CYAN}[3/6] Tạo tài liệu hướng dẫn chuẩn Enterprise (README.txt)...${NC}"
cat <<'EOF' > "$STAGE_DIR/README.txt"
==============================================================================
   HỆ THỐNG PHÒNG THỦ AN NINH MẠNG DLU-WAF ENTERPRISE · HƯỚNG DẪN CÀI ĐẶT
   Kiến trúc: HAProxy Reverse Proxy + Coraza SPOA WAF + OWASP CRS v4 + Go
==============================================================================

1. YÊU CẦU CẤU HÌNH MÁY ẢO:
   - Hệ điều hành : Ubuntu 22.04 / 24.04 LTS (Khuyên dùng), Debian 12, CentOS 9.
   - CPU          : Tối thiểu 2 vCPU (Khuyến nghị 4 vCPU).
   - RAM          : Tối thiểu 2 GB (Khuyến nghị 4 GB).
   - Ổ cứng       : Tối thiểu 10 GB dung lượng trống.
   - Chế độ mạng  : Chọn Bridged Adapter (Cầu nối) hoặc Host-Only để máy thật
                    kết nối được trực tiếp vào IP máy ảo qua trình duyệt.

2. CÁCH KHỞI ĐỘNG (CHỈ 2 BƯỚC - 1-CLICK DEPLOYMENT):
   Bước 1: Mở Terminal máy ảo, giải nén và di chuyển vào thư mục:
           tar -xzf dlu-waf-enterprise-release.tar.gz
           cd dlu-waf-enterprise

   Bước 2: Chạy lệnh khởi động:
           chmod +x *.sh && ./waf.sh start

   * Lưu ý quan trọng:
     - Hệ thống sẽ tự động kiểm tra, nếu máy chưa có Docker thì script sẽ
       tự động cài đặt Docker chính chủ từ Internet (mất khoảng 1 phút).
     - Script sẽ tự động đăng ký lệnh toàn cục 'dluwaf'.
       Sau đó bạn có thể đứng ở BẤT KỲ THƯ MỤC NÀO gõ 'dluwaf' để quản trị!

3. THÔNG TIN TRUY CẬP HỆ THỐNG:
   - Trung Tâm Điều Hành WAF Dashboard : http://<IP_MÁY_ẢO>:8080
     + Tài khoản đăng nhập (Username) : admin
     + Mật khẩu khởi tạo ngẫu nhiên   : Xem trực tiếp lúc khởi động hoặc gõ 'dluwaf password'
   - Ứng dụng Web mẫu được bảo vệ     : http://<IP_MÁY_ẢO>/

4. KIỂM THỬ KHẢ NĂNG BẢO VỆ (TEST THỰC TẾ):
   - Bạn có thể chạy lệnh kiểm tra tự động trực tiếp trên máy ảo:
     dluwaf test
     (Hoặc chạy ./test_waf.sh)
   - Hoặc mở trình duyệt máy thật gõ thử payload tấn công vào Web mẫu:
     http://<IP_MÁY_ẢO>/?id=1' UNION SELECT 1,2,3--
     -> Hệ thống WAF sẽ chặn đứng ngay lập tức với mã HTTP 403 Forbidden!
     -> Đồng thời chuông cảnh báo và log tấn công sẽ nhảy realtime trên Dashboard.

5. CÁC LỆNH QUẢN TRỊ NHANH (dluwaf CLI):
   dluwaf             -> Mở menu điều khiển trực quan đầy đủ
   dluwaf status      -> Xem tình trạng tiến trình, CPU, RAM, Docker
   dluwaf password    -> Xem mật khẩu khởi tạo ngẫu nhiên của Super Admin
   dluwaf reset-password -> Đặt lại mật khẩu (tự sinh ngẫu nhiên an toàn nếu để trống)
   dluwaf unlock      -> Mở khóa tài khoản admin nếu bị dính Brute-Force Lockout
   dluwaf users       -> Xem danh sách tài khoản & phân quyền quản trị (RBAC)
   dluwaf start       -> Khởi động toàn bộ cụm WAF
   dluwaf stop        -> Dừng toàn bộ dịch vụ
   dluwaf restart     -> Khởi động lại hệ thống
   dluwaf logs        -> Xem log realtime (HAProxy / Coraza / Backend)
   dluwaf test        -> Bắn payload kiểm thử thực tế vào WAF
   dluwaf reset       -> Xóa sạch dữ liệu đưa về trạng thái trắng ban đầu
==============================================================================
EOF
echo -e "${GREEN}✓ Đã tạo README.txt.${NC}"

# 4. Xử lý xuất Docker Images nếu chọn chế độ Offline (--offline)
if [[ "$OFFLINE_MODE" == "true" ]]; then
  echo -e "\n${CYAN}[4/6] Đang xuất Docker Images cho chế độ Offline (Air-gapped)...${NC}"
  # Đảm bảo các image đã được tag đúng
  docker tag haproxy:2.8-alpine haproxy:2.8-alpine 2>/dev/null || true
  docker tag nginx:alpine nginx:alpine 2>/dev/null || true
  docker tag waf-project-backend:latest waf-project-backend:latest 2>/dev/null || true
  
  # Tìm image ID của coraza-spoa
  SPOA_IMG="$(docker images -q waf-project-coraza-spoa:latest 2>/dev/null || docker compose images -q coraza-spoa 2>/dev/null | head -n 1)"
  if [[ -n "$SPOA_IMG" ]]; then
    docker tag "$SPOA_IMG" waf-project-coraza-spoa:latest 2>/dev/null || true
  fi

  echo -e "Đang lưu 4 images vào docker-images.tar (có thể mất 30-60 giây)..."
  docker save -o "$STAGE_DIR/docker-images.tar" \
    haproxy:2.8-alpine \
    nginx:alpine \
    waf-project-backend:latest \
    waf-project-coraza-spoa:latest
  echo -e "${GREEN}✓ Đã xuất docker-images.tar thành công!${NC}"
else
  echo -e "\n${CYAN}[4/6] Chế độ Online (Siêu nhẹ ~25MB - Docker Hub tải tự động khi chạy).${NC}"
fi

# 5. Đóng gói nén thành tệp .tar.gz
echo -e "\n${CYAN}[5/6] Đang nén toàn bộ thành gói phân phối DLU WAF Enterprise...${NC}"
OUTPUT_FILENAME="dlu-waf-enterprise-release.tar.gz"
if [[ "$OFFLINE_MODE" == "true" ]]; then
  OUTPUT_FILENAME="dlu-waf-enterprise-offline.tar.gz"
fi

OUTPUT_PATH="$ROOT/$OUTPUT_FILENAME"
rm -f "$OUTPUT_PATH"

# Nén thư mục stage với tên thư mục gốc là 'dlu-waf-enterprise'
(cd /tmp && tar -czf "$OUTPUT_PATH" dlu-waf-enterprise)
rm -rf "$STAGE_DIR"

# 6. Báo cáo kết quả đóng gói
FILE_SIZE="$(du -h "$OUTPUT_PATH" | cut -f1)"
echo -e "\n${GREEN}╔══════════════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║           ĐÓNG GÓI DLU WAF ENTERPRISE THÀNH CÔNG!                ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════════════════════════════╝${NC}"
echo -e "  📦 File phát hành : ${BOLD}${CYAN}${OUTPUT_PATH}${NC}"
echo -e "  ⚖️  Dung lượng      : ${BOLD}${GREEN}${FILE_SIZE}${NC}"
echo -e "  🎯 Chế độ         : $([[ "$OFFLINE_MODE" == "true" ]] && echo "${YELLOW}Offline (Air-gapped Bundle)" || echo "${GREEN}Online (Lightweight Clean Bundle)")"
echo
echo -e "  ${BOLD}HƯỚNG DẪN BÀN GIAO CHO BẠN BÈ:${NC}"
echo -e "  1. Gửi file ${BOLD}${OUTPUT_FILENAME}${NC} sang máy ảo của bạn bạn."
echo -e "  2. Bạn của bạn chỉ cần gõ 2 lệnh:"
echo -e "     ${YELLOW}tar -xzf ${OUTPUT_FILENAME}${NC}"
echo -e "     ${YELLOW}cd dlu-waf-enterprise && sudo ./waf.sh${NC}"
echo -e "  3. Hệ thống sẽ tự nhận diện IP máy ảo và cung cấp lệnh ${BOLD}dluwaf${NC}!"
echo
