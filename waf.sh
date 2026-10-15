#!/usr/bin/env bash
# ==============================================================================
# aaWAF ENTERPRISE · CLI CONTROL CENTER (dluwaf)
# Coraza SPOA WAF + HAProxy Engine + Go Management API + React SOC Dashboard
# ==============================================================================
set -euo pipefail

# 1. Tự động xác định thư mục dự án
SCRIPT_SOURCE="${BASH_SOURCE[0]}"
while [ -h "$SCRIPT_SOURCE" ]; do
  SCRIPT_DIR="$(cd -P "$(dirname "$SCRIPT_SOURCE")" && pwd)"
  SCRIPT_SOURCE="$(readlink "$SCRIPT_SOURCE")"
  [[ $SCRIPT_SOURCE != /* ]] && SCRIPT_SOURCE="$SCRIPT_DIR/$SCRIPT_SOURCE"
done
ROOT="$(cd -P "$(dirname "$SCRIPT_SOURCE")" && pwd)"
cd "$ROOT"

# Định nghĩa bảng màu Terminal
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
PURPLE='\033[0;35m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

# 2. Tự động xác định IP Host của máy ảo
get_host_ip() {
  local ip
  # Lọc ưu tiên IP mạng thật, bỏ qua loopback và interface docker nội bộ
  ip="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -v '^127\.' | grep -v '^172\.1[7-9]\.' | grep -v '^172\.2[0-9]\.' | grep -v '^172\.3[0-1]\.' | head -n 1 || true)"
  if [[ -z "$ip" ]]; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  fi
  echo "${ip:-127.0.0.1}"
}
HOST_IP="${WAF_HOST_IP:-$(get_host_ip)}"

# 3. Tự động thiết lập alias/symlink toàn cục 'dluwaf'
setup_dluwaf_symlink() {
  chmod +x "$ROOT/waf.sh" "$ROOT/test_waf.sh" 2>/dev/null || true
  if [[ ! -f /usr/local/bin/dluwaf ]] || [[ "$(readlink -f /usr/local/bin/dluwaf 2>/dev/null)" != "$ROOT/waf.sh" ]]; then
    if [[ $EUID -eq 0 ]]; then
      ln -sf "$ROOT/waf.sh" /usr/local/bin/dluwaf 2>/dev/null || true
      chmod +x /usr/local/bin/dluwaf 2>/dev/null || true
    elif sudo -n true 2>/dev/null; then
      sudo -n ln -sf "$ROOT/waf.sh" /usr/local/bin/dluwaf 2>/dev/null || true
      sudo -n chmod +x /usr/local/bin/dluwaf 2>/dev/null || true
    elif [[ -d "$HOME/.local/bin" ]]; then
      ln -sf "$ROOT/waf.sh" "$HOME/.local/bin/dluwaf" 2>/dev/null || true
    fi
  fi
}
setup_dluwaf_symlink

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

# Tự động kiểm tra và khởi động Docker daemon nếu đang bị tắt
ensure_docker_daemon() {
  if ! need_cmd docker; then
    return 1
  fi
  if ! docker info >/dev/null 2>&1; then
    echo -e "${YELLOW}▶ Dịch vụ Docker daemon chưa chạy. Đang tự động bật Docker service...${NC}"
    if [[ $EUID -eq 0 ]]; then
      systemctl start docker 2>/dev/null || service docker start 2>/dev/null || true
    elif sudo -n true 2>/dev/null; then
      sudo -n systemctl start docker 2>/dev/null || sudo -n service docker start 2>/dev/null || true
    fi
    sleep 2
    if ! docker info >/dev/null 2>&1; then
      echo -e "${RED}⚠️  Không thể kết nối Docker daemon (/var/run/docker.sock). Vui lòng chạy: sudo systemctl start docker${NC}"
      return 1
    fi
    echo -e "${GREEN}✓ Dịch vụ Docker daemon đã được kích hoạt thành công!${NC}"
  fi
  return 0
}

# Tự động phát hiện và giải phóng xung đột cổng 80/443 (do Apache/Nginx cài sẵn trên máy ảo)
check_port_conflicts() {
  local p80_proc=""
  if command -v ss >/dev/null 2>&1; then
    p80_proc=$(ss -tlpn 2>/dev/null | grep -E ':(80|443) ' | grep -v 'docker-proxy' | awk '{print $NF}' | tr -d '"' | head -n 1 || true)
  elif command -v netstat >/dev/null 2>&1; then
    p80_proc=$(netstat -tlpn 2>/dev/null | grep -E ':(80|443) ' | grep -v 'docker-proxy' | awk '{print $NF}' | head -n 1 || true)
  fi

  if [[ -n "$p80_proc" ]]; then
    echo -e "${YELLOW}⚠️  Phát hiện cổng 80/443 đang bị chiếm giữ bởi dịch vụ trên máy ảo: ${BOLD}${p80_proc}${NC}"
    echo -e "   (Nguyên nhân thường do Apache, Nginx hoặc Web Server cài sẵn trên máy ảo đang chạy)."
    echo -e "${CYAN}▶ Đang tự động tạm dừng dịch vụ xung đột để nhường cổng 80 cho WAF (HAProxy)...${NC}"
    systemctl stop apache2 2>/dev/null || service apache2 stop 2>/dev/null || true
    systemctl stop nginx 2>/dev/null || service nginx stop 2>/dev/null || true
    systemctl stop httpd 2>/dev/null || service httpd stop 2>/dev/null || true
    if command -v fuser >/dev/null 2>&1; then
      fuser -k 80/tcp 2>/dev/null || true
      fuser -k 443/tcp 2>/dev/null || true
    fi
    sleep 1
    echo -e "${GREEN}✓ Đã giải phóng cổng 80/443 thành công!${NC}"
  fi
}

# Lệnh docker compose tương thích
compose() {
  ensure_docker_daemon || true
  if docker compose version >/dev/null 2>&1; then
    docker compose "$@"
  elif need_cmd docker-compose; then
    docker-compose "$@"
  else
    echo -e "${RED}❌ Lỗi: Chưa cài đặt Docker Compose.${NC}"
    check_or_install_docker
    return 1
  fi
}

# 4. Kiểm tra cấu hình phần cứng máy ảo & Đưa ra khuyến nghị
check_specs() {
  local cpu_cores ram_total_mb disk_free
  cpu_cores=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1)
  ram_total_mb=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 1024)
  disk_free=$(df -h "$ROOT" 2>/dev/null | awk 'NR==2 {print $4}' || echo "N/A")

  echo -e "  ${DIM}Cấu hình máy ảo:${NC} ${BOLD}${cpu_cores} Cores CPU${NC} · ${BOLD}${ram_total_mb} MB RAM${NC} · ${BOLD}${disk_free}${NC} Disk trống"
  if [[ "$ram_total_mb" -lt 1900 ]]; then
    echo -e "  ${YELLOW}⚠️  KHUYẾN NGHỊ:${NC} RAM máy ảo hiện tại < 2GB (${ram_total_mb}MB). Nên cấp từ 2GB - 4GB RAM để WAF chạy mượt mà nhất."
  fi
}

# 5. Tự động kiểm tra và cài đặt Docker / Docker Compose
check_or_install_docker() {
  if need_cmd docker && (docker compose version >/dev/null 2>&1 || need_cmd docker-compose); then
    echo -e "${GREEN}✓ Docker và Docker Compose đã sẵn sàng trên hệ thống.${NC}"
    return 0
  fi

  echo -e "${YELLOW}╔══════════════════════════════════════════════════════════════════╗${NC}"
  echo -e "${YELLOW}║  HỆ THỐNG CHƯA TÌM THẤY DOCKER HOẶC DOCKER COMPOSE TRÊN MÁY!     ║${NC}"
  echo -e "${YELLOW}╚══════════════════════════════════════════════════════════════════╝${NC}"
  echo -e "aaWAF cần Docker để khởi chạy các tiến trình HAProxy, Coraza SPOA và Go."
  echo
  read -r -p "Bạn có muốn hệ thống tự động cài đặt Docker chính chủ ngay bây giờ? [Y/n]: " ans
  ans="${ans:-Y}"
  if [[ "$ans" =~ ^[Yy]$ ]]; then
    echo -e "${CYAN}▶ Đang tải và cài đặt Docker Engine từ get.docker.com...${NC}"
    if need_cmd curl; then
      curl -fsSL https://get.docker.com | sh
    elif need_cmd wget; then
      wget -qO- https://get.docker.com | sh
    else
      echo -e "${RED}❌ Vui lòng cài đặt curl (sudo apt install curl) rồi thử lại.${NC}"
      return 1
    fi

    # Khởi động Docker Service
    systemctl enable --now docker 2>/dev/null || service docker start 2>/dev/null || true
    if [[ -n "${SUDO_USER:-}" ]]; then
      usermod -aG docker "$SUDO_USER" 2>/dev/null || true
    elif [[ -n "${USER:-}" ]]; then
      usermod -aG docker "$USER" 2>/dev/null || true
    fi
    echo -e "${GREEN}✓ Đã cài đặt Docker thành công!${NC}"
  else
    echo -e "${RED}Đã hủy. Vui lòng tự cài đặt Docker để sử dụng hệ thống WAF.${NC}"
    return 1
  fi
}

# 6. Nạp Image Offline nếu có file docker-images.tar
load_offline_images_if_present() {
  if [[ -f "$ROOT/docker-images.tar" ]]; then
    if ! docker image inspect haproxy:2.8-alpine >/dev/null 2>&1; then
      echo -e "${CYAN}▶ Phát hiện gói Docker Offline (docker-images.tar). Đang nạp image vào máy...${NC}"
      docker load -i "$ROOT/docker-images.tar"
      echo -e "${GREEN}✓ Nạp Image Offline hoàn tất!${NC}"
    fi
  fi
}

banner() {
  clear
  echo -e "${CYAN}"
  cat <<'EOF'
  ╔══════════════════════════════════════════════════════════════════╗
  ║            aaWAF ENTERPRISE · CLI CONTROL CENTER                 ║
  ║         Coraza SPOA WAF + HAProxy Engine + Go Orchestrator       ║
  ╚══════════════════════════════════════════════════════════════════╝
EOF
  echo -e "${NC}"
  echo -e "  ${DIM}Thư mục:${NC} ${ROOT}"
  echo -e "  ${DIM}Host IP:${NC} ${BOLD}${GREEN}${HOST_IP}${NC}  ${DIM}(Lệnh nhanh: ${BOLD}dluwaf${NC}${DIM})${NC}"
  check_specs
  echo
}

press_enter() {
  echo
  read -r -p "Nhấn Enter để quay lại menu..." _
}

build_frontend() {
  if [[ -d "$ROOT/frontend/dist" ]] && [[ -f "$ROOT/frontend/dist/index.html" ]]; then
    echo -e "${GREEN}✓ Bản phân phối giao diện React đã có sẵn (frontend/dist).${NC}"
    return 0
  fi
  echo -e "${CYAN}▶ Tiến hành build giao diện React (Vite)...${NC}"
  if need_cmd node && [[ -f "$ROOT/frontend/node_modules/vite/bin/vite.js" ]]; then
    (cd "$ROOT/frontend" && node node_modules/vite/bin/vite.js build)
  elif need_cmd npm; then
    (cd "$ROOT/frontend" && npm install && npm run build)
  else
    echo -e "${YELLOW}Dùng container Node để build Vite...${NC}"
    docker run --rm -v "$ROOT/frontend:/app" -w /app node:20-alpine sh -c "npm install && npm run build"
  fi
  echo -e "${GREEN}✓ Build Frontend hoàn tất.${NC}"
}

start_stack() {
  echo -e "${CYAN}▶ Khởi động cụm dịch vụ aaWAF Enterprise...${NC}"
  check_or_install_docker
  ensure_docker_daemon
  check_port_conflicts
  load_offline_images_if_present
  build_frontend

  compose up -d --build
  echo
  compose ps
  echo
  echo -e "${GREEN}╔══════════════════════════════════════════════════════════════════╗${NC}"
  echo -e "${GREEN}║           HỆ THỐNG aaWAF ĐÃ KHỞI ĐỘNG THÀNH CÔNG!                ║${NC}"
  echo -e "${GREEN}╚══════════════════════════════════════════════════════════════════╝${NC}"
  echo -e "  🌐 ${BOLD}Quản trị WAF Dashboard :${NC} ${CYAN}http://${HOST_IP}:8080${NC}"
  echo -e "     Tài khoản đăng nhập    : ${BOLD}admin${NC} / ${BOLD}admin123${NC}"
  echo -e "  🛡️  ${BOLD}Ứng dụng Web bảo vệ    :${NC} ${CYAN}http://${HOST_IP}/${NC}"
  echo -e "  ⚡ ${BOLD}Lệnh kiểm thử tấn công :${NC} ${YELLOW}dluwaf test${NC} (hoặc chọn menu 6)"
  echo
}

stop_stack() {
  echo -e "${YELLOW}▶ Đang dừng toàn bộ container WAF...${NC}"
  compose down
  echo -e "${GREEN}✓ Đã dừng toàn bộ dịch vụ an toàn.${NC}"
}

restart_stack() {
  echo -e "${CYAN}▶ Đang khởi động lại hệ thống...${NC}"
  compose restart
  echo
  compose ps
  echo -e "${GREEN}✓ Đã khởi động lại xong.${NC}"
}

show_status() {
  ensure_docker_daemon || true
  echo -e "${CYAN}▶ TRẠNG THÁI TIẾN TRÌNH DOCKER:${NC}"
  if ! docker info >/dev/null 2>&1; then
    echo -e "  ${RED}✗ Dịch vụ Docker daemon chưa chạy.${NC}"
    echo -e "  ${YELLOW}👉 Hãy chạy: sudo systemctl start docker rồi chọn menu [2] để khởi động.${NC}"
    return 0
  fi
  compose ps
  echo
  echo -e "${CYAN}▶ KIỂM TRA ĐỘ SẴN SÀNG (HEALTH CHECK):${NC}"
  if curl -sf "http://127.0.0.1:8080/api/stats?range=today" >/dev/null 2>&1; then
    echo -e "  ${GREEN}✓ Backend Go API     : Sẵn sàng (Port 8080 - HTTP 200)${NC}"
  else
    echo -e "  ${YELLOW}⚠ Backend Go API     : Chưa khởi chạy.${NC}"
    echo -e "    ${DIM}👉 Chọn menu [2] Khởi động hệ thống WAF để bật các dịch vụ.${NC}"
  fi

  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1/" || echo "000")"
  if [[ "$code" == "200" || "$code" == "301" || "$code" == "302" ]]; then
    echo -e "  ${GREEN}✓ HAProxy Gate & WAF : Đang hoạt động (Port 80 - HTTP ${code})${NC}"
  else
    echo -e "  ${YELLOW}⚠ HAProxy Gate & WAF : Chưa khởi chạy.${NC}"
  fi
}

show_logs() {
  echo
  echo -e "  ${BOLD}1)${NC} Backend API (Go Engine & Log Watcher)"
  echo -e "  ${BOLD}2)${NC} Coraza SPOA WAF Daemon"
  echo -e "  ${BOLD}3)${NC} HAProxy Reverse Proxy"
  echo -e "  ${BOLD}4)${NC} Tất cả dịch vụ (Realtime)"
  echo -e "  ${BOLD}0)${NC} Quay lại"
  echo
  read -r -p "  Chọn kênh log [0-4]: " choice
  case "$choice" in
    1) compose logs -f --tail=100 backend ;;
    2) compose logs -f --tail=100 coraza-spoa ;;
    3) compose logs -f --tail=100 haproxy ;;
    4) compose logs -f --tail=50 ;;
    *) return 0 ;;
  esac
}

run_tests() {
  chmod +x "$ROOT/test_waf.sh" 2>/dev/null || true
  echo -e "${CYAN}▶ Đang chạy kiểm thử bắn Payload thực tế vào WAF (${HOST_IP})...${NC}"
  "$ROOT/test_waf.sh" "${HOST_IP}"
}

factory_reset() {
  echo -e "${RED}╔══════════════════════════════════════════════════════════════════╗${NC}"
  echo -e "${RED}║     CẢNH BÁO: ĐƯA DỮ LIỆU VỀ TRẠNG THÁI SẠCH BAN ĐẦU             ║${NC}"
  echo -e "${RED}╚══════════════════════════════════════════════════════════════════╝${NC}"
  echo -e "Thao tác này sẽ xóa toàn bộ database SQLite và log tấn công cũ,"
  echo -e "khởi động lại một hệ thống trắng tinh 100% (Clean State) cho môi trường mới."
  echo
  read -r -p "Bạn có chắc chắn muốn tiếp tục? [y/N]: " confirm
  if [[ "$confirm" =~ ^[Yy]$ ]]; then
    echo -e "${YELLOW}▶ Đang dừng và dọn dẹp volumes dữ liệu cũ...${NC}"
    compose down -v 2>/dev/null || compose down
    rm -f "$ROOT/backend/data/"*.db* "$ROOT/backend/"*.db* 2>/dev/null || true
    echo -e "${GREEN}✓ Đã xóa sạch dữ liệu cũ.${NC}"
    echo -e "${CYAN}▶ Đang khởi động lại hệ thống với database sạch...${NC}"
    start_stack
  else
    echo -e "Đã hủy thao tác reset."
  fi
}

clean_docker_cache() {
  echo -e "${CYAN}╔══════════════════════════════════════════════════════════════════╗${NC}"
  echo -e "${CYAN}║     DỌN DẸP DOCKER BUILD CACHE & GIẢI PHÓNG Ổ CỨNG AN TOÀN       ║${NC}"
  echo -e "${CYAN}╚══════════════════════════════════════════════════════════════════╝${NC}"
  echo -e "Thao tác này chỉ xóa các Docker build cache thừa và image rác,"
  echo -e "${GREEN}KHÔNG ảnh hưởng${NC} đến dữ liệu website, database và container đang chạy."
  echo
  echo -e "${YELLOW}▶ Đang dọn dẹp BuildKit build cache...${NC}"
  docker builder prune -f 2>/dev/null || true
  echo -e "${YELLOW}▶ Đang xóa các Docker image không sử dụng...${NC}"
  docker image prune -f 2>/dev/null || true
  echo
  local disk_free
  disk_free=$(df -h "$ROOT" 2>/dev/null | awk 'NR==2 {print $4}' || echo "N/A")
  echo -e "${GREEN}✓ Đã giải phóng bộ nhớ đệm thành công! Dung lượng trống hiện tại: ${BOLD}${disk_free}${NC}"
}

show_cli_help() {
  echo "Sử dụng: dluwaf [lệnh]"
  echo ""
  echo "Các lệnh khả dụng:"
  echo "  start|up          Khởi động toàn bộ cụm WAF"
  echo "  stop|down         Dừng hệ thống"
  echo "  restart           Khởi động lại toàn bộ dịch vụ"
  echo "  status            Xem trạng thái và health check"
  echo "  logs [svc]        Xem realtime log (backend|spoa|haproxy|all)"
  echo "  test              Bắn payload kiểm thử thực tế vào WAF"
  echo "  clean             Dọn dẹp Docker build cache giải phóng ổ cứng"
  echo "  reset             Xóa sạch dữ liệu đưa về trạng thái trắng ban đầu"
  echo "  install-docker    Kiểm tra và cài đặt Docker chính chủ"
  echo "  help              Hiển thị trợ giúp này"
  echo ""
  echo "Chạy 'dluwaf' không kèm tham số để mở Menu tương tác đầy đủ."
}

# 7. Xử lý khi người dùng truyền tham số trực tiếp (Non-interactive mode)
if [[ $# -gt 0 ]]; then
  case "$1" in
    start|up) start_stack; exit 0 ;;
    stop|down) stop_stack; exit 0 ;;
    restart) restart_stack; exit 0 ;;
    status) show_status; exit 0 ;;
    test) run_tests; exit 0 ;;
    clean) clean_docker_cache; exit 0 ;;
    reset) factory_reset; exit 0 ;;
    install-docker) check_or_install_docker; exit 0 ;;
    logs)
      sub="${2:-all}"
      case "$sub" in
        backend) compose logs -f --tail=100 backend ;;
        spoa) compose logs -f --tail=100 coraza-spoa ;;
        haproxy) compose logs -f --tail=100 haproxy ;;
        *) compose logs -f --tail=50 ;;
      esac
      exit 0
      ;;
    help|-h|--help) show_cli_help; exit 0 ;;
    *) echo -e "${RED}Lệnh không hợp lệ: $1${NC}\n"; show_cli_help; exit 1 ;;
  esac
fi

# 8. Vòng lặp Menu TUI chính
while true; do
  banner
  echo -e "  ${BOLD}[1]${NC}  📊  Xem thông tin hệ thống & Trạng thái dịch vụ"
  echo -e "  ${BOLD}[2]${NC}  🚀  Khởi động toàn bộ hệ thống WAF"
  echo -e "  ${BOLD}[3]${NC}  🛑  Dừng hệ thống WAF"
  echo -e "  ${BOLD}[4]${NC}  🔄  Khởi động lại hệ thống"
  echo -e "  ${BOLD}[5]${NC}  📋  Xem Logs Realtime (HAProxy / Coraza SPOA / Backend)"
  echo -e "  ${BOLD}[6]${NC}  🛡️   Chạy kịch bản kiểm thử bảo mật (SQLi / XSS / LFI / Scanner)"
  echo -e "  ${BOLD}[7]${NC}  🧼  Dọn dẹp Cache Docker & Giải phóng ổ cứng"
  echo -e "  ${BOLD}[8]${NC}  🧹  Reset dữ liệu về trạng thái sạch ban đầu (Clean State)"
  echo -e "  ${BOLD}[9]${NC}  🐳  Kiểm tra & Cài đặt tự động Docker / Docker Compose"
  echo -e "  ${BOLD}[0]${NC}  🚪  Thoát"
  echo
  read -r -p "  Chọn thao tác [0-9]: " op
  echo
  case "$op" in
    1) show_status; press_enter ;;
    2) start_stack; press_enter ;;
    3) stop_stack; press_enter ;;
    4) restart_stack; press_enter ;;
    5) show_logs || true; press_enter ;;
    6) run_tests; press_enter ;;
    7) clean_docker_cache; press_enter ;;
    8) factory_reset; press_enter ;;
    9) check_or_install_docker; press_enter ;;
    0) echo -e "${CYAN}Tạm biệt.${NC}"; exit 0 ;;
    *) echo -e "${RED}Lựa chọn không hợp lệ.${NC}"; sleep 1 ;;
  esac
done
