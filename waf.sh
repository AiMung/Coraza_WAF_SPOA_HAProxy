#!/usr/bin/env bash
# ==============================================================================
# DLU-WAF ENTERPRISE · CLI CONTROL CENTER (dluwaf)
# Coraza SPOA WAF + HAProxy Engine + Go Management API + React SOC Dashboard
# ==============================================================================
set -euo pipefail

# 0. Thiết lập mã hóa ký tự chuẩn quốc tế UTF-8 (Đảm bảo hiển thị dấu Tiếng Việt sắc nét)
export LC_ALL=C.UTF-8 2>/dev/null || export LC_ALL=en_US.UTF-8 2>/dev/null || true
export LANG=C.UTF-8 2>/dev/null || export LANG=en_US.UTF-8 2>/dev/null || true

# 1. Tự động xác định thư mục dự án
SCRIPT_SOURCE="${BASH_SOURCE[0]}"
while [ -h "$SCRIPT_SOURCE" ]; do
  SCRIPT_DIR="$(cd -P "$(dirname "$SCRIPT_SOURCE")" && pwd)"
  SCRIPT_SOURCE="$(readlink "$SCRIPT_SOURCE")"
  [[ $SCRIPT_SOURCE != /* ]] && SCRIPT_SOURCE="$SCRIPT_DIR/$SCRIPT_SOURCE"
done
ROOT="$(cd -P "$(dirname "$SCRIPT_SOURCE")" && pwd)"
cd "$ROOT"

# Định nghĩa bảng màu ANSI Terminal
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
PURPLE='\033[0;35m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

# Cấu hình đa ngôn ngữ (Tiếng Việt 🇻🇳 / English 🇬🇧)
LANG_CONFIG_FILE="$HOME/.dluwaf_lang"
load_language() {
  if [[ -f "$LANG_CONFIG_FILE" ]]; then
    CURRENT_LANG="$(cat "$LANG_CONFIG_FILE" | tr -d ' \n\r')"
  else
    CURRENT_LANG="${WAF_LANG:-vi}"
  fi
  if [[ "$CURRENT_LANG" != "en" && "$CURRENT_LANG" != "vi" ]]; then
    CURRENT_LANG="vi"
  fi
}
save_language() {
  echo "$CURRENT_LANG" > "$LANG_CONFIG_FILE" 2>/dev/null || true
}
toggle_language() {
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    CURRENT_LANG="en"
  else
    CURRENT_LANG="vi"
  fi
  save_language
}
load_language

# 2. Tự động xác định IP Host của máy ảo
get_host_ip() {
  local ip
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
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "${YELLOW}▶ Dịch vụ Docker daemon chưa chạy. Đang tự động bật Docker service...${NC}"
    else
      echo -e "${YELLOW}▶ Docker daemon is not active. Automatically starting Docker service...${NC}"
    fi
    if [[ $EUID -eq 0 ]]; then
      systemctl start docker 2>/dev/null || service docker start 2>/dev/null || true
    elif sudo -n true 2>/dev/null; then
      sudo -n systemctl start docker 2>/dev/null || sudo -n service docker start 2>/dev/null || true
    fi
    sleep 2
    if ! docker info >/dev/null 2>&1; then
      if [[ "$CURRENT_LANG" == "vi" ]]; then
        echo -e "${RED}⚠️  Không thể kết nối Docker daemon (/var/run/docker.sock). Vui lòng chạy: sudo systemctl start docker${NC}"
      else
        echo -e "${RED}⚠️  Unable to connect to Docker daemon (/var/run/docker.sock). Please execute: sudo systemctl start docker${NC}"
      fi
      return 1
    fi
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "${GREEN}✓ Dịch vụ Docker daemon đã được kích hoạt thành công!${NC}"
    else
      echo -e "${GREEN}✓ Docker daemon service activated successfully!${NC}"
    fi
  fi
  return 0
}

# Tự động phát hiện và giải phóng xung đột cổng 80/443
check_port_conflicts() {
  local p80_proc=""
  if command -v ss >/dev/null 2>&1; then
    p80_proc=$(ss -tlpn 2>/dev/null | grep -E ':(80|443) ' | grep -v 'docker-proxy' | awk '{print $NF}' | tr -d '"' | head -n 1 || true)
  elif command -v netstat >/dev/null 2>&1; then
    p80_proc=$(netstat -tlpn 2>/dev/null | grep -E ':(80|443) ' | grep -v 'docker-proxy' | awk '{print $NF}' | head -n 1 || true)
  fi

  if [[ -n "$p80_proc" ]]; then
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "${YELLOW}⚠️  Phát hiện cổng 80/443 đang bị chiếm giữ bởi dịch vụ: ${BOLD}${p80_proc}${NC}"
      echo -e "${CYAN}▶ Đang tự động tạm dừng dịch vụ xung đột để nhường cổng cho WAF (HAProxy)...${NC}"
    else
      echo -e "${YELLOW}⚠️  Port 80/443 conflict detected by process: ${BOLD}${p80_proc}${NC}"
      echo -e "${CYAN}▶ Automatically freeing port 80/443 for DLU-WAF Gateway...${NC}"
    fi
    systemctl stop apache2 2>/dev/null || service apache2 stop 2>/dev/null || true
    systemctl stop nginx 2>/dev/null || service nginx stop 2>/dev/null || true
    systemctl stop httpd 2>/dev/null || service httpd stop 2>/dev/null || true
    if command -v fuser >/dev/null 2>&1; then
      fuser -k 80/tcp 2>/dev/null || true
      fuser -k 443/tcp 2>/dev/null || true
    fi
  fi
}

compose() {
  ensure_docker_daemon || true
  if docker compose version >/dev/null 2>&1; then
    docker compose "$@"
  elif need_cmd docker-compose; then
    docker-compose "$@"
  else
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "${RED}❌ Lỗi: Chưa cài đặt Docker Compose.${NC}"
    else
      echo -e "${RED}❌ Error: Docker Compose is not installed.${NC}"
    fi
    check_or_install_docker
    return 1
  fi
}

check_specs() {
  local cpu_cores ram_total_mb disk_free
  cpu_cores=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1)
  ram_total_mb=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 1024)
  disk_free=$(df -h "$ROOT" 2>/dev/null | awk 'NR==2 {print $4}' || echo "N/A")

  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "  ${DIM}Cấu hình máy ảo:${NC} ${BOLD}${cpu_cores} Cores CPU${NC} · ${BOLD}${ram_total_mb} MB RAM${NC} · ${BOLD}${disk_free}${NC} Disk trống"
    if [[ "$ram_total_mb" -lt 1900 ]]; then
      echo -e "  ${YELLOW}⚠️  KHUYẾN NGHỊ:${NC} RAM máy ảo hiện tại < 2GB (${ram_total_mb}MB). Nên cấp từ 2GB - 4GB RAM để WAF chạy mượt mà nhất."
    fi
  else
    echo -e "  ${DIM}VM Hardware:${NC} ${BOLD}${cpu_cores} Cores CPU${NC} · ${BOLD}${ram_total_mb} MB RAM${NC} · ${BOLD}${disk_free}${NC} Free Disk"
    if [[ "$ram_total_mb" -lt 1900 ]]; then
      echo -e "  ${YELLOW}⚠️  ADVISORY:${NC} Current VM RAM is < 2GB (${ram_total_mb}MB). 2GB - 4GB RAM is recommended."
    fi
  fi
}

check_or_install_docker() {
  if need_cmd docker && (docker compose version >/dev/null 2>&1 || need_cmd docker-compose); then
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "${GREEN}✓ Docker và Docker Compose đã sẵn sàng trên hệ thống.${NC}"
    else
      echo -e "${GREEN}✓ Docker & Docker Compose are ready on this system.${NC}"
    fi
    return 0
  fi

  echo -e "${YELLOW}╔══════════════════════════════════════════════════════════════════╗${NC}"
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${YELLOW}║  HỆ THỐNG CHƯA TÌM THẤY DOCKER HOẶC DOCKER COMPOSE TRÊN MÁY!     ║${NC}"
    echo -e "${YELLOW}╚══════════════════════════════════════════════════════════════════╝${NC}"
    echo -e "DLU-WAF cần Docker để khởi chạy các tiến trình HAProxy, Coraza SPOA và Go."
    read -r -p "Bạn có muốn cài đặt tự động Docker Engine chính chủ ngay bây giờ? [Y/n]: " ans
  else
    echo -e "${YELLOW}║  DOCKER OR DOCKER COMPOSE WAS NOT FOUND ON THIS SYSTEM!          ║${NC}"
    echo -e "${YELLOW}╚══════════════════════════════════════════════════════════════════╝${NC}"
    echo -e "DLU-WAF requires Docker to run HAProxy Gateway, Coraza SPOA & Go Core."
    read -r -p "Would you like to automatically install official Docker Engine now? [Y/n]: " ans
  fi

  if [[ "$ans" =~ ^[Nn]$ ]]; then
    echo -e "${RED}Aborted.${NC}"
    return 1
  fi

  echo -e "${CYAN}▶ Installing Docker via get.docker.com script...${NC}"
  curl -fsSL https://get.docker.com | sh
  systemctl enable --now docker 2>/dev/null || service docker start 2>/dev/null || true
  if [[ -n "${USER:-}" ]]; then
    usermod -aG docker "$USER" 2>/dev/null || true
  fi
  echo -e "${GREEN}✓ Docker installation complete!${NC}"
}

load_offline_images_if_present() {
  if [[ -f "$ROOT/docker-images.tar" ]]; then
    if ! docker image inspect haproxy:2.8-alpine >/dev/null 2>&1; then
      echo -e "${CYAN}▶ Loading offline Docker images bundle...${NC}"
      docker load -i "$ROOT/docker-images.tar"
      echo -e "${GREEN}✓ Offline images loaded successfully!${NC}"
    fi
  fi
}

banner() {
  clear
  echo -e "${CYAN}"
  cat <<'EOF'
  ╔══════════════════════════════════════════════════════════════════╗
  ║           DLU-WAF ENTERPRISE · CLI CONTROL CENTER                ║
  ║         Coraza SPOA WAF + HAProxy Engine + Go Orchestrator       ║
  ╚══════════════════════════════════════════════════════════════════╝
EOF
  echo -e "${NC}"
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "  ${DIM}Thư mục:${NC} ${ROOT}"
    echo -e "  ${DIM}Host IP:${NC} ${BOLD}${GREEN}${HOST_IP}${NC}  ${DIM}(Lệnh nhanh: ${BOLD}dluwaf${NC}${DIM})${NC}  [🇻🇳 Tiếng Việt]"
  else
    echo -e "  ${DIM}Directory:${NC} ${ROOT}"
    echo -e "  ${DIM}Host IP  :${NC} ${BOLD}${GREEN}${HOST_IP}${NC}  ${DIM}(Fast CLI: ${BOLD}dluwaf${NC}${DIM})${NC}  [🇬🇧 English]"
  fi
  check_specs
  echo
}

press_enter() {
  echo
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    read -r -p "Nhấn Enter để quay lại menu..." _
  else
    read -r -p "Press Enter to return to menu..." _
  fi
}

build_frontend() {
  if [[ -d "$ROOT/frontend/dist" ]] && [[ -f "$ROOT/frontend/dist/index.html" ]]; then
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "${GREEN}✓ Bản phân phối giao diện React đã có sẵn (frontend/dist).${NC}"
    else
      echo -e "${GREEN}✓ React frontend production bundle is ready (frontend/dist).${NC}"
    fi
    return 0
  fi
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${CYAN}▶ Tiến hành build giao diện React (Vite)...${NC}"
  else
    echo -e "${CYAN}▶ Building React SOC Frontend bundle (Vite)...${NC}"
  fi
  if need_cmd node && [[ -f "$ROOT/frontend/node_modules/vite/bin/vite.js" ]]; then
    (cd "$ROOT/frontend" && node node_modules/vite/bin/vite.js build)
  elif need_cmd npm; then
    (cd "$ROOT/frontend" && npm install && npm run build)
  else
    docker run --rm -v "$ROOT/frontend:/app" -w /app node:20-alpine sh -c "npm install && npm run build"
  fi
  echo -e "${GREEN}✓ Frontend build complete.${NC}"
}

start_stack() {
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${CYAN}▶ Khởi động cụm dịch vụ DLU-WAF Enterprise...${NC}"
  else
    echo -e "${CYAN}▶ Starting DLU-WAF Enterprise cluster...${NC}"
  fi
  check_or_install_docker
  ensure_docker_daemon
  check_port_conflicts
  load_offline_images_if_present
  build_frontend

  # Tự động dọn dẹp container trùng tên bị kẹt từ lần chạy trước nếu có
  for c in coraza-spoa haproxy waf-backend protected-app; do
    if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -Eq "^${c}$"; then
      docker rm -f "$c" >/dev/null 2>&1 || true
    fi
  done

  compose up -d --build
  echo
  compose ps
  echo
  echo -e "${GREEN}╔══════════════════════════════════════════════════════════════════╗${NC}"
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${GREEN}║          HỆ THỐNG DLU-WAF ĐÃ KHỞI ĐỘNG THÀNH CÔNG!               ║${NC}"
    echo -e "${GREEN}╚══════════════════════════════════════════════════════════════════╝${NC}"
    echo -e "  🌐 ${BOLD}Quản trị DLU-WAF Dashboard :${NC} ${CYAN}http://${HOST_IP}:8080${NC}"
    echo -e "  🛡️  ${BOLD}Ứng dụng Web bảo vệ        :${NC} ${CYAN}http://${HOST_IP}/${NC}"
    echo -e "  ⚡ ${BOLD}Lệnh kiểm thử tấn công     :${NC} ${YELLOW}dluwaf test${NC} (hoặc chọn menu [6])"
    echo
    echo -e "  🔑 ${BOLD}THÔNG TIN ĐĂNG NHẬP ADMIN (Khởi tạo tự động):${NC}"
    sleep 1
    cmd_admin_password 2>/dev/null || echo -e "     Tài khoản: ${BOLD}admin${NC} (Chạy lệnh: ${YELLOW}dluwaf password${NC} để xem mật khẩu)"
  else
    echo -e "${GREEN}║          DLU-WAF CLUSTER HAS STARTED SUCCESSFULLY!               ║${NC}"
    echo -e "${GREEN}╚══════════════════════════════════════════════════════════════════╝${NC}"
    echo -e "  🌐 ${BOLD}DLU-WAF SOC Dashboard :${NC} ${CYAN}http://${HOST_IP}:8080${NC}"
    echo -e "  🛡️  ${BOLD}Protected Web Gateway  :${NC} ${CYAN}http://${HOST_IP}/${NC}"
    echo -e "  ⚡ ${BOLD}Attack Test Command    :${NC} ${YELLOW}dluwaf test${NC} (or select menu [6])"
    echo
    echo -e "  🔑 ${BOLD}MASTER ADMIN CREDENTIALS (Auto-Generated):${NC}"
    sleep 1
    cmd_admin_password 2>/dev/null || echo -e "     Username: ${BOLD}admin${NC} (Run: ${YELLOW}dluwaf password${NC} to view password)"
  fi
  echo
}

stop_stack() {
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${YELLOW}▶ Đang dừng toàn bộ container DLU-WAF...${NC}"
  else
    echo -e "${YELLOW}▶ Gracefully stopping all DLU-WAF containers...${NC}"
  fi
  compose down
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${GREEN}✓ Đã dừng toàn bộ dịch vụ an toàn.${NC}"
  else
    echo -e "${GREEN}✓ All services stopped safely.${NC}"
  fi
}

restart_stack() {
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${CYAN}▶ Đang khởi động lại hệ thống...${NC}"
  else
    echo -e "${CYAN}▶ Restarting all cluster services...${NC}"
  fi
  compose restart
  echo
  compose ps
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${GREEN}✓ Đã khởi động lại xong.${NC}"
  else
    echo -e "${GREEN}✓ Cluster restarted successfully.${NC}"
  fi
}

show_status() {
  ensure_docker_daemon || true
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${CYAN}▶ TRẠNG THÁI TIẾN TRÌNH DOCKER:${NC}"
  else
    echo -e "${CYAN}▶ DOCKER CONTAINERS STATUS:${NC}"
  fi
  if ! docker info >/dev/null 2>&1; then
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "  ${RED}✗ Dịch vụ Docker daemon chưa chạy.${NC}"
      echo -e "  ${YELLOW}👉 Hãy chạy: sudo systemctl start docker rồi chọn menu [2] để khởi động.${NC}"
    else
      echo -e "  ${RED}✗ Docker daemon is not active.${NC}"
      echo -e "  ${YELLOW}👉 Run: sudo systemctl start docker then select menu [2].${NC}"
    fi
    return 0
  fi
  compose ps
  echo
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${CYAN}▶ KIỂM TRA ĐỘ SẴN SÀNG (HEALTH CHECK):${NC}"
  else
    echo -e "${CYAN}▶ SERVICE HEALTH CHECK TELEMETRY:${NC}"
  fi

  local bcode
  bcode="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:8080/" || echo "000")"
  if [[ "$bcode" == "200" || "$bcode" == "304" ]]; then
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "  ${GREEN}✓ Backend Go API     : Sẵn sàng (Port 8080 - HTTP ${bcode})${NC}"
    else
      echo -e "  ${GREEN}✓ Backend Go API     : Healthy & Active (Port 8080 - HTTP ${bcode})${NC}"
    fi
  else
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "  ${YELLOW}⚠ Backend Go API     : Chưa khởi chạy.${NC}"
    else
      echo -e "  ${YELLOW}⚠ Backend Go API     : Offline / Not running.${NC}"
    fi
  fi

  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1/" || echo "000")"
  if [[ "$code" == "200" || "$code" == "301" || "$code" == "302" ]]; then
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "  ${GREEN}✓ HAProxy Gate & WAF : Đang hoạt động (Port 80 - HTTP ${code})${NC}"
    else
      echo -e "  ${GREEN}✓ HAProxy Gate & WAF : Online Wire-Speed (Port 80 - HTTP ${code})${NC}"
    fi
  else
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "  ${YELLOW}⚠ HAProxy Gate & WAF : Chưa khởi chạy.${NC}"
    else
      echo -e "  ${YELLOW}⚠ HAProxy Gate & WAF : Offline / Not running.${NC}"
    fi
  fi
}

show_logs() {
  echo
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "  ${BOLD}1)${NC} Backend API (Go Engine & Log Watcher)"
    echo -e "  ${BOLD}2)${NC} Coraza SPOA WAF Daemon"
    echo -e "  ${BOLD}3)${NC} HAProxy Reverse Proxy Gateway"
    echo -e "  ${BOLD}4)${NC} Tất cả dịch vụ (Realtime Live Stream)"
    echo -e "  ${BOLD}0)${NC} Quay lại"
    echo
    read -r -p "  Chọn kênh log [0-4]: " choice
  else
    echo -e "  ${BOLD}1)${NC} Backend API (Go Engine & Log Watcher)"
    echo -e "  ${BOLD}2)${NC} Coraza SPOA WAF Daemon"
    echo -e "  ${BOLD}3)${NC} HAProxy Reverse Proxy Gateway"
    echo -e "  ${BOLD}4)${NC} All Services (Real-time Live Stream)"
    echo -e "  ${BOLD}0)${NC} Back"
    echo
    read -r -p "  Select log stream [0-4]: " choice
  fi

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
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${CYAN}▶ Đang chạy kiểm thử bắn Payload thực tế vào WAF (${HOST_IP})...${NC}"
  else
    echo -e "${CYAN}▶ Executing live security attack suite against WAF (${HOST_IP})...${NC}"
  fi
  "$ROOT/test_waf.sh" "${HOST_IP}"
}

factory_reset() {
  echo -e "${RED}╔══════════════════════════════════════════════════════════════════╗${NC}"
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${RED}║     CẢNH BÁO: ĐƯA DỮ LIỆU VỀ TRẠNG THÁI SẠCH BAN ĐẦU             ║${NC}"
    echo -e "${RED}╚══════════════════════════════════════════════════════════════════╝${NC}"
    echo -e "Thao tác này sẽ xóa toàn bộ database SQLite và log tấn công cũ,"
    echo -e "khởi động lại một hệ thống trắng tinh 100% (Clean State) cho môi trường mới."
    echo
    read -r -p "Bạn có chắc chắn muốn tiếp tục? [y/N]: " confirm
  else
    echo -e "${RED}║     WARNING: RESTORE SYSTEM TO FACTORY CLEAN STATE               ║${NC}"
    echo -e "${RED}╚══════════════════════════════════════════════════════════════════╝${NC}"
    echo -e "This action purges all SQLite databases, audit logs, and caches,"
    echo -e "re-initializing a 100% fresh environment for demonstration."
    echo
    read -r -p "Are you sure you want to proceed? [y/N]: " confirm
  fi

  if [[ "$confirm" =~ ^[Yy]$ ]]; then
    compose down -v 2>/dev/null || compose down
    rm -f "$ROOT/backend/data/"*.db* "$ROOT/backend/"*.db* 2>/dev/null || true
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "${GREEN}✓ Đã xóa sạch dữ liệu cũ.${NC}"
      echo -e "${CYAN}▶ Đang khởi động lại hệ thống với database sạch...${NC}"
    else
      echo -e "${GREEN}✓ Old data purged successfully.${NC}"
      echo -e "${CYAN}▶ Re-starting cluster with clean database...${NC}"
    fi
    start_stack
  else
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "Đã hủy thao tác reset."
    else
      echo -e "Reset operation cancelled."
    fi
  fi
}

clean_docker_cache() {
  echo -e "${CYAN}╔══════════════════════════════════════════════════════════════════╗${NC}"
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${CYAN}║     DỌN DẸP DOCKER BUILD CACHE & GIẢI PHÓNG Ổ CỨNG AN TOÀN       ║${NC}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════════════════╝${NC}"
    echo -e "Thao tác này chỉ xóa các Docker build cache thừa và image rác,"
    echo -e "${GREEN}KHÔNG ảnh hưởng${NC} đến dữ liệu website, database và container đang chạy."
  else
    echo -e "${CYAN}║     PRUNE DOCKER BUILD CACHE & SAFELY FREE DISK SPACE            ║${NC}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════════════════╝${NC}"
    echo -e "This safely cleans unused build caches and dangling images,"
    echo -e "${GREEN}DOES NOT affect${NC} website data, SQLite database, or running containers."
  fi
  echo
  docker builder prune -f 2>/dev/null || true
  docker image prune -f 2>/dev/null || true
  echo
  local disk_free
  disk_free=$(df -h "$ROOT" 2>/dev/null | awk 'NR==2 {print $4}' || echo "N/A")
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "${GREEN}✓ Đã giải phóng bộ nhớ đệm thành công! Dung lượng trống hiện tại: ${BOLD}${disk_free}${NC}"
  else
    echo -e "${GREEN}✓ Cache pruned successfully! Available disk space: ${BOLD}${disk_free}${NC}"
  fi
}

check_backend_cli() {
  ensure_docker_daemon || true
  if ! docker ps --filter "name=waf-backend" --filter "status=running" -q | grep -q .; then
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "${YELLOW}⚠️  Container 'waf-backend' chưa chạy. Đang tự động khởi chạy backend...${NC}"
    else
      echo -e "${YELLOW}⚠️  'waf-backend' container is not running. Starting backend...${NC}"
    fi
    compose up -d backend
    sleep 3
  fi
}

cmd_admin_password() {
  check_backend_cli
  docker exec -i waf-backend /app/server -cli show-password
}

cmd_admin_reset() {
  check_backend_cli
  docker exec -i waf-backend /app/server -cli reset-password "$@"
}

cmd_admin_unlock() {
  check_backend_cli
  docker exec -i waf-backend /app/server -cli unlock "$@"
}

cmd_admin_users() {
  check_backend_cli
  docker exec -i waf-backend /app/server -cli users
}

cmd_admin_create_user() {
  check_backend_cli
  docker exec -i waf-backend /app/server -cli create-user "$@"
}

cmd_telegram() {
  check_backend_cli
  docker exec -i waf-backend /app/server -cli telegram "$@"
}

menu_admin_account() {
  while true; do
    echo
    echo -e "${CYAN}╔══════════════════════════════════════════════════════════════════╗${NC}"
    if [[ "$CURRENT_LANG" == "vi" ]]; then
      echo -e "${CYAN}║    🔑  QUẢN LÝ MẬT KHẨU & TÀI KHOẢN QUẢN TRỊ (DLU-WAF ENTERPRISE) ║${NC}"
      echo -e "${CYAN}╚══════════════════════════════════════════════════════════════════╝${NC}"
      echo -e "  ${BOLD}[1]${NC}  🔍  Xem mật khẩu khởi tạo / hiện tại của Super Admin"
      echo -e "  ${BOLD}[2]${NC}  🎲  Đặt lại (Reset) mật khẩu ngẫu nhiên an toàn (16 ký tự)"
      echo -e "  ${BOLD}[3]${NC}  ✍️   Đặt mật khẩu quản trị tự chọn (Custom Password)"
      echo -e "  ${BOLD}[4]${NC}  🔓  Mở khóa tài khoản Admin (Unlock Brute-force Lockout)"
      echo -e "  ${BOLD}[5]${NC}  👥  Xem danh sách tài khoản & Phân quyền RBAC"
      echo -e "  ${BOLD}[0]${NC}  🔙  Quay lại Menu chính"
      echo
      read -r -p "  Chọn thao tác [0-5]: " m_op
    else
      echo -e "${CYAN}║    🔑  ADMIN PASSWORD & ACCOUNT MANAGEMENT (DLU-WAF ENTERPRISE)   ║${NC}"
      echo -e "${CYAN}╚══════════════════════════════════════════════════════════════════╝${NC}"
      echo -e "  ${BOLD}[1]${NC}  🔍  Show Super Admin initial/current password"
      echo -e "  ${BOLD}[2]${NC}  🎲  Reset to a new cryptographically secure random password (16 chars)"
      echo -e "  ${BOLD}[3]${NC}  ✍️   Set a custom admin password"
      echo -e "  ${BOLD}[4]${NC}  🔓  Unlock admin account (Release Brute-force lockout)"
      echo -e "  ${BOLD}[5]${NC}  👥  List all system users & RBAC roles"
      echo -e "  ${BOLD}[0]${NC}  🔙  Back to Main Menu"
      echo
      read -r -p "  Select option [0-5]: " m_op
    fi

    echo
    case "$m_op" in
      1) cmd_admin_password; press_enter ;;
      2) cmd_admin_reset admin; press_enter ;;
      3)
        if [[ "$CURRENT_LANG" == "vi" ]]; then
          read -r -s -p "  Nhập mật khẩu mới (tối thiểu 8 ký tự): " new_pwd
          echo
        else
          read -r -s -p "  Enter new password (min 8 chars): " new_pwd
          echo
        fi
        if [[ -n "$new_pwd" ]]; then
          cmd_admin_reset admin "$new_pwd"
        else
          echo -e "${RED}Mật khẩu không được để trống!${NC}"
        fi
        press_enter
        ;;
      4) cmd_admin_unlock admin; press_enter ;;
      5) cmd_admin_users; press_enter ;;
      0) return 0 ;;
      *) echo -e "${RED}Lựa chọn không hợp lệ.${NC}"; sleep 1 ;;
    esac
  done
}

show_cli_help() {
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo "Sử dụng: dluwaf [lệnh]"
    echo ""
    echo "Các lệnh khả dụng:"
    echo "  start|up          Khởi động toàn bộ cụm DLU-WAF"
    echo "  stop|down         Dừng hệ thống"
    echo "  restart           Khởi động lại toàn bộ dịch vụ"
    echo "  status            Xem trạng thái và health check"
    echo "  password|pass     Xem mật khẩu khởi tạo của Super Admin"
    echo "  reset-password    Đặt lại mật khẩu Admin (tự sinh ngẫu nhiên nếu không truyền pass)"
    echo "  unlock [user]     Mở khóa tài khoản khi bị dính brute-force lockout"
    echo "  users             Xem danh sách tài khoản quản trị (RBAC)"
    echo "  create-user       Tạo nhanh tài khoản quản trị mới từ CLI"
    echo "  logs [svc]        Xem realtime log (backend|spoa|haproxy|all)"
    echo "  test              Bắn payload kiểm thử thực tế vào WAF"
    echo "  clean             Dọn dẹp Docker build cache giải phóng ổ cứng"
    echo "  reset             Xóa sạch dữ liệu đưa về trạng thái trắng ban đầu"
    echo "  lang [vi|en]      Thay đổi ngôn ngữ hiển thị CLI"
    echo "  install-docker    Kiểm tra và cài đặt Docker chính chủ"
    echo "  help              Hiển thị trợ giúp này"
    echo ""
    echo "Chạy 'dluwaf' không kèm tham số để mở Menu tương tác đầy đủ."
  else
    echo "Usage: dluwaf [command]"
    echo ""
    echo "Available commands:"
    echo "  start|up          Start all DLU-WAF cluster services"
    echo "  stop|down         Gracefully stop the cluster"
    echo "  restart           Restart all services"
    echo "  status            Check system status and health telemetry"
    echo "  password|pass     View Super Admin initial password"
    echo "  reset-password    Reset Admin password (generates secure random password if empty)"
    echo "  unlock [user]     Unlock admin account from brute-force lockout"
    echo "  users             List all management users & RBAC roles"
    echo "  create-user       Provision a new admin account via CLI"
    echo "  logs [svc]        Stream real-time logs (backend|spoa|haproxy|all)"
    echo "  test              Execute live penetration test attack suite"
    echo "  clean             Prune Docker build cache and free disk space"
    echo "  reset             Factory reset database to clean state"
    echo "  lang [vi|en]      Switch CLI display language"
    echo "  install-docker    Check and install official Docker Engine"
    echo "  help              Display this help menu"
    echo ""
    echo "Run 'dluwaf' without arguments to launch the Interactive TUI Menu."
  fi
}

# 7. Xử lý khi người dùng truyền tham số trực tiếp (Non-interactive CLI mode)
if [[ $# -gt 0 ]]; then
  case "$1" in
    start|up) start_stack; exit 0 ;;
    stop|down) stop_stack; exit 0 ;;
    restart) restart_stack; exit 0 ;;
    status) show_status; exit 0 ;;
    password|pass|admin-pass) cmd_admin_password; exit 0 ;;
    reset-password|reset-admin|change-password) shift; cmd_admin_reset "$@"; exit 0 ;;
    unlock|unlock-admin) shift; cmd_admin_unlock "$@"; exit 0 ;;
    users|list-users) cmd_admin_users; exit 0 ;;
    create-user|add-user) shift; cmd_admin_create_user "$@"; exit 0 ;;
    telegram|tg|bot) shift; cmd_telegram "$@"; exit 0 ;;
    test) run_tests; exit 0 ;;
    clean) clean_docker_cache; exit 0 ;;
    reset) factory_reset; exit 0 ;;
    install-docker) check_or_install_docker; exit 0 ;;
    lang)
      target="${2:-toggle}"
      if [[ "$target" == "en" ]]; then
        CURRENT_LANG="en"; save_language
      elif [[ "$target" == "vi" ]]; then
        CURRENT_LANG="vi"; save_language
      else
        toggle_language
      fi
      echo "Language set to: $CURRENT_LANG"
      exit 0
      ;;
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
    *) echo -e "${RED}Invalid command / Lệnh không hợp lệ: $1${NC}\n"; show_cli_help; exit 1 ;;
  esac
fi

# 8. Vòng lặp Menu TUI chính
while true; do
  banner
  if [[ "$CURRENT_LANG" == "vi" ]]; then
    echo -e "  ${BOLD}[1]${NC}  📊  Xem thông tin hệ thống & Trạng thái dịch vụ"
    echo -e "  ${BOLD}[2]${NC}  🚀  Khởi động toàn bộ hệ thống DLU-WAF"
    echo -e "  ${BOLD}[3]${NC}  🛑  Dừng hệ thống DLU-WAF"
    echo -e "  ${BOLD}[4]${NC}  🔄  Khởi động lại hệ thống"
    echo -e "  ${BOLD}[P]${NC}  🔑  Quản lý Mật khẩu & Tài khoản Admin (Xem / Reset / Mở khóa)"
    echo -e "  ${BOLD}[5]${NC}  📋  Xem Logs Realtime (HAProxy / Coraza SPOA / Backend)"
    echo -e "  ${BOLD}[6]${NC}  🛡️   Chạy kịch bản kiểm thử bảo mật (SQLi / XSS / LFI / Scanner)"
    echo -e "  ${BOLD}[7]${NC}  🧼  Dọn dẹp Cache Docker & Giải phóng ổ cứng"
    echo -e "  ${BOLD}[8]${NC}  🧹  Reset dữ liệu về trạng thái sạch ban đầu (Clean State)"
    echo -e "  ${BOLD}[9]${NC}  🐳  Kiểm tra & Cài đặt tự động Docker / Docker Compose"
    echo -e "  ${BOLD}[L]${NC}  🌐  Chuyển sang Tiếng Anh (Switch to English 🇬🇧)"
    echo -e "  ${BOLD}[0]${NC}  🚪  Thoát"
    echo
    read -r -p "  Chọn thao tác [0-9, P, L]: " op
  else
    echo -e "  ${BOLD}[1]${NC}  📊  System Information & Health Status"
    echo -e "  ${BOLD}[2]${NC}  🚀  Start All DLU-WAF Services"
    echo -e "  ${BOLD}[3]${NC}  🛑  Stop DLU-WAF Cluster"
    echo -e "  ${BOLD}[4]${NC}  🔄  Restart Entire System"
    echo -e "  ${BOLD}[P]${NC}  🔑  Admin Password & Account Center (View / Reset / Unlock)"
    echo -e "  ${BOLD}[5]${NC}  📋  View Real-time Logs (HAProxy / Coraza SPOA / Backend)"
    echo -e "  ${BOLD}[6]${NC}  🛡️   Run Security Penetration Test (SQLi / XSS / LFI / Scanner)"
    echo -e "  ${BOLD}[7]${NC}  🧼  Prune Docker Build Cache & Free Disk Space"
    echo -e "  ${BOLD}[8]${NC}  🧹  Factory Reset to Clean State (Purge DB & Logs)"
    echo -e "  ${BOLD}[9]${NC}  🐳  Check & Auto-Install Docker / Docker Compose"
    echo -e "  ${BOLD}[L]${NC}  🌐  Chuyển sang Tiếng Việt (Switch to Vietnamese 🇻🇳)"
    echo -e "  ${BOLD}[0]${NC}  🚪  Exit"
    echo
    read -r -p "  Select action [0-9, P, L]: " op
  fi

  echo
  case "$op" in
    1) show_status; press_enter ;;
    2) start_stack; press_enter ;;
    3) stop_stack; press_enter ;;
    4) restart_stack; press_enter ;;
    [Pp]) menu_admin_account ;;
    5) show_logs || true; press_enter ;;
    6) run_tests; press_enter ;;
    7) clean_docker_cache; press_enter ;;
    8) factory_reset; press_enter ;;
    9) check_or_install_docker; press_enter ;;
    [Ll]) toggle_language ;;
    0) 
      if [[ "$CURRENT_LANG" == "vi" ]]; then
        echo -e "${CYAN}Tạm biệt.${NC}"; 
      else
        echo -e "${CYAN}Goodbye.${NC}"; 
      fi
      exit 0 
      ;;
    *) 
      if [[ "$CURRENT_LANG" == "vi" ]]; then
        echo -e "${RED}Lựa chọn không hợp lệ.${NC}"; 
      else
        echo -e "${RED}Invalid selection.${NC}"; 
      fi
      sleep 1 
      ;;
  esac
done
