(function () {
  // 1. Resolve live host links cleanly (works on localhost, LAN VM IP, or file://)
  const host = window.location.hostname || '192.168.246.100';
  const proto = window.location.protocol.startsWith('http') ? window.location.protocol : 'http:';
  const dashboardUrl = proto + '//' + host + ':8080';
  const demoLabUrl = proto + '//' + host + '/';

  document.querySelectorAll('[data-link="dashboard"]').forEach((el) => {
    el.href = dashboardUrl;
  });
  document.querySelectorAll('[data-link="demolab"]').forEach((el) => {
    el.href = demoLabUrl;
  });

  // 2. Interactive Architecture Pipeline Nodes
  const nodeDetails = {
    client: {
      title: '1. Client / Attacker Traffic Entry',
      body: 'Mọi lưu lượng HTTP/HTTPS (:80, :443) đi qua tầng biên trước khi chạm vào máy chủ Web gốc (Origin Server). Hỗ trợ giữ nguyên IP thật qua X-Forwarded-For, X-Real-IP, CF-Connecting-IP.'
    },
    haproxy: {
      title: '2. Tầng 1: HAProxy 2.8 Fast-Path & Rate Limiting',
      body: 'Thực thi chặn IP Blacklist/Whitelist, Geo-Fencing theo quốc gia, chặn Vulnerability Scanner (sqlmap, nikto) và chống HTTP Flood L7 bằng Stick-Table ở tốc độ wire-speed (< 0.5ms) trước khi gửi qua SPOE.'
    },
    spoa: {
      title: '3. Tầng 2: Pluggable SPOA Deep Inspection (Coraza / ModSecurity)',
      body: 'HAProxy đóng gói HTTP request thành khung nhị phân SPOP v2.0 (TCP :9000) gửi bất đồng bộ tới Coraza SPOA (OWASP CRS v4 + Virtual Patching). Hỗ trợ Fail-Open nếu engine bảo trì và thay nóng qua Module Hub.'
    },
    control: {
      title: '4. Go Management API, AI Anomaly & Real-time Telemetry',
      body: 'Thu thập Coraza Audit Log + HAProxy Syslog UDP (:5140), làm giàu tọa độ GeoLite2-City offline, chấm điểm bất thường AI & TLS JA3, lưu SQLite WAL, đẩy WebSocket thời gian thực, Telegram Bot & SIEM.'
    }
  };

  const pipeNodes = document.querySelectorAll('.pipe-node');
  const detailBox = document.getElementById('pipeDetailBox');
  pipeNodes.forEach((btn) => {
    btn.addEventListener('click', () => {
      pipeNodes.forEach((n) => n.classList.remove('active'));
      btn.classList.add('active');
      const info = nodeDetails[btn.dataset.node];
      if (info && detailBox) {
        detailBox.innerHTML = `<strong style="color:#38bdf8;display:block;margin-bottom:4px;">${info.title}</strong><span>${info.body}</span>`;
      }
    });
  });

  // 3. Documentation Portal Tabs
  const tabBtns = document.querySelectorAll('.doc-tab-btn');
  const panes = document.querySelectorAll('.doc-pane');
  tabBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.tab;
      tabBtns.forEach((b) => b.classList.remove('active'));
      panes.forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      const pane = document.getElementById('tab-' + target);
      if (pane) pane.classList.add('active');
    });
  });

  // Deep-link to specific doc tab from Hero / Nav buttons
  document.querySelectorAll('[data-open-tab]').forEach((el) => {
    el.addEventListener('click', () => {
      const tab = el.dataset.openTab;
      const targetBtn = document.querySelector(`.doc-tab-btn[data-tab="${tab}"]`);
      if (targetBtn) targetBtn.click();
    });
  });

  // 4. Copy Code to Clipboard + Toast
  const toast = document.getElementById('toast');
  function showToast(msg) {
    if (!toast) return;
    toast.textContent = msg;
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), 2600);
  }

  document.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const pre = btn.closest('.code-wrap')?.querySelector('pre');
      if (!pre) return;
      try {
        await navigator.clipboard.writeText(pre.textContent.trim());
        showToast('✓ Đã sao chép câu lệnh vào Clipboard!');
      } catch {
        showToast('Không thể truy cập Clipboard trình duyệt.');
      }
    });
  });
})();
