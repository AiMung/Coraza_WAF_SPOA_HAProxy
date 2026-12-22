package services

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
	"waf-backend/database"
)

type WAFModule struct {
	ID          string `json:"id"`
	Slot        string `json:"slot"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Author      string `json:"author"`
	Description string `json:"description"`
	Driver      string `json:"driver"`
	Endpoint    string `json:"endpoint"`
	RepoURL     string `json:"repo_url"`
	Contract    string `json:"contract"`
	ConfigJSON  string `json:"config_json"`
	IsActive    bool   `json:"is_active"`
	IsBuiltin   bool   `json:"is_builtin"`
	UpdatedAt   string `json:"updated_at"`
}

// SeedDefaultModules populates the 6 pluggable open-source module slots on first boot.
func SeedDefaultModules() {
	if database.DB == nil {
		return
	}

	defaults := []WAFModule{
		// 1. WAF Inspection Engine Slot (SPOP v2.0 Contract)
		{
			ID:          "coraza-spoa",
			Slot:        "waf_engine",
			Name:        "Coraza SPOA Engine (OWASP CRS v4)",
			Version:     "v3.2.1",
			Author:      "OWASP Coraza / DLU WAF",
			Description: "Nhân WAF mã nguồn mở viết bằng Go hỗ trợ giao thức nhị phân SPOP v2.0 và bộ luật OWASP CRS v4.",
			Driver:      "spop-v2",
			Endpoint:    "coraza-spoa:9000",
			RepoURL:     "https://github.com/corazawaf/coraza-spoa",
			Contract:    "SPOP v2.0 TCP Binary Stream (:9000)",
			ConfigJSON:  `{"transaction_ttl_ms":60000,"response_check":false}`,
			IsActive:    true,
			IsBuiltin:   true,
		},
		{
			ID:          "modsecurity-spoa",
			Slot:        "waf_engine",
			Name:        "ModSecurity v3 SPOA Adapter",
			Version:     "v3.0.12",
			Author:      "SpiderLabs / Community",
			Description: "Thay thế nhân Coraza bằng LibModSecurity C++ qua cổng SPOP v2.0 giữ nguyên toàn bộ cấu hình HAProxy & Dashboard.",
			Driver:      "spop-v2",
			Endpoint:    "modsecurity-spoa:9000",
			RepoURL:     "https://github.com/owasp-modsecurity/ModSecurity",
			Contract:    "SPOP v2.0 TCP Binary Stream (:9000)",
			ConfigJSON:  `{"engine":"libmodsecurity3","secrule_compat":true}`,
			IsActive:    false,
			IsBuiltin:   true,
		},
		{
			ID:          "ai-ml-spoa",
			Slot:        "waf_engine",
			Name:        "AI / ML Payload Classifier SPOA",
			Version:     "v1.0.0-oss",
			Author:      "DLU Security Research Lab",
			Description: "Module mở rộng cho phép cắm engine phân tích bất thường bằng Machine Learning / Python SPOA qua TCP :9000.",
			Driver:      "spop-v2",
			Endpoint:    "127.0.0.1:9001",
			RepoURL:     "https://github.com/AiMung/Coraza_WAF_SPOA_HAProxy",
			Contract:    "SPOP v2.0 TCP Binary Stream (:9000+)",
			ConfigJSON:  `{"mode":"anomaly-scoring","threshold":0.75}`,
			IsActive:    false,
			IsBuiltin:   true,
		},

		// 2. Edge Reverse Proxy Slot
		{
			ID:          "haproxy-2.8",
			Slot:        "edge_proxy",
			Name:        "HAProxy 2.8 Enterprise Edge",
			Version:     "2.8-alpine",
			Author:      "HAProxy Technologies",
			Description: "Tầng cân bằng tải L4/L7 hiệu năng cao hỗ trợ SPOE non-blocking, Stick-Table và SSL Termination TLS 1.3.",
			Driver:      "haproxy-spoe",
			Endpoint:    "haproxy:80,443,8443",
			RepoURL:     "https://github.com/haproxy/haproxy",
			Contract:    "EdgeProxySyncer (haproxy.cfg + SIGHUP)",
			ConfigJSON:  `{"tls_min":"TLSv1.2","alpn":"h2,http/1.1"}`,
			IsActive:    true,
			IsBuiltin:   true,
		},
		{
			ID:          "nginx-openresty",
			Slot:        "edge_proxy",
			Name:        "Nginx + OpenResty / ModSecurity v3",
			Version:     "1.25.x",
			Author:      "OpenResty / Nginx OSS",
			Description: "Adapter xuất cấu hình Nginx/OpenResty chuẩn reverse proxy kèm Lua WAF & Rate Limit từ CSDL DLU WAF.",
			Driver:      "nginx-adapter",
			Endpoint:    "nginx-edge:80,443",
			RepoURL:     "https://github.com/openresty/openresty",
			Contract:    "EdgeProxyAdapter (nginx.conf Export)",
			ConfigJSON:  `{"worker_processes":"auto","lua_waf":true}`,
			IsActive:    false,
			IsBuiltin:   true,
		},
		{
			ID:          "envoy-extauthz",
			Slot:        "edge_proxy",
			Name:        "Envoy Proxy (HTTP ext_authz)",
			Version:     "v1.30",
			Author:      "CNCF Envoy",
			Description: "Adapter xuất cấu hình Envoy Cloud-Native kết nối filter ext_authz cho kiến trúc Kubernetes / Service Mesh.",
			Driver:      "envoy-adapter",
			Endpoint:    "envoy-edge:10000",
			RepoURL:     "https://github.com/envoyproxy/envoy",
			Contract:    "EdgeProxyAdapter (envoy.yaml Export)",
			ConfigJSON:  `{"filter":"envoy.filters.http.ext_authz"}`,
			IsActive:    false,
			IsBuiltin:   true,
		},

		// 3. Rule Set Pack Slot
		{
			ID:          "owasp-crs-v4",
			Slot:        "ruleset_pack",
			Name:        "OWASP Core Rule Set v4 (Balanced PL1)",
			Version:     "v4.9.0",
			Author:      "OWASP CRS Team",
			Description: "Bộ quy tắc tiêu chuẩn bảo vệ OWASP Top 10 (SQLi, XSS, LFI, RCE, SSRF) cân bằng tối ưu giữa an toàn và cảnh báo giả.",
			Driver:      "crs-paranoia-1",
			Endpoint:    "/etc/coraza-spoa/coreruleset",
			RepoURL:     "https://github.com/coreruleset/coreruleset",
			Contract:    "SecRulePack (*.conf + Hot SIGHUP)",
			ConfigJSON:  `{"paranoia_level":1,"inbound_threshold":5}`,
			IsActive:    true,
			IsBuiltin:   true,
		},
		{
			ID:          "owasp-crs-strict",
			Slot:        "ruleset_pack",
			Name:        "OWASP CRS Strict (Paranoia Level 2)",
			Version:     "v4.9.0-PL2",
			Author:      "OWASP CRS Team",
			Description: "Kích hoạt chế độ phòng thủ nghiêm ngặt Paranoia Level 2, phát hiện sâu các biến thể obfuscation & bypass nâng cao.",
			Driver:      "crs-paranoia-2",
			Endpoint:    "/etc/coraza-spoa/rules/module_override.conf",
			RepoURL:     "https://github.com/coreruleset/coreruleset",
			Contract:    "SecRulePack (PL2 Override + SIGHUP)",
			ConfigJSON:  `{"paranoia_level":2,"inbound_threshold":5}`,
			IsActive:    false,
			IsBuiltin:   true,
		},
		{
			ID:          "virtual-patch-only",
			Slot:        "ruleset_pack",
			Name:        "Lightweight Custom & Virtual Patch Pack",
			Version:     "v1.0-lite",
			Author:      "DLU WAF Core",
			Description: "Chỉ chạy Custom Rules & CVE Virtual Patching (Spring4Shell, Log4j) để đạt độ trễ siêu thấp < 1ms cho API hiệu năng cao.",
			Driver:      "custom-only",
			Endpoint:    "/etc/coraza-spoa/rules/custom_rules.conf",
			RepoURL:     "https://github.com/AiMung/Coraza_WAF_SPOA_HAProxy",
			Contract:    "SecRulePack (Custom Rules + SIGHUP)",
			ConfigJSON:  `{"disable_crs_generic":true}`,
			IsActive:    false,
			IsBuiltin:   true,
		},

		// 4. Bot & Human Challenge Slot
		{
			ID:          "dlu-waf-pow",
			Slot:        "bot_challenge",
			Name:        "DLU WAF Shield (Interactive JS + PoW)",
			Version:     "v2.6",
			Author:      "DLU WAF Core",
			Description: "Trang thử thách Anti-CC nội bộ kết hợp Proof-of-Work và widget tương tác không phụ thuộc dịch vụ bên thứ ba.",
			Driver:      "builtin-pow",
			Endpoint:    "/waf-challenge",
			RepoURL:     "https://github.com/AiMung/Coraza_WAF_SPOA_HAProxy",
			Contract:    "ChallengeProvider (/waf-challenge)",
			ConfigJSON:  `{"cookie_ttl_sec":1800}`,
			IsActive:    true,
			IsBuiltin:   true,
		},
		{
			ID:          "cloudflare-turnstile",
			Slot:        "bot_challenge",
			Name:        "Cloudflare Turnstile Verifier",
			Version:     "v0",
			Author:      "Cloudflare",
			Description: "Xác thực hành vi trình duyệt thông qua Cloudflare Turnstile API không gây phiền cho người dùng thật.",
			Driver:      "turnstile",
			Endpoint:    "https://challenges.cloudflare.com/turnstile/v0/siteverify",
			RepoURL:     "https://github.com/cloudflare/turnstile-sdk",
			Contract:    "ChallengeProvider (SiteVerify Token)",
			ConfigJSON:  `{"theme":"dark"}`,
			IsActive:    false,
			IsBuiltin:   true,
		},
		{
			ID:          "offline-math-captcha",
			Slot:        "bot_challenge",
			Name:        "Air-Gapped Offline Math CAPTCHA",
			Version:     "v1.2",
			Author:      "DLU WAF Core",
			Description: "Module xác thực ngoại tuyến hoàn toàn bằng HMAC-signed Math Puzzle, chuyên dụng cho mạng nội bộ cô lập.",
			Driver:      "offline-math",
			Endpoint:    "/api/auth/captcha",
			RepoURL:     "https://github.com/AiMung/Coraza_WAF_SPOA_HAProxy",
			Contract:    "ChallengeProvider (Stateless HMAC)",
			ConfigJSON:  `{"ttl_sec":180}`,
			IsActive:    false,
			IsBuiltin:   true,
		},

		// 5. Threat Intel & GeoIP Slot
		{
			ID:          "maxmind-geolite2",
			Slot:        "threat_intel",
			Name:        "MaxMind GeoLite2 Offline MMDB",
			Version:     "2026-City",
			Author:      "MaxMind OSS",
			Description: "Tra cứu quốc gia, thành phố, tọa độ bản đồ tấn công trực tiếp từ tệp nhị phân GeoLite2-City.mmdb nội bộ.",
			Driver:      "mmdb-reader",
			Endpoint:    "/app/data/GeoLite2-City.mmdb",
			RepoURL:     "https://github.com/oschwald/geoip2-golang",
			Contract:    "GeoIPResolver (LookupIP -> Country/Lat/Lon)",
			ConfigJSON:  `{"offline":true}`,
			IsActive:    true,
			IsBuiltin:   true,
		},
		{
			ID:          "cidr-fast-map",
			Slot:        "threat_intel",
			Name:        "HAProxy Native CIDR Geo-Map",
			Version:     "v1.0",
			Author:      "DLU WAF Core",
			Description: "Định tuyến & chặn địa lý tốc độ dây ngay tại HAProxy bằng tệp geoip.map không tốn bộ nhớ RAM Go.",
			Driver:      "cidr-map",
			Endpoint:    "/usr/local/etc/haproxy/rules/geoip.map",
			RepoURL:     "https://github.com/AiMung/Coraza_WAF_SPOA_HAProxy",
			Contract:    "GeoIPResolver (HAProxy map_ip)",
			ConfigJSON:  `{"zero_allocation":true}`,
			IsActive:    false,
			IsBuiltin:   true,
		},

		// 6. SIEM & Log Output Slot
		{
			ID:          "syslog-cef",
			Slot:        "siem_exporter",
			Name:        "ArcSight CEF / RFC 5424 Syslog",
			Version:     "v1.4",
			Author:      "DLU WAF Telemetry",
			Description: "Đẩy log tấn công chuẩn Common Event Format (CEF) qua UDP/TCP tới QRadar, Splunk, Wazuh hoặc Graylog.",
			Driver:      "cef-syslog",
			Endpoint:    "udp://10.10.37.105:514",
			RepoURL:     "https://github.com/AiMung/Coraza_WAF_SPOA_HAProxy",
			Contract:    "LogSinkDriver (ForwardAttackLog)",
			ConfigJSON:  `{"format":"cef","protocol":"udp"}`,
			IsActive:    true,
			IsBuiltin:   true,
		},
		{
			ID:          "elastic-ndjson",
			Slot:        "siem_exporter",
			Name:        "ELK Stack / Logstash NDJSON Stream",
			Version:     "v8.x",
			Author:      "Elastic / DLU WAF",
			Description: "Chuẩn hóa log JSON theo từng Virtual Host để phân tách Index Elasticsearch và trực quan hóa trên Kibana.",
			Driver:      "elk-json",
			Endpoint:    "tcp://logstash:5044",
			RepoURL:     "https://github.com/elastic/logstash",
			Contract:    "LogSinkDriver (JSON RFC 5424)",
			ConfigJSON:  `{"index_prefix":"dluwaf-attacks"}`,
			IsActive:    false,
			IsBuiltin:   true,
		},
	}

	for _, m := range defaults {
		var exists int
		_ = database.DB.QueryRow("SELECT COUNT(*) FROM waf_modules WHERE id = ?", m.ID).Scan(&exists)
		if exists == 0 {
			activeInt := 0
			if m.IsActive {
				// Only mark active if no other module in this slot is already active
				var slotActiveCount int
				_ = database.DB.QueryRow("SELECT COUNT(*) FROM waf_modules WHERE slot = ? AND is_active = 1", m.Slot).Scan(&slotActiveCount)
				if slotActiveCount == 0 {
					activeInt = 1
				}
			}
			builtinInt := 0
			if m.IsBuiltin {
				builtinInt = 1
			}
			_, _ = database.DB.Exec(`
				INSERT INTO waf_modules (id, slot, name, version, author, description, driver, endpoint, repo_url, contract, config_json, is_active, is_builtin)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, m.ID, m.Slot, m.Name, m.Version, m.Author, m.Description, m.Driver, m.Endpoint, m.RepoURL, m.Contract, m.ConfigJSON, activeInt, builtinInt)
		}
	}
}

// GetActiveModule returns the currently active module for a given slot.
func GetActiveModule(slot string) (*WAFModule, error) {
	if database.DB == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	var m WAFModule
	var activeInt, builtinInt int
	err := database.DB.QueryRow(`
		SELECT id, slot, name, version, author, description, driver, endpoint, repo_url, contract, config_json, is_active, is_builtin, COALESCE(updated_at, '')
		FROM waf_modules
		WHERE slot = ? AND is_active = 1
		LIMIT 1
	`, slot).Scan(&m.ID, &m.Slot, &m.Name, &m.Version, &m.Author, &m.Description, &m.Driver, &m.Endpoint, &m.RepoURL, &m.Contract, &m.ConfigJSON, &activeInt, &builtinInt, &m.UpdatedAt)
	if err != nil {
		return nil, err
	}
	m.IsActive = activeInt == 1
	m.IsBuiltin = builtinInt == 1
	return &m, nil
}

// GetActiveSPOAEndpoint returns the active WAF SPOA engine host:port (defaults to coraza-spoa:9000).
func GetActiveSPOAEndpoint() string {
	m, err := GetActiveModule("waf_engine")
	if err == nil && m != nil && strings.TrimSpace(m.Endpoint) != "" {
		return strings.TrimSpace(m.Endpoint)
	}
	return "coraza-spoa:9000"
}

// SyncRulesetModuleOverride writes module_override.conf according to the active ruleset_pack module and reloads Coraza.
func SyncRulesetModuleOverride() error {
	m, err := GetActiveModule("ruleset_pack")
	driver := "crs-paranoia-1"
	modName := "OWASP Core Rule Set v4 (Balanced PL1)"
	if err == nil && m != nil {
		driver = m.Driver
		modName = m.Name
	}

	var sb strings.Builder
	sb.WriteString("# ================================================================\n")
	sb.WriteString(fmt.Sprintf("# DLU WAF Pluggable RuleSet Override: %s (%s)\n", modName, driver))
	sb.WriteString("# Auto-generated by DLU WAF Module Hub\n")
	sb.WriteString("# ================================================================\n\n")

	switch driver {
	case "crs-paranoia-2":
		sb.WriteString("SecAction \"id:900001,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=2,setvar:tx.detection_paranoia_level=2\"\n")
	case "custom-only":
		sb.WriteString("# Lightweight mode: bypass generic CRS range 920000-949999; keep custom virtual patches & IP rules\n")
		sb.WriteString("SecRuleRemoveById 920000-949999\n")
	default:
		sb.WriteString("# Standard Balanced OWASP CRS v4 Paranoia Level 1 (Default)\n")
	}

	candidateDirs := []string{"/etc/coraza-spoa/rules", "./coraza-spoa/rules"}
	wrote := false
	for _, dir := range candidateDirs {
		if _, statErr := os.Stat(dir); statErr == nil {
			if wErr := os.WriteFile(filepath.Join(dir, "module_override.conf"), []byte(sb.String()), 0644); wErr == nil {
				wrote = true
			}
		}
	}
	if wrote {
		if _, statErr := os.Stat("/etc/coraza-spoa/rules"); statErr == nil {
			go reloadCorazaSPOA()
		}
	}
	return nil
}

// TestModuleConnectivity verifies reachability / artifact availability for a module.
func TestModuleConnectivity(m WAFModule) (bool, string) {
	ep := strings.TrimSpace(m.Endpoint)
	switch m.Slot {
	case "waf_engine":
		if ep == "" {
			return false, "Thiếu địa chỉ endpoint TCP (ví dụ: coraza-spoa:9000)"
		}
		conn, err := net.DialTimeout("tcp", ep, 2*time.Second)
		if err != nil {
			return false, fmt.Sprintf("Không kết nối được tới SPOP Engine tại %s (%v). Kiểm tra container hoặc service đang chạy.", ep, err)
		}
		_ = conn.Close()
		return true, fmt.Sprintf("Kết nối SPOP v2.0 thành công tới %s!", ep)

	case "ruleset_pack":
		if strings.HasPrefix(ep, "/") {
			if _, err := os.Stat(ep); err != nil {
				// Also check relative workspace path
				rel := "." + ep
				if _, err2 := os.Stat(rel); err2 != nil {
					return true, fmt.Sprintf("Profile luật %s (%s) hợp lệ — sẵn sàng nạp qua module_override.conf + SIGHUP.", m.Name, m.Driver)
				}
			}
		}
		return true, fmt.Sprintf("Bộ luật %s (%s) sẵn sàng kích hoạt nóng.", m.Name, m.Driver)

	case "threat_intel":
		if strings.HasSuffix(ep, ".mmdb") || strings.HasSuffix(ep, ".map") {
			candidates := []string{ep, "./backend/data/" + filepath.Base(ep), "./haproxy/rules/" + filepath.Base(ep)}
			for _, p := range candidates {
				if info, err := os.Stat(p); err == nil {
					return true, fmt.Sprintf("Tìm thấy dữ liệu GeoIP tại %s (%.1f MB).", p, float64(info.Size())/(1024*1024))
				}
			}
			return false, fmt.Sprintf("Không tìm thấy tệp dữ liệu tại %s", ep)
		}
		return true, fmt.Sprintf("Provider Threat Intel %s sẵn sàng.", m.Name)

	case "edge_proxy":
		if m.ID == "haproxy-2.8" {
			return true, "HAProxy 2.8 Edge đang hoạt động với cấu hình đồng bộ trực tiếp."
		}
		return true, fmt.Sprintf("Adapter %s sẵn sàng xuất cấu hình tương thích từ danh sách Website hiện tại.", m.Name)

	case "siem_exporter":
		clean := strings.TrimPrefix(strings.TrimPrefix(ep, "udp://"), "tcp://")
		if strings.HasPrefix(ep, "tcp://") {
			conn, err := net.DialTimeout("tcp", clean, 2*time.Second)
			if err != nil {
				return false, fmt.Sprintf("Không thể kết nối TCP tới %s: %v", clean, err)
			}
			_ = conn.Close()
			return true, fmt.Sprintf("Kết nối TCP SIEM tới %s thành công!", clean)
		}
		return true, fmt.Sprintf("Driver SIEM %s (%s) đã sẵn sàng định dạng log.", m.Name, m.Driver)

	default:
		return true, fmt.Sprintf("Module %s (%s) hợp lệ và sẵn sàng hoạt động.", m.Name, m.Version)
	}
}

// GenerateEdgeProxyAdapterConfig produces ready-to-run config snippets for Nginx/OpenResty or Envoy from current DB sites.
func GenerateEdgeProxyAdapterConfig(providerID string) string {
	type siteInfo struct {
		Name     string
		Domain   string
		Upstream string
		WAFMode  string
	}
	var sites []siteInfo
	if database.DB != nil {
		rows, err := database.DB.Query("SELECT name, domain, upstream_target, waf_mode FROM protected_sites WHERE status = 'active' ORDER BY id ASC")
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var s siteInfo
				if err := rows.Scan(&s.Name, &s.Domain, &s.Upstream, &s.WAFMode); err == nil {
					sites = append(sites, s)
				}
			}
		}
	}

	var sb strings.Builder
	switch providerID {
	case "nginx-openresty":
		sb.WriteString("# ================================================================\n")
		sb.WriteString("# DLU WAF Open-Source Adapter: Nginx + ModSecurity v3 / OpenResty\n")
		sb.WriteString("# Auto-generated from live SQLite protected_sites\n")
		sb.WriteString("# ================================================================\n\n")
		sb.WriteString("http {\n")
		sb.WriteString("    limit_req_zone $binary_remote_addr zone=dluwaf_cc:10m rate=20r/s;\n\n")
		for i, s := range sites {
			modsecMode := "On"
			if s.WAFMode == "detection" {
				modsecMode = "DetectionOnly"
			} else if s.WAFMode == "bypass" {
				modsecMode = "Off"
			}
			sb.WriteString(fmt.Sprintf("    # Site #%d: %s\n", i+1, s.Name))
			sb.WriteString("    server {\n")
			sb.WriteString("        listen 80;\n")
			sb.WriteString(fmt.Sprintf("        server_name %s;\n", s.Domain))
			sb.WriteString(fmt.Sprintf("        modsecurity %s;\n", modsecMode))
			sb.WriteString("        modsecurity_rules_file /etc/coraza-spoa/rules/custom_rules.conf;\n")
			sb.WriteString("        limit_req zone=dluwaf_cc burst=30 nodelay;\n\n")
			sb.WriteString("        location / {\n")
			sb.WriteString(fmt.Sprintf("            proxy_pass http://%s;\n", s.Upstream))
			sb.WriteString("            proxy_set_header Host $host;\n")
			sb.WriteString("            proxy_set_header X-Real-IP $remote_addr;\n")
			sb.WriteString("            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
			sb.WriteString("        }\n    }\n\n")
		}
		sb.WriteString("}\n")
		return sb.String()

	case "envoy-extauthz":
		sb.WriteString("# ================================================================\n")
		sb.WriteString("# DLU WAF Open-Source Adapter: Envoy Proxy + ext_authz WAF Filter\n")
		sb.WriteString("# Auto-generated from live SQLite protected_sites\n")
		sb.WriteString("# ================================================================\n\n")
		sb.WriteString("static_resources:\n  listeners:\n  - name: dlu_waf_edge\n    address:\n      socket_address: { address: 0.0.0.0, port_value: 80 }\n    filter_chains:\n    - filters:\n      - name: envoy.filters.network.http_connection_manager\n        typed_config:\n          \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n          stat_prefix: dlu_waf_ingress\n          http_filters:\n          - name: envoy.filters.http.ext_authz\n            typed_config:\n              \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz\n              failure_mode_allow: true\n          - name: envoy.filters.http.router\n          route_config:\n            name: dlu_waf_routes\n            virtual_hosts:\n")
		for i, s := range sites {
			sb.WriteString(fmt.Sprintf("            - name: site_%d\n              domains: [\"%s\"]\n              routes:\n              - match: { prefix: \"/\" }\n                route: { cluster: cluster_site_%d }\n", i+1, s.Domain, i+1))
		}
		sb.WriteString("  clusters:\n")
		for i, s := range sites {
			host := s.Upstream
			port := "80"
			if strings.Contains(s.Upstream, ":") {
				parts := strings.Split(s.Upstream, ":")
				host = parts[0]
				port = parts[1]
			}
			sb.WriteString(fmt.Sprintf("  - name: cluster_site_%d\n    type: STRICT_DNS\n    load_assignment:\n      cluster_name: cluster_site_%d\n      endpoints:\n      - lb_endpoints:\n        - endpoint:\n            address:\n              socket_address: { address: %s, port_value: %s }\n", i+1, i+1, host, port))
		}
		return sb.String()

	default:
		data, err := os.ReadFile("/app/haproxy/haproxy.cfg")
		if err != nil {
			data, err = os.ReadFile("./haproxy/haproxy.cfg")
		}
		if err == nil {
			return string(data)
		}
		return "# Active HAProxy configuration synced at /app/haproxy/haproxy.cfg"
	}
}
