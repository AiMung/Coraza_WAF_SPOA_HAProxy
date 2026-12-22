package database

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/crypto/bcrypt"
)

var DB *sql.DB

// GenerateSecureRandomPassword creates a cryptographically strong, human-readable password
func GenerateSecureRandomPassword(length int) string {
	const charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*"
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "DLU-WAF@SecOps2026!"
	}
	for i, b := range bytes {
		bytes[i] = charset[int(b)%len(charset)]
	}
	return string(bytes)
}

type AttackLog struct {
	ID         int64  `json:"id"`
	TxnID      string `json:"txn_id"`
	ClientIP   string `json:"client_ip"`
	Timestamp  string `json:"timestamp"`
	Method     string `json:"method"`
	URI        string `json:"uri"`
	UserAgent  string `json:"user_agent"`
	AttackType string `json:"attack_type"`
	RuleID     int    `json:"rule_id"`
	RuleMsg    string `json:"rule_msg"`
	Action     string `json:"action"`
	Status     int    `json:"status"`
	RawPayload     string `json:"raw_payload"`
	TargetHost     string `json:"target_host"`
	Country        string `json:"country,omitempty"`
	City           string `json:"city,omitempty"`
	Flag           string `json:"flag,omitempty"`
	AIAnomalyScore int    `json:"ai_anomaly_score,omitempty"`
	AIVerdict      string `json:"ai_verdict,omitempty"`
	JA3Fingerprint string `json:"ja3_fingerprint,omitempty"`
	JA3ToolName    string `json:"ja3_tool_name,omitempty"`
	IsSpoofedUA    bool   `json:"is_spoofed_ua,omitempty"`
}

type IPRule struct {
	ID        int64   `json:"id"`
	IP        string  `json:"ip"`
	RuleType  string  `json:"rule_type"` // "blacklist" or "whitelist"
	Reason    string  `json:"reason"`
	CreatedAt string  `json:"created_at"`
	ExpiresAt *string `json:"expires_at,omitempty"`
	Country   string  `json:"country,omitempty"`
	Flag      string  `json:"flag,omitempty"`
}

type ProtectedSite struct {
	ID             int64  `json:"id"`
	Name           string `json:"name"`
	Domain         string `json:"domain"`
	UpstreamTarget string `json:"upstream_target"`
	Port           int    `json:"port"`
	SSLEnabled     bool   `json:"ssl_enabled"`
	WAFMode        string `json:"waf_mode"` // "prevention", "detection", "bypass"
	Status         string `json:"status"`   // "active", "paused"
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
	Health           string `json:"health,omitempty"`
	LatencyMs        int64  `json:"latency_ms"`
	StatusCode       int    `json:"status_code"`
	LastPingAt       string `json:"last_ping_at,omitempty"`
	ValidRequests    int64  `json:"valid_requests"`
	BlockedRequests  int64  `json:"blocked_requests"`
	AttacksBlocked   int64  `json:"attacks_blocked,omitempty"`
	TotalRequests    int64  `json:"total_requests,omitempty"`
	RateLimitRPM     int    `json:"rate_limit_rpm"`
	HealthCheckPath  string `json:"health_check_path"`
	SSLForceRedirect bool   `json:"ssl_force_redirect"`
	SSLHsts          bool   `json:"ssl_hsts"`
	SSLCertIssuer    string `json:"ssl_cert_issuer"`
	SSLCertExpires   string `json:"ssl_cert_expires"`
	SSLAutoACME      bool   `json:"ssl_auto_acme"`
}

type TelegramConfig struct {
	BotToken string `json:"bot_token"`
	ChatID   string `json:"chat_id"`
	Enabled  bool   `json:"enabled"`
}

type CustomRule struct {
	ID          int64  `json:"id"`
	RuleID      int    `json:"rule_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	SecRule     string `json:"sec_rule"`
	Severity    string `json:"severity"`
	Action      string `json:"action"` // "deny", "allow", "drop"
	Phase       int    `json:"phase"`  // 1, 2
	SiteDomain  string `json:"site_domain"`
	Enabled     bool   `json:"enabled"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

type RuleExclusion struct {
	ID          int64  `json:"id"`
	SiteDomain  string `json:"site_domain"`  // "*" for all sites, or "example.com"
	TargetPath  string `json:"target_path"`  // e.g. "/admin/editor", "/api/upload"
	RuleID      int    `json:"rule_id"`      // e.g. 941100, 942100
	TargetParam string `json:"target_param"` // e.g. "ARGS:content", "ARGS:comment", "REQUEST_COOKIES:sess", or empty for entire URL
	Reason      string `json:"reason"`
	CreatedBy   string `json:"created_by"`
	Enabled     bool   `json:"enabled"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

type RateLimitRule struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	TargetPath string `json:"target_path"`
	LimitReqs  int    `json:"limit_reqs"`
	WindowSecs int    `json:"window_secs"`
	Action     string `json:"action"` // "http_429", "block_15m", "block_1h"
	Enabled    bool   `json:"enabled"`
	CreatedAt  string `json:"created_at"`
}

type SIEMConfig struct {
	ID          int64  `json:"id"`
	ServerHost  string `json:"server_host"`
	ServerPort  int    `json:"server_port"`
	Protocol    string `json:"protocol"`     // "udp", "tcp"
	Format      string `json:"format"`       // "cef", "json_rfc5424"
	MinSeverity string `json:"min_severity"` // "ALL", "HIGH", "CRITICAL"
	Enabled     bool   `json:"enabled"`
	UpdatedAt   string `json:"updated_at"`
}

type GeoRule struct {
	ID          int64  `json:"id"`
	CountryCode string `json:"country_code"`
	CountryName string `json:"country_name"`
	Action      string `json:"action"` // "block", "allow"
	SiteDomain  string `json:"site_domain"`
	Enabled     bool   `json:"enabled"`
	CreatedAt   string `json:"created_at"`
}

type User struct {
	ID           int64   `json:"id"`
	Username     string  `json:"username"`
	PasswordHash string  `json:"-"`
	FullName     string  `json:"full_name"`
	Email        string  `json:"email"`
	Role         string  `json:"role"` // "superadmin", "secops", "auditor"
	Status       string  `json:"status"` // "active", "disabled"
	LastLogin    *string `json:"last_login,omitempty"`
	CreatedAt    string  `json:"created_at"`
	UpdatedAt    string  `json:"updated_at"`
}

type AdminAuditLog struct {
	ID        int64  `json:"id"`
	Actor     string `json:"actor"`
	Role      string `json:"role"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Details   string `json:"details"`
	ClientIP  string `json:"client_ip"`
	Timestamp string `json:"timestamp"`
}

func InitDB(dbPath string) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		log.Printf("Warning creating db directory: %v", err)
	}

	var err error
	DB, err = sql.Open("sqlite3", dbPath+"?_journal=WAL&_sync=NORMAL")
	if err != nil {
		log.Fatalf("Failed to open SQLite database: %v", err)
	}

	createTablesQuery := `
	CREATE TABLE IF NOT EXISTS attack_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		txn_id TEXT,
		client_ip TEXT,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		method TEXT,
		uri TEXT,
		user_agent TEXT,
		attack_type TEXT,
		rule_id INTEGER,
		rule_msg TEXT,
		action TEXT,
		status INTEGER,
		raw_payload TEXT,
		target_host TEXT DEFAULT ''
	);

	CREATE TABLE IF NOT EXISTS ip_rules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ip TEXT UNIQUE,
		rule_type TEXT,
		reason TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		expires_at DATETIME
	);

	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT
	);

	CREATE TABLE IF NOT EXISTS traffic_stats (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		total_reqs INTEGER DEFAULT 0,
		blocked_reqs INTEGER DEFAULT 0
	);

	CREATE TABLE IF NOT EXISTS protected_sites (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		domain TEXT UNIQUE NOT NULL,
		upstream_target TEXT NOT NULL,
		port INTEGER DEFAULT 80,
		ssl_enabled INTEGER DEFAULT 0,
		waf_mode TEXT DEFAULT 'prevention',
		status TEXT DEFAULT 'active',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS custom_rules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		rule_id INTEGER UNIQUE,
		name TEXT NOT NULL,
		description TEXT,
		sec_rule TEXT NOT NULL,
		severity TEXT DEFAULT 'CRITICAL',
		action TEXT DEFAULT 'deny',
		phase INTEGER DEFAULT 2,
		enabled INTEGER DEFAULT 1,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		full_name TEXT NOT NULL,
		email TEXT DEFAULT '',
		role TEXT NOT NULL DEFAULT 'secops',
		status TEXT DEFAULT 'active',
		last_login DATETIME,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS rule_exclusions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		site_domain TEXT NOT NULL DEFAULT '*',
		target_path TEXT NOT NULL,
		rule_id INTEGER NOT NULL,
		target_param TEXT DEFAULT '',
		reason TEXT DEFAULT '',
		created_by TEXT DEFAULT 'admin',
		enabled INTEGER DEFAULT 1,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS rate_limit_rules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		target_path TEXT NOT NULL DEFAULT '/',
		limit_reqs INTEGER NOT NULL DEFAULT 60,
		window_secs INTEGER NOT NULL DEFAULT 60,
		action TEXT NOT NULL DEFAULT 'block_15m',
		enabled INTEGER DEFAULT 1,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS siem_configs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		server_host TEXT NOT NULL,
		server_port INTEGER NOT NULL DEFAULT 514,
		protocol TEXT NOT NULL DEFAULT 'udp',
		format TEXT NOT NULL DEFAULT 'cef',
		min_severity TEXT NOT NULL DEFAULT 'HIGH',
		enabled INTEGER DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS admin_audit_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		actor TEXT NOT NULL,
		role TEXT NOT NULL DEFAULT 'secops',
		action TEXT NOT NULL,
		target TEXT DEFAULT '',
		details TEXT DEFAULT '',
		client_ip TEXT DEFAULT '',
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON admin_audit_logs(timestamp);
	CREATE INDEX IF NOT EXISTS idx_audit_actor ON admin_audit_logs(actor);

	CREATE TABLE IF NOT EXISTS revoked_tokens (
		token_id TEXT PRIMARY KEY,
		expires_at DATETIME NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_revoked_exp ON revoked_tokens(expires_at);

	CREATE TABLE IF NOT EXISTS geo_rules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		country_code TEXT NOT NULL,
		country_name TEXT NOT NULL,
		action TEXT NOT NULL DEFAULT 'block',
		site_domain TEXT NOT NULL DEFAULT '*',
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE IF NOT EXISTS waf_modules (
		id TEXT PRIMARY KEY,
		slot TEXT NOT NULL,
		name TEXT NOT NULL,
		version TEXT NOT NULL DEFAULT '1.0.0',
		author TEXT NOT NULL DEFAULT 'DLU WAF Open-Source',
		description TEXT DEFAULT '',
		driver TEXT NOT NULL DEFAULT 'builtin',
		endpoint TEXT DEFAULT '',
		repo_url TEXT DEFAULT '',
		contract TEXT DEFAULT '',
		config_json TEXT DEFAULT '{}',
		is_active INTEGER NOT NULL DEFAULT 0,
		is_builtin INTEGER NOT NULL DEFAULT 1,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE IF NOT EXISTS rule_versions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		target_file TEXT NOT NULL,
		content TEXT NOT NULL,
		checksum TEXT NOT NULL,
		summary TEXT DEFAULT '',
		author TEXT DEFAULT 'system',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_rule_versions_target ON rule_versions(target_file, id DESC);
	CREATE INDEX IF NOT EXISTS idx_waf_modules_slot ON waf_modules(slot);
	CREATE INDEX IF NOT EXISTS idx_geo_country ON geo_rules(country_code);
	CREATE INDEX IF NOT EXISTS idx_attack_logs_id_desc ON attack_logs(id DESC);
	CREATE INDEX IF NOT EXISTS idx_attack_logs_timestamp ON attack_logs(timestamp);
	CREATE INDEX IF NOT EXISTS idx_attack_logs_client_ip ON attack_logs(client_ip);
	CREATE INDEX IF NOT EXISTS idx_attack_logs_type ON attack_logs(attack_type);
	CREATE INDEX IF NOT EXISTS idx_attack_logs_host ON attack_logs(target_host);
	`

	_, err = DB.Exec(createTablesQuery)
	if err != nil {
		log.Fatalf("Failed to initialize database tables: %v", err)
	}
	_, _ = DB.Exec("ALTER TABLE ip_rules ADD COLUMN expires_at DATETIME")
	_, _ = DB.Exec("ALTER TABLE attack_logs ADD COLUMN target_host TEXT DEFAULT ''")
	_, _ = DB.Exec("ALTER TABLE protected_sites ADD COLUMN total_requests INTEGER DEFAULT 0")
	_, _ = DB.Exec("ALTER TABLE protected_sites ADD COLUMN valid_requests INTEGER DEFAULT 0")
	_, _ = DB.Exec("ALTER TABLE protected_sites ADD COLUMN ssl_force_redirect INTEGER DEFAULT 1")
	_, _ = DB.Exec("ALTER TABLE protected_sites ADD COLUMN ssl_hsts INTEGER DEFAULT 1")
	_, _ = DB.Exec("ALTER TABLE protected_sites ADD COLUMN ssl_cert_issuer TEXT DEFAULT 'Let''s Encrypt Authority X3'")
	_, _ = DB.Exec("ALTER TABLE protected_sites ADD COLUMN ssl_cert_expires TEXT DEFAULT '2026-12-30'")
	_, _ = DB.Exec("ALTER TABLE protected_sites ADD COLUMN ssl_auto_acme INTEGER DEFAULT 0")
	_, _ = DB.Exec("ALTER TABLE protected_sites ADD COLUMN rate_limit_rpm INTEGER DEFAULT 0")
	_, _ = DB.Exec("ALTER TABLE protected_sites ADD COLUMN health_check_path TEXT DEFAULT '/'")
	_, _ = DB.Exec("ALTER TABLE users ADD COLUMN totp_secret TEXT DEFAULT ''")
	_, _ = DB.Exec("ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0")
	_, _ = DB.Exec("ALTER TABLE rule_exclusions ADD COLUMN target_param TEXT DEFAULT ''")
	_, _ = DB.Exec("ALTER TABLE custom_rules ADD COLUMN site_domain TEXT DEFAULT '*'")
	_, _ = DB.Exec("ALTER TABLE attack_logs ADD COLUMN ai_anomaly_score INTEGER DEFAULT 0")
	_, _ = DB.Exec("ALTER TABLE attack_logs ADD COLUMN ai_verdict TEXT DEFAULT ''")
	_, _ = DB.Exec("ALTER TABLE attack_logs ADD COLUMN ja3_fingerprint TEXT DEFAULT ''")
	_, _ = DB.Exec("ALTER TABLE attack_logs ADD COLUMN ja3_tool_name TEXT DEFAULT ''")
	_, _ = DB.Exec("ALTER TABLE attack_logs ADD COLUMN is_spoofed_ua INTEGER DEFAULT 0")

	// Ensure unique cryptographic JWT HMAC secret exists in settings table
	var existingSecret string
	_ = DB.QueryRow("SELECT value FROM settings WHERE key = 'jwt_secret'").Scan(&existingSecret)
	if existingSecret == "" {
		secBytes := make([]byte, 64)
		if _, err := rand.Read(secBytes); err == nil {
			newSecretHex := hex.EncodeToString(secBytes)
			_, _ = DB.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES ('jwt_secret', ?)", newSecretHex)
			log.Println("[SECURITY] Generated new unique persistent 64-byte HMAC secret key in SQLite settings.")
		}
	}

	// Seed SuperAdmin account on first-time git clone / initial installation
	var userCount int
	_ = DB.QueryRow("SELECT COUNT(*) FROM users").Scan(&userCount)
	if userCount == 0 {
		initialAdminPass := os.Getenv("INITIAL_ADMIN_PASSWORD")
		if initialAdminPass == "" {
			initialAdminPass = GenerateSecureRandomPassword(14)
		}

		hashBytes, err := bcrypt.GenerateFromPassword([]byte(initialAdminPass), 12)
		if err != nil {
			log.Fatalf("Failed to generate BCrypt hash for superadmin: %v", err)
		}

		_, err = DB.Exec(`
			INSERT INTO users (username, password_hash, full_name, email, role, status)
			VALUES ('admin', ?, 'Trưởng Quản Trị Hệ Thống (Super Admin)', 'admin@dlu-waf.enterprise', 'superadmin', 'active')
		`, string(hashBytes))

		if err == nil {
			banner := fmt.Sprintf(`
╔════════════════════════════════════════════════════════════════════════════════════════════════════╗
║                  🛡️  DLU-WAF ENTERPRISE — THIẾT LẬP TÀI KHOẢN BAN ĐẦU (FIRST BOOT)                 ║
╠════════════════════════════════════════════════════════════════════════════════════════════════════╣
║  Hệ thống phát hiện lần đầu triển khai sau khi clone repository.                                   ║
║  Tài khoản Quản trị Tối cao (SuperAdmin) đã được cấp phát tự động an toàn với chuẩn BCrypt:         ║
║                                                                                                    ║
║    👉 Tên đăng nhập (Username): admin                                                              ║
║    👉 Mật khẩu khởi tạo:        %s                                                 ║
║    👉 Vai trò phân quyền:       superadmin (Toàn quyền quản trị, bảo mật & điều hành)              ║
║    👉 Bảng điều khiển Console:  http://localhost:8080                                              ║
║                                                                                                    ║
║  ⚠️  HƯỚNG DẪN TIẾP THEO:                                                                          ║
║    1. Đăng nhập vào hệ thống bằng tài khoản admin trên.                                            ║
║    2. Tại mục "Quản Lý Người Dùng & Phân Quyền", bạn có thể tạo thêm các tài khoản SecOps Analyst  ║
║       hoặc Auditor để phân quyền cho đội ngũ kỹ thuật.                                             ║
║    3. Hãy đổi mật khẩu sau lần đăng nhập đầu tiên hoặc lưu vào password manager an toàn.           ║
╚════════════════════════════════════════════════════════════════════════════════════════════════════╝
`, initialAdminPass)
			fmt.Print(banner)

			// Also persist initial credentials to file for headless/docker-detached environments
			credFilePath := filepath.Join(dir, "INITIAL_ADMIN_CREDENTIALS.txt")
			_ = os.WriteFile(credFilePath, []byte(fmt.Sprintf("DLU-WAF Enterprise Initial Credentials:\nUsername: admin\nPassword: %s\nRole: superadmin\nGeneratedAt: %s\n", initialAdminPass, time.Now().Format(time.RFC3339))), 0600)
		}
	}

	// Seed default protected site if empty
	var siteCount int
	_ = DB.QueryRow("SELECT COUNT(*) FROM protected_sites").Scan(&siteCount)
	if siteCount == 0 {
		_, _ = DB.Exec(`
			INSERT INTO protected_sites (name, domain, upstream_target, port, ssl_enabled, waf_mode, status, valid_requests, total_requests)
			VALUES ('Demo Web Application', '192.168.246.100', 'protected-app:80', 80, 1, 'prevention', 'active', 0, 0)
		`)
	}

	// Seed default custom rules if empty
	var ruleCount int
	_ = DB.QueryRow("SELECT COUNT(*) FROM custom_rules").Scan(&ruleCount)
	if ruleCount == 0 {
		defaultRules := []struct {
			ruleID      int
			name        string
			description string
			secRule     string
			severity    string
			action      string
			phase       int
		}{
			{
				1001,
				"Smoke Test Verification Rule",
				"Rule kiểm tra nhanh hệ thống WAF hoạt động bằng tham số ?testwaf=attack",
				"SecRule ARGS:testwaf \"@streq attack\" \"id:1001,phase:1,deny,status:403,log,auditlog,msg:'Test WAF Signature Detected - System Verified',tag:'custom-test',severity:'CRITICAL'\"",
				"CRITICAL",
				"deny",
				1,
			},
			{
				1002,
				"Block Malicious User-Agents / Scanners",
				"Chặn các công cụ quét lỗ hổng bảo mật tự động (sqlmap, nikto, acunetix, dirbuster...)",
				"SecRule REQUEST_HEADERS:User-Agent \"@rx (?i)(sqlmap|nikto|acunetix|nessus|nmap|masscan|dirbuster|gobuster|wpscan)\" \"id:1002,phase:1,deny,status:403,log,auditlog,msg:'Security Scanner / Vulnerability Probing Detected',tag:'scanner-block',severity:'CRITICAL'\"",
				"CRITICAL",
				"deny",
				1,
			},
			{
				1003,
				"Quick SQL Injection Pattern Block",
				"Chặn nhanh các mẫu SQL Injection kinh điển (union select, or 1=1, information_schema)",
				"SecRule ARGS|REQUEST_URI|REQUEST_BODY \"@rx (?i)(union\\s+select|select\\s+.*\\s+from|or\\s+1\\s*=\\s*1|and\\s+1\\s*=\\s*1|--\\s*$|information_schema|sys\\.tables)\" \"id:1003,phase:2,deny,status:403,log,auditlog,msg:'Generic SQL Injection Pattern Matched',tag:'sqli',severity:'CRITICAL'\"",
				"CRITICAL",
				"deny",
				2,
			},
			{
				1004,
				"Quick Cross-Site Scripting (XSS) Block",
				"Chặn các chuỗi script độc hại phổ biến trong tham số và body (<script, onerror=, onload=)",
				"SecRule ARGS|REQUEST_URI|REQUEST_BODY \"@rx (?i)(<script\\b|javascript:|onerror\\s*=|onload\\s*=|alert\\(|document\\.cookie|%3Cscript)\" \"id:1004,phase:2,deny,status:403,log,auditlog,msg:'Generic Cross-Site Scripting (XSS) Matched',tag:'xss',severity:'CRITICAL'\"",
				"CRITICAL",
				"deny",
				2,
			},
			{
				1005,
				"Path Traversal & LFI Block",
				"Chặn hành vi dò quét đọc trộm tệp hệ thống (/etc/passwd, ../, boot.ini)",
				"SecRule ARGS|REQUEST_URI \"@rx (?i)(\\.\\./|\\.\\.\\\\|/etc/passwd|/etc/shadow|/windows/win\\.ini|/boot\\.ini)\" \"id:1005,phase:1,deny,status:403,log,auditlog,msg:'Path Traversal / Local File Inclusion (LFI) Attempt',tag:'lfi',severity:'CRITICAL'\"",
				"CRITICAL",
				"deny",
				1,
			},
		}

		for _, r := range defaultRules {
			_, _ = DB.Exec(`
				INSERT INTO custom_rules (rule_id, name, description, sec_rule, severity, action, phase, enabled)
				VALUES (?, ?, ?, ?, ?, ?, ?, 1)
			`, r.ruleID, r.name, r.description, r.secRule, r.severity, r.action, r.phase)
		}
	}

	log.Println("SQLite Database initialized successfully.")
}
