package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"waf-backend/database"
	"waf-backend/handlers"
	"waf-backend/services"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

func main() {
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "./data/waf.db"
	}

	// 0. CLI Command Dispatcher (Password Management, Account Unlock, User Provisioning)
	if len(os.Args) > 1 && (os.Args[1] == "-cli" || os.Args[1] == "cli") {
		RunCLI(os.Args[2:], dbPath)
		return
	}

	log.Println("Starting Coraza WAF Management Backend API...")

	auditLogPath := os.Getenv("AUDIT_LOG_PATH")
	if auditLogPath == "" {
		auditLogPath = "/var/log/coraza/audit.log"
	}

	// 1. Initialize SQLite Database & Security Subsystems
	database.InitDB(dbPath)
	handlers.InitAuthSecurity()

	// 2. Load Configuration & Start Interactive Telegram Bot
	services.LoadTelegramConfig()
	services.StartTelegramBot()

	// 3. Sync IP Blacklist/Whitelist to HAProxy & Coraza + Start Expiration Countdown Daemon
	_ = services.SyncIPRulesToFile()
	services.StartIPRulesExpirationDaemon()

	// 4. Sync Protected Sites → Auto-generate HAProxy VHost routing config
	if err := services.SyncSitesToHAProxy(); err != nil {
		log.Printf("Warning: Initial HAProxy sites sync failed: %v", err)
	}

	// 5. Sync Custom Rules to custom_rules.conf
	if err := services.SyncCustomRulesToFile(); err != nil {
		log.Printf("Warning: Initial custom rules sync failed: %v", err)
	}

	// 6. Start WebSocket Hub in background
	go services.WSHub.Run()

	// 7. Start Coraza Audit Log Watcher in background
	services.StartLogWatcher(auditLogPath)

	// 8. Start HAProxy Syslog UDP Ingestion Engine in background (:5140)
	services.StartHAProxySyslogListener(":5140")

	// 9. Start Log Retention & Storage Protection Daemon in background
	services.StartLogRetentionDaemon(dbPath, auditLogPath)

	// 9b. Start Scheduled Executive Email Report Daemon (Daily 08:00 AM)
	services.StartScheduledEmailReportDaemon()

	// 10. Initialize Enterprise Extensions (Offline GeoIP, SIEM, Rate Limit, Exclusions, Webhooks, Geo-Fencing)
	services.InitOfflineGeoIP()
	services.SeedDefaultGeoRules()
	_ = services.SyncGeoRulesToHAProxy()
	services.InitSIEMForwarder()
	services.LoadRateLimitRules()
	services.LoadWebhookConfig()
	_ = services.SyncRuleExclusionsToFile()

	// 11. Setup Gin Router
	gin.SetMode(gin.ReleaseMode)
	r := gin.Default()

	// Robust, Secure CORS Configuration (RFC 6454 / W3C Compliant)
	corsConfig := cors.DefaultConfig()
	corsConfig.AllowCredentials = true
	corsConfig.AllowMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	corsConfig.AllowHeaders = []string{
		"Origin", "Content-Type", "Accept", "Authorization",
		"X-Requested-With", "X-Device-Fingerprint", "X-CSRF-Token",
	}
	corsConfig.ExposeHeaders = []string{"Content-Length", "Content-Disposition"}
	corsConfig.AllowOriginFunc = func(origin string) bool {
		if origin == "" {
			return true
		}
		// Allow local development and standard ports
		if strings.HasPrefix(origin, "http://localhost") ||
			strings.HasPrefix(origin, "http://127.0.0.1") ||
			strings.HasPrefix(origin, "https://localhost") ||
			strings.HasPrefix(origin, "https://127.0.0.1") {
			return true
		}
		// Allow local LAN IP ranges for management dashboard access
		if strings.HasPrefix(origin, "http://192.168.") ||
			strings.HasPrefix(origin, "http://10.") ||
			strings.HasPrefix(origin, "http://172.") ||
			strings.HasPrefix(origin, "https://192.168.") ||
			strings.HasPrefix(origin, "https://10.") ||
			strings.HasPrefix(origin, "https://172.") {
			return true
		}
		// Allow custom origins from environment variable
		if allowedEnv := os.Getenv("ALLOWED_ORIGINS"); allowedEnv != "" {
			for _, allowed := range strings.Split(allowedEnv, ",") {
				if strings.TrimSpace(allowed) == origin {
					return true
				}
			}
		}
		return false
	}
	r.Use(cors.New(corsConfig))

	// API Routes (Protected by SecurityMiddleware & AuthRequired RBAC)
	api := r.Group("/api")
	api.Use(handlers.SecurityMiddleware())
	api.Use(handlers.AuthRequired())
	{
		// Authentication & Session Guard
		api.POST("/auth/login", handlers.AdminLogin)
		api.POST("/auth/logout", handlers.AdminLogout)
		api.GET("/auth/me", handlers.AdminMe)
		api.GET("/auth/captcha", handlers.GetCaptcha)
		api.GET("/auth/qr/generate", handlers.GenerateQRTicket)
		api.GET("/auth/qr/info", handlers.GetQRTicketInfo)
		api.GET("/auth/qr/status", handlers.CheckQRTicketStatus)
		api.POST("/auth/qr/approve", handlers.ApproveQRTicket)

		// Two-Factor Authentication (2FA / TOTP Google Authenticator)
		api.GET("/auth/2fa/status", handlers.Get2FAStatus)
		api.GET("/auth/2fa/setup", handlers.Setup2FA)
		api.POST("/auth/2fa/enable", handlers.Enable2FA)
		api.POST("/auth/2fa/disable", handlers.Disable2FA)

		// Granular RBAC User Management
		api.GET("/users", handlers.GetUsers)
		api.POST("/users", handlers.CreateUser)
		api.PUT("/users/:id", handlers.UpdateUser)
		api.DELETE("/users/:id", handlers.DeleteUser)

		// Web Terminal (MobaXterm Web Console CLI)
		api.POST("/terminal/exec", handlers.TerminalExecHandler)

		api.GET("/stats", handlers.GetStats)
		api.GET("/logs", handlers.GetLogs)
		api.GET("/logs/export", handlers.ExportLogs)
		api.GET("/logs/storage-stats", handlers.GetStorageStats)
		api.POST("/logs/prune", handlers.PruneLogsNow)
		api.POST("/logs/archive-now", handlers.CreateArchiveNow)
		api.GET("/logs/archives", handlers.ListArchives)
		api.GET("/logs/archives/:filename", handlers.DownloadArchive)
		api.POST("/logs/clear-all", handlers.ClearAllLogsNow)
		api.GET("/rules", handlers.GetRules)
		api.GET("/custom-rules", handlers.GetCustomRules)
		api.POST("/custom-rules", handlers.CreateCustomRule)
		api.PUT("/custom-rules/:id", handlers.UpdateCustomRule)
		api.DELETE("/custom-rules/:id", handlers.DeleteCustomRule)
		api.POST("/custom-rules/:id/toggle", handlers.ToggleCustomRule)
		api.POST("/custom-rules/test-eval", handlers.TestCustomRuleSyntax)
		api.GET("/ip-rules", handlers.GetIPRules)
		api.POST("/ip-rules", handlers.AddIPRule)
		api.DELETE("/ip-rules/:id", handlers.DeleteIPRule)
		api.GET("/telegram", handlers.GetTelegram)
		api.POST("/telegram", handlers.UpdateTelegram)
		api.POST("/telegram/test", handlers.TestTelegram)
		api.POST("/telegram/verify", handlers.VerifyTelegramToken)
		api.GET("/telegram/detect-chat-id", handlers.DetectTelegramChatID)
		api.GET("/bot-defense", handlers.GetBotDefense)
		api.POST("/bot-defense", handlers.SaveBotDefense)
		api.POST("/challenge/verify", handlers.VerifyChallenge)
		api.GET("/sites", handlers.GetSites)
		api.POST("/sites", handlers.AddSite)
		api.PUT("/sites/:id", handlers.UpdateSite)
		api.DELETE("/sites/:id", handlers.DeleteSite)
		api.POST("/sites/:id/toggle", handlers.ToggleSiteWAF)
		api.POST("/sites/:id/ping", handlers.PingSite)
		api.POST("/sites/:id/test-waf", handlers.TestWAFSite)
		api.POST("/sites/ping-upstream", handlers.PingUpstreamTarget)
		api.POST("/simulate-attack", handlers.SimulateAttack)
		api.GET("/settings", handlers.GetSettings)
		api.POST("/settings", handlers.SaveSettings)
		api.GET("/settings/backup", handlers.BackupSettings)
		api.POST("/settings/restore", handlers.RestoreSettings)
		api.POST("/settings/password", handlers.UpdateAdminPassword)
		api.GET("/settings/diagnostics", handlers.GetSystemDiagnostics)
		api.POST("/settings/reload-engines", handlers.ReloadWAFEngines)
		api.POST("/settings/test-whitelist", handlers.TestAdminWhitelistIP)
		api.GET("/email/settings", handlers.GetEmailSettings)
		api.POST("/email/settings", handlers.SaveEmailSettings)
		api.POST("/email/send-test", handlers.SendTestEmail)
		api.POST("/email/send-report", handlers.SendReportEmail)
		api.GET("/webhooks", handlers.GetWebhookSettings)
		api.POST("/webhooks", handlers.SaveWebhookSettings)
		api.POST("/webhooks/test-discord", handlers.TestDiscordWebhook)
		api.POST("/webhooks/test-slack", handlers.TestSlackWebhook)
		api.POST("/system/fix", handlers.SystemFix)
		api.POST("/system/reboot", handlers.SystemReboot)

		// Rule Exclusions (False-Positive Suppressor)
		api.GET("/rule-exclusions", handlers.GetRuleExclusions)
		api.POST("/rule-exclusions", handlers.AddRuleExclusion)
		api.DELETE("/rule-exclusions/:id", handlers.DeleteRuleExclusion)
		api.POST("/rule-exclusions/bulk-delete", handlers.BulkDeleteRuleExclusions)
		api.POST("/rule-exclusions/:id/toggle", handlers.ToggleRuleExclusion)

		// Rate Limiting & Anti-Brute Force
		api.GET("/rate-limit-rules", handlers.GetRateLimitRules)
		api.POST("/rate-limit-rules", handlers.AddRateLimitRule)
		api.DELETE("/rate-limit-rules/:id", handlers.DeleteRateLimitRule)
		api.POST("/rate-limit-rules/:id/toggle", handlers.ToggleRateLimitRule)

		// External SIEM / SOC Forwarder
		api.GET("/siem-config", handlers.GetSIEMConfig)
		api.POST("/siem-config", handlers.SaveSIEMConfig)
		api.POST("/siem-config/test", handlers.TestSIEMConnection)

		// Geo-Fencing (Country Access Control)
		api.GET("/geo-rules", handlers.GetGeoRules)
		api.POST("/geo-rules", handlers.AddGeoRule)
		api.DELETE("/geo-rules/:id", handlers.DeleteGeoRule)
		api.POST("/geo-rules/:id/toggle", handlers.ToggleGeoRule)

		// Let's Encrypt ACME Auto SSL & Custom SSL Upload
		api.POST("/sites/:id/issue-acme", handlers.IssueACMEForSite)
		api.POST("/sites/:id/ssl/upload", handlers.UploadCustomSSL)

		// Admin Audit Trail (ISO 27001 / SOC 2 Compliance)
		api.GET("/audit/logs", handlers.GetAuditLogs)
		api.GET("/audit/stats", handlers.GetAuditStats)
		api.GET("/audit/export", handlers.ExportAuditLogs)

		// Executive Security Assessment & PDF Print Report
		api.GET("/reports/executive-summary", handlers.GetExecutiveSecuritySummary)

		// AI WAF Anomaly Detector & TLS Fingerprinting
		api.POST("/ai/inspect", handlers.InspectPayloadWithAI)
		api.POST("/tls/inspect", handlers.InspectClientTLS)
		api.GET("/tls/signatures", handlers.GetKnownTLSSignatures)
	}

	// Browser Challenge Page (Cloudflare / aaWAF Challenge)
	r.GET("/waf-challenge", handlers.ServeChallengePage)

	// WebSocket Live Endpoint
	r.GET("/ws", func(c *gin.Context) {
		services.HandleWebSocket(services.WSHub, c.Writer, c.Request)
	})

	// Serve Static Frontend Assets
	frontendDir := os.Getenv("FRONTEND_DIR")
	if frontendDir == "" {
		frontendDir = "/app/frontend"
	}

	r.Static("/css", filepath.Join(frontendDir, "css"))
	r.Static("/js", filepath.Join(frontendDir, "js"))
	r.Static("/assets", filepath.Join(frontendDir, "assets"))

	r.NoRoute(func(c *gin.Context) {
		path := filepath.Join(frontendDir, c.Request.URL.Path)
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			c.File(path)
			return
		}
		c.File(filepath.Join(frontendDir, "index.html"))
	})

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	log.Printf("Server listening on port %s (http://0.0.0.0:%s)\n", port, port)
	if err := r.Run(":" + port); err != nil {
		log.Fatalf("Failed to run server: %v", err)
	}
}
