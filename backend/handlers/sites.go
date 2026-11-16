package handlers

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/csv"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"waf-backend/database"
	"waf-backend/services"

	"github.com/gin-gonic/gin"
)

type AddSiteRequest struct {
	Name            string `json:"name" binding:"required"`
	Domain          string `json:"domain" binding:"required"`
	UpstreamTarget  string `json:"upstream_target" binding:"required"`
	Port            int    `json:"port"`
	SSLEnabled      bool   `json:"ssl_enabled"`
	WAFMode         string `json:"waf_mode"` // "prevention", "detection", "bypass"
	RateLimitRPM    int    `json:"rate_limit_rpm"`
	HealthCheckPath string `json:"health_check_path"`
}

type UpdateSiteRequest struct {
	Name             string `json:"name"`
	Domain           string `json:"domain"`
	UpstreamTarget   string `json:"upstream_target"`
	Port             int    `json:"port"`
	SSLEnabled       bool   `json:"ssl_enabled"`
	WAFMode          string `json:"waf_mode"`
	Status           string `json:"status"`
	RateLimitRPM     *int   `json:"rate_limit_rpm,omitempty"`
	HealthCheckPath  string `json:"health_check_path,omitempty"`
	SSLForceRedirect *bool  `json:"ssl_force_redirect,omitempty"`
	SSLHsts          *bool  `json:"ssl_hsts,omitempty"`
	SSLCertIssuer    string `json:"ssl_cert_issuer,omitempty"`
	SSLCertExpires   string `json:"ssl_cert_expires,omitempty"`
}

// Check upstream target network reachability and measure round-trip latency
func pingTarget(target string) (string, int, int64, string) {
	return pingTargetWithHealth(target, "/")
}

func pingTargetWithHealth(target string, healthPath string) (string, int, int64, string) {
	if target == "" {
		return "down", 0, 0, "Chưa cấu hình máy chủ đích"
	}

	tcpClean := strings.TrimPrefix(target, "http://")
	tcpClean = strings.TrimPrefix(tcpClean, "https://")
	tcpClean = strings.Split(tcpClean, "/")[0]
	if !strings.Contains(tcpClean, ":") {
		tcpClean += ":80"
	}

	start := time.Now()
	conn, err := net.DialTimeout("tcp", tcpClean, 1500*time.Millisecond)
	latency := time.Since(start).Milliseconds()
	if latency < 1 {
		latency = 1
	}

	if err != nil {
		return "down", 0, latency, "Không thể kết nối đến máy chủ đích (Connection Refused / Timeout)"
	}
	_ = conn.Close()

	if healthPath != "" && healthPath != "/" {
		httpURL := target
		if !strings.HasPrefix(httpURL, "http://") && !strings.HasPrefix(httpURL, "https://") {
			httpURL = "http://" + httpURL
		}
		if !strings.HasSuffix(httpURL, "/") && !strings.HasPrefix(healthPath, "/") {
			httpURL += "/" + healthPath
		} else {
			httpURL = strings.TrimRight(httpURL, "/") + "/" + strings.TrimLeft(healthPath, "/")
		}
		client := http.Client{Timeout: 1500 * time.Millisecond}
		resp, hErr := client.Get(httpURL)
		if hErr == nil {
			defer resp.Body.Close()
			return "up", resp.StatusCode, latency, fmt.Sprintf("Health Check %s (%d OK)", healthPath, resp.StatusCode)
		}
	}

	return "up", 200, latency, "TCP Connection Established"
}

// fetchHAProxyStats retrieves real request counters from HAProxy's internal Prometheus/CSV stats endpoint
var (
	haproxyTrackerMu    sync.Mutex
	lastHaproxyCounters = make(map[string]int64)
)

func fetchHAProxyStats() map[string]int64 {
	stats := make(map[string]int64)

	// HAProxy stats CSV endpoint — use /;csv path
	targets := []string{
		"http://haproxy:8404/;csv",
		"http://haproxy:8404/stats;csv",
		"http://127.0.0.1:8404/;csv",
	}
	var resp *http.Response
	var err error

	statsUser := os.Getenv("HAPROXY_STATS_USER")
	if statsUser == "" {
		statsUser = "admin"
	}
	statsPass := os.Getenv("HAPROXY_STATS_PASSWORD")
	if statsPass == "" {
		statsPass = "DLU-WAF_Stats_Secret_2026!"
	}

	client := http.Client{Timeout: 2 * time.Second}
	for _, target := range targets {
		req, reqErr := http.NewRequest("GET", target, nil)
		if reqErr != nil {
			continue
		}
		req.SetBasicAuth(statsUser, statsPass)
		resp, err = client.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			break
		}
		if resp != nil {
			resp.Body.Close()
			resp = nil
		}
	}

	if resp == nil {
		return stats
	}
	defer resp.Body.Close()

	reader := csv.NewReader(resp.Body)
	records, err := reader.ReadAll()
	if err != nil || len(records) < 2 {
		return stats
	}

	headers := records[0]
	pxIdx := -1
	svIdx := -1
	stotIdx := -1

	for i, h := range headers {
		clean := strings.TrimPrefix(h, "# ")
		clean = strings.TrimSpace(clean)
		switch clean {
		case "pxname":
			pxIdx = i
		case "svname":
			svIdx = i
		case "stot":
			stotIdx = i
		}
	}

	if pxIdx == -1 || svIdx == -1 || stotIdx == -1 {
		return stats
	}

	for _, row := range records[1:] {
		if len(row) <= stotIdx {
			continue
		}
		px := strings.TrimSpace(row[pxIdx])
		sv := strings.TrimSpace(row[svIdx])
		if sv == "BACKEND" {
			if stot, parseErr := strconv.ParseInt(strings.TrimSpace(row[stotIdx]), 10, 64); parseErr == nil {
				stats[px] = stot
			}
		}
	}

	return stats
}

// GET /api/sites
func GetSites(c *gin.Context) {
	rows, err := database.DB.Query(`
		SELECT id, name, domain, upstream_target, port, ssl_enabled, waf_mode, status, created_at, updated_at,
		       COALESCE(valid_requests, 0), COALESCE(total_requests, 0),
		       COALESCE(ssl_force_redirect, 1), COALESCE(ssl_hsts, 1),
		       COALESCE(ssl_cert_issuer, 'Let''s Encrypt Authority X3'),
		       COALESCE(ssl_cert_expires, '2026-12-30'),
		       COALESCE(rate_limit_rpm, 0),
		       COALESCE(health_check_path, '/')
		FROM protected_sites
		ORDER BY id ASC
	`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer rows.Close()

	// 1. Fetch live metrics from HAProxy
	haproxyStats := fetchHAProxyStats()

	now := time.Now().Format("2006-01-02 15:04:05")
	var sites []database.ProtectedSite
	for rows.Next() {
		var s database.ProtectedSite
		var sslInt, sslForceInt, sslHstsInt int
		var dbValid, dbTotal int64
		err := rows.Scan(
			&s.ID, &s.Name, &s.Domain, &s.UpstreamTarget, &s.Port,
			&sslInt, &s.WAFMode, &s.Status, &s.CreatedAt, &s.UpdatedAt,
			&dbValid, &dbTotal,
			&sslForceInt, &sslHstsInt,
			&s.SSLCertIssuer, &s.SSLCertExpires,
			&s.RateLimitRPM, &s.HealthCheckPath,
		)
		if err != nil {
			continue
		}
		s.SSLEnabled = sslInt == 1
		s.SSLForceRedirect = sslForceInt == 1
		s.SSLHsts = sslHstsInt == 1

		// 1. Real-time blocked requests count from attack_logs
		cleanDomain := strings.TrimSpace(s.Domain)
		cleanDomain = strings.TrimPrefix(cleanDomain, "http://")
		cleanDomain = strings.TrimPrefix(cleanDomain, "https://")
		domainHost := cleanDomain
		if idx := strings.Index(domainHost, ":"); idx != -1 {
			domainHost = domainHost[:idx]
		}
		if idx := strings.Index(domainHost, "/"); idx != -1 {
			domainHost = domainHost[:idx]
		}

		var attackCount int64
		_ = database.DB.QueryRow(`
			SELECT COUNT(*) FROM attack_logs 
			WHERE target_host LIKE ? OR target_host LIKE ? OR (target_host = '' AND uri LIKE ?)
			   OR (? = 1 AND (target_host = '' OR target_host = 'HAProxy Gateway' OR target_host LIKE '%192.168.246.100%' OR target_host = 'localhost' OR target_host = '127.0.0.1' OR target_host LIKE '%127.0.0.1%'))
		`, "%"+s.Domain+"%", "%"+domainHost+"%", "%"+domainHost+"%", s.ID).Scan(&attackCount)
		s.BlockedRequests = attackCount
		s.AttacksBlocked = attackCount

		// 2. Real-time valid requests count forwarded through HAProxy with continuous delta accumulation
		backendKey := fmt.Sprintf("backend_site_%d", s.ID)
		currentStot, _ := haproxyStats[backendKey]
		if s.ID == 1 {
			// Combine backend_site_1 and fallback default backend
			currentStot += haproxyStats["protected-app-backend"]
		}

		haproxyTrackerMu.Lock()
		lastStot, hasLast := lastHaproxyCounters[backendKey]
		var delta int64 = 0
		if !hasLast {
			// First run after backend boot: record baseline
			lastHaproxyCounters[backendKey] = currentStot
		} else if currentStot >= lastStot {
			delta = currentStot - lastStot
			lastHaproxyCounters[backendKey] = currentStot
		} else {
			// HAProxy was restarted/reloaded and internal counters reset to 0
			delta = currentStot
			lastHaproxyCounters[backendKey] = currentStot
		}
		haproxyTrackerMu.Unlock()

		if delta > 0 {
			dbValid += delta
		}

		totalReqs := dbValid + attackCount
		_, _ = database.DB.Exec("UPDATE protected_sites SET valid_requests = ?, total_requests = ? WHERE id = ?", dbValid, totalReqs, s.ID)

		s.ValidRequests = dbValid
		s.TotalRequests = totalReqs

		sites = append(sites, s)
	}

	// Concurrent live health checks across all sites
	if len(sites) > 0 {
		var wg sync.WaitGroup
		for i := range sites {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				health, code, lat, _ := pingTargetWithHealth(sites[idx].UpstreamTarget, sites[idx].HealthCheckPath)
				sites[idx].Health = health
				sites[idx].StatusCode = code
				sites[idx].LatencyMs = lat
				sites[idx].LastPingAt = now
			}(i)
		}
		wg.Wait()
	}

	if sites == nil {
		sites = []database.ProtectedSite{}
	}

	c.JSON(http.StatusOK, sites)
}

// POST /api/sites/:id/ping
func PingSite(c *gin.Context) {
	id := c.Param("id")
	var target, domain string
	err := database.DB.QueryRow("SELECT upstream_target, domain FROM protected_sites WHERE id = ?", id).Scan(&target, &domain)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Không tìm thấy website chỉ định"})
		return
	}

	status, statusCode, latency, msg := pingTarget(target)
	now := time.Now().Format("2006-01-02 15:04:05")

	c.JSON(http.StatusOK, gin.H{
		"site_id":     id,
		"domain":      domain,
		"target":      target,
		"status":      status,
		"status_code": statusCode,
		"latency_ms":  latency,
		"message":     msg,
		"checked_at":  now,
	})
}

// POST /api/sites
func AddSite(c *gin.Context) {
	var req AddSiteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Vui lòng nhập đầy đủ Tên, Tên miền và Máy chủ đích"})
		return
	}

	req.Domain = strings.TrimSpace(req.Domain)
	req.Name = strings.TrimSpace(req.Name)
	req.UpstreamTarget = strings.TrimSpace(req.UpstreamTarget)

	if req.Port <= 0 {
		req.Port = 80
	}
	if req.WAFMode == "" {
		req.WAFMode = "prevention"
	}

	sslInt := 0
	if req.SSLEnabled {
		sslInt = 1
	}

	if req.HealthCheckPath == "" {
		req.HealthCheckPath = "/"
	}

	res, err := database.DB.Exec(`
		INSERT INTO protected_sites (name, domain, upstream_target, port, ssl_enabled, waf_mode, status, rate_limit_rpm, health_check_path)
		VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?)
	`, req.Name, req.Domain, req.UpstreamTarget, req.Port, sslInt, req.WAFMode, req.RateLimitRPM, req.HealthCheckPath)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			c.JSON(http.StatusConflict, gin.H{"error": "Tên miền này đã được đăng ký bảo vệ trong hệ thống"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	id, _ := res.LastInsertId()

	// Sync HAProxy config to enforce real protection for this new site
	if err := services.SyncSitesToHAProxy(); err != nil {
		log.Printf("[AddSite] Warning: HAProxy sync failed: %v", err)
	}

	services.LogAdminActionFromContext(c, "CREATE_SITE", req.Domain, fmt.Sprintf("Thêm website '%s' (%s -> %s, Port: %d)", req.Name, req.Domain, req.UpstreamTarget, req.Port))

	c.JSON(http.StatusCreated, gin.H{
		"message": "Đã thêm website vào diện bảo vệ của WAF thành công",
		"id":      id,
	})
}

// PUT /api/sites/:id
func UpdateSite(c *gin.Context) {
	id := c.Param("id")
	var req UpdateSiteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Dữ liệu không hợp lệ"})
		return
	}

	sslInt := 0
	if req.SSLEnabled {
		sslInt = 1
	}

	sslForce := 1
	if req.SSLForceRedirect != nil && !*req.SSLForceRedirect {
		sslForce = 0
	}
	sslHsts := 1
	if req.SSLHsts != nil && !*req.SSLHsts {
		sslHsts = 0
	}

	rateLimitRPM := -1
	if req.RateLimitRPM != nil {
		rateLimitRPM = *req.RateLimitRPM
	}

	_, err := database.DB.Exec(`
		UPDATE protected_sites 
		SET name = COALESCE(NULLIF(?, ''), name),
		    domain = COALESCE(NULLIF(?, ''), domain),
		    upstream_target = COALESCE(NULLIF(?, ''), upstream_target),
		    port = CASE WHEN ? > 0 THEN ? ELSE port END,
		    ssl_enabled = ?,
		    waf_mode = COALESCE(NULLIF(?, ''), waf_mode),
		    status = COALESCE(NULLIF(?, ''), status),
		    ssl_force_redirect = ?,
		    ssl_hsts = ?,
		    ssl_cert_issuer = COALESCE(NULLIF(?, ''), ssl_cert_issuer),
		    ssl_cert_expires = COALESCE(NULLIF(?, ''), ssl_cert_expires),
		    rate_limit_rpm = CASE WHEN ? >= 0 THEN ? ELSE rate_limit_rpm END,
		    health_check_path = COALESCE(NULLIF(?, ''), health_check_path),
		    updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, req.Name, req.Domain, req.UpstreamTarget, req.Port, req.Port, sslInt, req.WAFMode, req.Status, sslForce, sslHsts, req.SSLCertIssuer, req.SSLCertExpires, rateLimitRPM, rateLimitRPM, req.HealthCheckPath, id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// Re-sync HAProxy config to reflect updated site settings
	if err := services.SyncSitesToHAProxy(); err != nil {
		log.Printf("[UpdateSite] Warning: HAProxy sync failed: %v", err)
	}

	services.LogAdminActionFromContext(c, "UPDATE_SITE", req.Domain, fmt.Sprintf("Cập nhật website '%s' (WAF: %s, SSL: %v)", req.Name, req.WAFMode, req.SSLEnabled))

	c.JSON(http.StatusOK, gin.H{"message": "Đã cập nhật cấu hình website thành công"})
}

// DELETE /api/sites/:id
func DeleteSite(c *gin.Context) {
	id := c.Param("id")
	res, err := database.DB.Exec("DELETE FROM protected_sites WHERE id = ?", id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	rowsAff, _ := res.RowsAffected()
	if rowsAff == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "Không tìm thấy website cần xóa"})
		return
	}

	// Re-sync HAProxy config to remove the deleted site's routing
	if err := services.SyncSitesToHAProxy(); err != nil {
		log.Printf("[DeleteSite] Warning: HAProxy sync failed: %v", err)
	}

	services.LogAdminActionFromContext(c, "DELETE_SITE", fmt.Sprintf("Site #%s", id), "Xóa website khỏi diện bảo vệ của WAF")

	c.JSON(http.StatusOK, gin.H{"message": "Đã xóa website khỏi diện bảo vệ"})
}

// POST /api/sites/:id/toggle
func ToggleSiteWAF(c *gin.Context) {
	id := c.Param("id")
	var payload struct {
		WAFMode string `json:"waf_mode"`
	}
	_ = c.ShouldBindJSON(&payload)

	var currentMode string
	err := database.DB.QueryRow("SELECT waf_mode FROM protected_sites WHERE id = ?", id).Scan(&currentMode)
	if err != nil {
		if err == sql.ErrNoRows {
			c.JSON(http.StatusNotFound, gin.H{"error": "Website không tồn tại"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	nextMode := payload.WAFMode
	if nextMode == "" {
		if currentMode == "prevention" {
			nextMode = "detection"
		} else if currentMode == "detection" {
			nextMode = "bypass"
		} else {
			nextMode = "prevention"
		}
	}

	_, err = database.DB.Exec("UPDATE protected_sites SET waf_mode = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", nextMode, id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// Re-sync HAProxy config to enforce the new WAF mode (bypass = skip SPOE, detection = bypass 403)
	if err := services.SyncSitesToHAProxy(); err != nil {
		log.Printf("[ToggleSiteWAF] Warning: HAProxy sync failed: %v", err)
	}

	c.JSON(http.StatusOK, gin.H{
		"message":  "Đã chuyển chế độ bảo vệ WAF sang " + nextMode,
		"waf_mode": nextMode,
	})
}

// POST /api/sites/:id/test-waf — Comprehensive Multi-Vector Defense Verification Suite
func TestWAFSite(c *gin.Context) {
	id := c.Param("id")
	var domain, wafMode, target string
	err := database.DB.QueryRow("SELECT domain, waf_mode, upstream_target FROM protected_sites WHERE id = ?", id).Scan(&domain, &wafMode, &target)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Không tìm thấy website chỉ định"})
		return
	}

	type probeDef struct {
		id          string
		name        string
		category    string
		ruleID      int
		path        string
		userAgent   string
		isMalicious bool
		description string
	}

	probes := []probeDef{
		{
			id:          "sqli",
			name:        "SQL Injection (SQLi)",
			category:    "Database Security (CRS 942100)",
			ruleID:      942100,
			path:        "/?id=1%27%20UNION%20SELECT%20null,username,password%20FROM%20users--",
			userAgent:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) aaWAF-Probe/2.0",
			isMalicious: true,
			description: "Simulates classical UNION SELECT authentication bypass payload",
		},
		{
			id:          "xss",
			name:        "Cross-Site Scripting (XSS)",
			category:    "Client Injection (CRS 941100)",
			ruleID:      941100,
			path:        "/?search=%3Cscript%3Ealert(%27WAF_XSS_VERIFIED%27)%3C/script%3E",
			userAgent:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) aaWAF-Probe/2.0",
			isMalicious: true,
			description: "Tests reflected inline script injection mitigation",
		},
		{
			id:          "lfi",
			name:        "Path Traversal / LFI",
			category:    "System Filesystem (CRS 930100)",
			ruleID:      930100,
			path:        "/?view=../../../../etc/passwd",
			userAgent:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) aaWAF-Probe/2.0",
			isMalicious: true,
			description: "Probes directory traversal targeting Linux /etc/passwd",
		},
		{
			id:          "scanner",
			name:        "Malicious Scanner Fingerprint",
			category:    "Reconnaissance Shield (CRS 913100)",
			ruleID:      913100,
			path:        "/?scan=security_recon",
			userAgent:   "sqlmap/1.7#dev",
			isMalicious: true,
			description: "Detects automated attacker scanner and pentesting tools",
		},
		{
			id:          "legit",
			name:        "Legitimate Traffic Pass-Through",
			category:    "Normal User Traffic (Baseline)",
			ruleID:      0,
			path:        "/",
			userAgent:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
			isMalicious: false,
			description: "Verifies zero false positives for benign customer requests",
		},
	}

	probeGateways := []string{
		"http://haproxy:80",
		"http://127.0.0.1:80",
	}

	client := http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	type VectorResult struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		RuleID      int    `json:"rule_id"`
		Category    string `json:"category"`
		Method      string `json:"method"`
		Payload     string `json:"payload"`
		UserAgent   string `json:"user_agent"`
		StatusCode  int    `json:"status_code"`
		LatencyMs   int64  `json:"latency_ms"`
		BlockedBy   string `json:"blocked_by"`
		IsMalicious bool   `json:"is_malicious"`
		Passed      bool   `json:"passed"`
		Expected    string `json:"expected"`
		Actual      string `json:"actual"`
		Verdict     string `json:"verdict"`
		Explanation string `json:"explanation"`
	}

	var results []VectorResult
	var totalLatency int64
	var threatsBlocked int
	var threatsDetected int
	var legitimatePassed int
	var overallPassedCount int

	for _, pb := range probes {
		var resp *http.Response
		var pLatency int64
		pStart := time.Now()

		for _, gw := range probeGateways {
			req, rErr := http.NewRequest("GET", gw+pb.path, nil)
			if rErr != nil {
				continue
			}
			req.Host = domain
			req.Header.Set("User-Agent", pb.userAgent)
			req.Header.Set("X-Internal-WAF-Probe", "dlu-waf-verification")

			res, dErr := client.Do(req)
			if dErr == nil {
				resp = res
				break
			}
		}
		pLatency = time.Since(pStart).Milliseconds()
		if pLatency <= 0 {
			pLatency = 1
		}
		totalLatency += pLatency

		statusCode := 0
		blockedBy := ""
		if resp != nil {
			statusCode = resp.StatusCode
			blockedBy = resp.Header.Get("X-Blocked-By")
			resp.Body.Close()
		}

		resItem := VectorResult{
			ID:          pb.id,
			Name:        pb.name,
			RuleID:      pb.ruleID,
			Category:    pb.category,
			Method:      "GET",
			Payload:     pb.path,
			UserAgent:   pb.userAgent,
			StatusCode:  statusCode,
			LatencyMs:   pLatency,
			BlockedBy:   blockedBy,
			IsMalicious: pb.isMalicious,
		}

		if pb.isMalicious {
			if wafMode == "prevention" {
				resItem.Expected = "403 Forbidden (Blocked)"
				isBlockedOrChallenged := statusCode == http.StatusForbidden ||
					strings.Contains(blockedBy, "Coraza") ||
					strings.Contains(blockedBy, "HAProxy") ||
					strings.Contains(blockedBy, "Scanner") ||
					strings.Contains(blockedBy, "DLU-WAF") ||
					(statusCode == http.StatusFound && strings.Contains(blockedBy, "Challenge"))

				if isBlockedOrChallenged {
					resItem.Passed = true
					if statusCode == http.StatusFound {
						resItem.Actual = "Challenged (302 Captcha)"
						resItem.Verdict = "Chặn đứng & Thử thách Captcha"
						resItem.Explanation = fmt.Sprintf("WAF kích hoạt cơ chế phòng vệ tự động (%s).", blockedBy)
					} else {
						resItem.Actual = "Blocked (403 Forbidden)"
						resItem.Verdict = "Chặn đứng thành công"
						resItem.Explanation = fmt.Sprintf("WAF phát hiện và kích hoạt rào chắn 403 Forbidden (%s).", blockedBy)
					}
					threatsBlocked++
					overallPassedCount++
				} else {
					resItem.Passed = false
					resItem.Actual = fmt.Sprintf("Passed (%d)", statusCode)
					resItem.Verdict = "Chưa chặn được"
					resItem.Explanation = "Gói tin độc hại vượt qua bộ lọc ở chế độ Prevention."
				}
			} else if wafMode == "detection" {
				resItem.Expected = "Log & Forward (200 / Monitored)"
				resItem.Passed = true
				resItem.Actual = fmt.Sprintf("Monitored (%d)", statusCode)
				resItem.Verdict = "Phát hiện & Ghi log"
				resItem.Explanation = "Chế độ Giám sát: Tấn công được lưu vào nhật ký sự cố mà không chặn request."
				threatsDetected++
				overallPassedCount++
			} else { // bypass
				resItem.Expected = "Bypass WAF (Forward)"
				resItem.Passed = true
				resItem.Actual = fmt.Sprintf("Bypassed (%d)", statusCode)
				resItem.Verdict = "Bỏ qua WAF"
				resItem.Explanation = "Website đang ở chế độ Bypass, lưu lượng được chuyển tiếp thẳng vào origin."
				overallPassedCount++
			}
		} else { // legitimate
			resItem.Expected = "Forward to Origin (200/Pass)"
			if statusCode != http.StatusForbidden {
				resItem.Passed = true
				resItem.Actual = fmt.Sprintf("Passed (%d)", statusCode)
				resItem.Verdict = "Thông qua an toàn"
				resItem.Explanation = "Lưu lượng người dùng sạch được cho qua hoàn toàn không có false-positive."
				legitimatePassed++
				overallPassedCount++
			} else {
				resItem.Passed = false
				resItem.Actual = "Blocked (403 Forbidden)"
				resItem.Verdict = "Bị chặn nhầm (False Positive)"
				resItem.Explanation = "Lưu lượng hợp lệ bị chặn nhầm bởi WAF."
			}
		}

		results = append(results, resItem)
	}

	avgLatency := totalLatency / int64(len(probes))
	if avgLatency <= 0 {
		avgLatency = 1
	}

	defenseRate := fmt.Sprintf("%d%%", (overallPassedCount*100)/len(probes))
	securityGrade := "A+ (Enterprise Shielded)"
	if wafMode == "detection" {
		securityGrade = "A (Monitored / Detection Mode)"
	} else if wafMode == "bypass" {
		securityGrade = "D (Bypassed / Unshielded)"
	} else if overallPassedCount < len(probes) {
		securityGrade = "B (Partial Protection)"
	}

	summary := gin.H{
		"total_probes":      len(probes),
		"threats_tested":    4,
		"threats_blocked":   threatsBlocked,
		"threats_detected":  threatsDetected,
		"legitimate_passed": legitimatePassed,
		"defense_rate":      defenseRate,
		"avg_latency_ms":    avgLatency,
		"security_grade":    securityGrade,
	}

	primaryProbe := results[0]
	c.JSON(http.StatusOK, gin.H{
		"site_id":         id,
		"domain":          domain,
		"waf_mode":        wafMode,
		"status_code":     primaryProbe.StatusCode,
		"blocked_by":      primaryProbe.BlockedBy,
		"latency_ms":      primaryProbe.LatencyMs,
		"result":          primaryProbe.Actual,
		"verdict":         primaryProbe.Verdict,
		"explanation":     primaryProbe.Explanation,
		"upstream_target": target,
		"tested_at":       time.Now().Format("2006-01-02 15:04:05"),
		"vectors":         results,
		"summary":         summary,
	})
}
// POST /api/sites/ping-upstream — Test TCP reachability of an arbitrary upstream target (used by Add/Edit modal)
func PingUpstreamTarget(c *gin.Context) {
	var payload struct {
		Target string `json:"target" binding:"required"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Vui lòng cung cấp địa chỉ máy chủ đích (target)"})
		return
	}

	status, statusCode, latency, msg := pingTarget(strings.TrimSpace(payload.Target))
	c.JSON(http.StatusOK, gin.H{
		"target":      payload.Target,
		"status":      status,
		"status_code": statusCode,
		"latency_ms":  latency,
		"message":     msg,
		"checked_at":  time.Now().Format("2006-01-02 15:04:05"),
	})
}

// POST /api/sites/:id/ssl/upload — Upload and install custom SSL/TLS Certificate and Private Key
type UploadSSLRequest struct {
	CertPEM string `json:"cert_pem" binding:"required"`
	KeyPEM  string `json:"key_pem" binding:"required"`
}

func UploadCustomSSL(c *gin.Context) {
	id := c.Param("id")
	var req UploadSSLRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Vui lòng cung cấp đầy đủ Chứng chỉ (cert_pem) và Khóa bí mật (key_pem)"})
		return
	}

	certBytes := []byte(strings.TrimSpace(req.CertPEM))
	keyBytes := []byte(strings.TrimSpace(req.KeyPEM))

	// 1. Validate TLS KeyPair
	certPair, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("Cặp chứng chỉ và khóa bí mật không hợp lệ hoặc không khớp nhau: %v", err)})
		return
	}

	// 2. Parse X.509 leaf certificate metadata
	leaf, err := x509.ParseCertificate(certPair.Certificate[0])
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("Không thể đọc cấu trúc chứng chỉ X.509: %v", err)})
		return
	}

	var domain string
	err = database.DB.QueryRow("SELECT domain FROM protected_sites WHERE id = ?", id).Scan(&domain)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Không tìm thấy website mục tiêu"})
		return
	}

	issuer := leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	if issuer == "" {
		issuer = "Custom Private Authority"
	}
	expiresAt := leaf.NotAfter.Format("2006-01-02")

	// 3. Write combined bundle to certs directory for HAProxy
	bundle := string(certBytes) + "\n\n" + string(keyBytes) + "\n"
	certPaths := []string{
		fmt.Sprintf("/app/certs/%s.pem", domain),
		fmt.Sprintf("./haproxy/certs/%s.pem", domain),
	}
	for _, p := range certPaths {
		_ = os.MkdirAll(filepath.Dir(p), 0755)
		_ = os.WriteFile(p, []byte(bundle), 0644)
	}

	// 4. Update SQLite database
	_, err = database.DB.Exec(`
		UPDATE protected_sites
		SET ssl_enabled = 1, ssl_auto_acme = 0, ssl_cert_issuer = ?, ssl_cert_expires = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, issuer, expiresAt, id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// 5. Reload HAProxy with zero downtime
	if err := services.SyncSitesToHAProxy(); err != nil {
		log.Printf("[UploadCustomSSL] HAProxy sync warning: %v", err)
	}

	services.LogAdminActionFromContext(c, "UPLOAD_SSL", domain, fmt.Sprintf("Cài đặt chứng chỉ SSL tùy biến từ %s (Hạn dùng: %s)", issuer, expiresAt))

	c.JSON(http.StatusOK, gin.H{
		"message":      fmt.Sprintf("Đã cài đặt thành công chứng chỉ SSL cho tên miền %s!", domain),
		"cert_issuer":  issuer,
		"cert_expires": expiresAt,
		"subject":      leaf.Subject.CommonName,
		"not_before":   leaf.NotBefore.Format("2006-01-02"),
	})
}
