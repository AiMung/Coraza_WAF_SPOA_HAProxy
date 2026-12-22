package handlers

import (
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
	"waf-backend/database"
	"waf-backend/services"

	"github.com/gin-gonic/gin"
)

var metricsStartTime = time.Now()

func isInternalMetricsClient(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

// PrometheusMetricsHandler exposes real-time DLU WAF telemetry at GET /metrics for Prometheus & Grafana.
// Hardened: allowed only from loopback/private RFC1918 networks or with valid Basic Auth (METRICS_USER / METRICS_PASSWORD).
func PrometheusMetricsHandler(c *gin.Context) {
	reqUser := os.Getenv("METRICS_USER")
	reqPass := os.Getenv("METRICS_PASSWORD")
	authorized := false

	if reqUser != "" && reqPass != "" {
		u, p, ok := c.Request.BasicAuth()
		if ok &&
			subtle.ConstantTimeCompare([]byte(u), []byte(reqUser)) == 1 &&
			subtle.ConstantTimeCompare([]byte(p), []byte(reqPass)) == 1 {
			authorized = true
		}
	}

	if !authorized && !isInternalMetricsClient(c.ClientIP()) {
		c.Header("WWW-Authenticate", `Basic realm="DLU WAF Metrics"`)
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": "Truy cập /metrics bị từ chối: chỉ cho phép mạng nội bộ (LAN/Docker) hoặc Basic Auth hợp lệ.",
		})
		return
	}
	var totalAttacks, blocked403, blocked429, activeSites, customRules, ipBlacklist, ipWhitelist, exclusions int64
	if database.DB != nil {
		_ = database.DB.QueryRow("SELECT COUNT(*) FROM attack_logs").Scan(&totalAttacks)
		_ = database.DB.QueryRow("SELECT COUNT(*) FROM attack_logs WHERE status = 403").Scan(&blocked403)
		_ = database.DB.QueryRow("SELECT COUNT(*) FROM attack_logs WHERE status = 429").Scan(&blocked429)
		_ = database.DB.QueryRow("SELECT COUNT(*) FROM protected_sites WHERE status = 'active'").Scan(&activeSites)
		_ = database.DB.QueryRow("SELECT COUNT(*) FROM custom_rules WHERE enabled = 1").Scan(&customRules)
		_ = database.DB.QueryRow("SELECT COUNT(*) FROM ip_rules WHERE rule_type = 'blacklist'").Scan(&ipBlacklist)
		_ = database.DB.QueryRow("SELECT COUNT(*) FROM ip_rules WHERE rule_type = 'whitelist'").Scan(&ipWhitelist)
		_ = database.DB.QueryRow("SELECT COUNT(*) FROM rule_exclusions WHERE enabled = 1").Scan(&exclusions)
	}

	sys := services.GetRealSystemMetrics(metricsStartTime)
	var sb strings.Builder
	sb.WriteString("# HELP dlu_waf_attacks_total Total attack events captured by DLU WAF\n")
	sb.WriteString("# TYPE dlu_waf_attacks_total counter\n")
	sb.WriteString(fmt.Sprintf("dlu_waf_attacks_total %d\n", totalAttacks))

	sb.WriteString("# HELP dlu_waf_blocked_requests_total Total blocked HTTP requests split by status code\n")
	sb.WriteString("# TYPE dlu_waf_blocked_requests_total counter\n")
	sb.WriteString(fmt.Sprintf("dlu_waf_blocked_requests_total{status=\"403\"} %d\n", blocked403))
	sb.WriteString(fmt.Sprintf("dlu_waf_blocked_requests_total{status=\"429\"} %d\n", blocked429))

	sb.WriteString("# HELP dlu_waf_protected_sites_active Number of active protected virtual hosts\n")
	sb.WriteString("# TYPE dlu_waf_protected_sites_active gauge\n")
	sb.WriteString(fmt.Sprintf("dlu_waf_protected_sites_active %d\n", activeSites))

	sb.WriteString("# HELP dlu_waf_custom_rules_enabled Number of enabled custom ModSecurity/Coraza rules\n")
	sb.WriteString("# TYPE dlu_waf_custom_rules_enabled gauge\n")
	sb.WriteString(fmt.Sprintf("dlu_waf_custom_rules_enabled %d\n", customRules))

	sb.WriteString("# HELP dlu_waf_ip_rules_total Number of active IP access control rules\n")
	sb.WriteString("# TYPE dlu_waf_ip_rules_total gauge\n")
	sb.WriteString(fmt.Sprintf("dlu_waf_ip_rules_total{type=\"blacklist\"} %d\n", ipBlacklist))
	sb.WriteString(fmt.Sprintf("dlu_waf_ip_rules_total{type=\"whitelist\"} %d\n", ipWhitelist))

	sb.WriteString("# HELP dlu_waf_rule_exclusions_enabled Number of enabled CRS false-positive exclusions\n")
	sb.WriteString("# TYPE dlu_waf_rule_exclusions_enabled gauge\n")
	sb.WriteString(fmt.Sprintf("dlu_waf_rule_exclusions_enabled %d\n", exclusions))

	sb.WriteString("# HELP dlu_waf_host_cpu_percent Host CPU utilization percent\n")
	sb.WriteString("# TYPE dlu_waf_host_cpu_percent gauge\n")
	sb.WriteString(fmt.Sprintf("dlu_waf_host_cpu_percent %.2f\n", sys.CPUPercent))

	sb.WriteString("# HELP dlu_waf_host_memory_percent Host memory utilization percent\n")
	sb.WriteString("# TYPE dlu_waf_host_memory_percent gauge\n")
	sb.WriteString(fmt.Sprintf("dlu_waf_host_memory_percent %.2f\n", sys.MemPercent))

	c.Data(http.StatusOK, "text/plain; version=0.0.4; charset=utf-8", []byte(sb.String()))
}
