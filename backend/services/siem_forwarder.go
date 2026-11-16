package services

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
	"waf-backend/database"
)

var (
	siemQueue   = make(chan database.AttackLog, 1000)
	siemMu      sync.RWMutex
	siemCurrent database.SIEMConfig
	siemOnce    sync.Once
)

// InitSIEMForwarder starts the background queue worker
func InitSIEMForwarder() {
	siemOnce.Do(func() {
		LoadSIEMConfig()
		go siemWorker()
	})
}

// LoadSIEMConfig reads active SIEM configuration from SQLite
func LoadSIEMConfig() {
	siemMu.Lock()
	defer siemMu.Unlock()

	if database.DB == nil {
		return
	}

	var cfg database.SIEMConfig
	err := database.DB.QueryRow(`
		SELECT id, server_host, server_port, protocol, format, min_severity, enabled, updated_at
		FROM siem_configs
		ORDER BY id DESC LIMIT 1
	`).Scan(&cfg.ID, &cfg.ServerHost, &cfg.ServerPort, &cfg.Protocol, &cfg.Format, &cfg.MinSeverity, &cfg.Enabled, &cfg.UpdatedAt)

	if err == nil {
		siemCurrent = cfg
		log.Printf("📡 [SIEM Forwarder] Config loaded: %s:%d (%s - %s) Enabled: %v", cfg.ServerHost, cfg.ServerPort, cfg.Protocol, cfg.Format, cfg.Enabled)
	}
}

// ForwardAttackLogToSIEM queues attack log for non-blocking asynchronous transmission
func ForwardAttackLogToSIEM(logItem database.AttackLog) {
	InitSIEMForwarder()

	siemMu.RLock()
	cfg := siemCurrent
	siemMu.RUnlock()

	if !cfg.Enabled || cfg.ServerHost == "" || cfg.ServerPort <= 0 {
		return
	}

	select {
	case siemQueue <- logItem:
	default:
		// Drop log if queue is full to prevent memory leak
	}
}

func siemWorker() {
	for logItem := range siemQueue {
		siemMu.RLock()
		cfg := siemCurrent
		siemMu.RUnlock()

		if !cfg.Enabled {
			continue
		}

		// Filter by min severity
		if cfg.MinSeverity == "CRITICAL" && !strings.Contains(strings.ToUpper(logItem.AttackType), "INJECTION") && !strings.Contains(strings.ToUpper(logItem.AttackType), "RCE") {
			continue
		}

		var payload []byte
		if cfg.Format == "json_rfc5424" {
			cleanDomain := strings.ToLower(strings.ReplaceAll(logItem.TargetHost, ":", "_"))
			if cleanDomain == "" {
				cleanDomain = "default"
			}
			data, err := json.Marshal(map[string]interface{}{
				"version":       "1",
				"timestamp":     logItem.Timestamp,
				"facility":      "security",
				"app_name":      "DLU WAF",
				"site_domain":   logItem.TargetHost,
				"target_host":   logItem.TargetHost,
				"src_ip":        logItem.ClientIP,
				"client_ip":     logItem.ClientIP,
				"geo_country":   logItem.Country,
				"geo_city":      logItem.City,
				"geo_flag":      logItem.Flag,
				"uri":           logItem.URI,
				"method":        logItem.Method,
				"user_agent":    logItem.UserAgent,
				"attack_type":   logItem.AttackType,
				"rule_id":       logItem.RuleID,
				"rule_msg":      logItem.RuleMsg,
				"action":        logItem.Action,
				"status":        logItem.Status,
				"raw_payload":   logItem.RawPayload,
				"elk_index":     fmt.Sprintf("dlu-waf-logs-%s", cleanDomain),
			})
			if err == nil {
				payload = append(data, '\n')
			}
		} else {
			// CEF:0|DLU WAF|Enterprise WAF|2.0|RuleID|AttackType|Severity|extension
			cef := fmt.Sprintf(
				"CEF:0|DLU WAF|Enterprise WAF|2.0|%d|%s|8|src=%s dst=%s cs1=%s cs1Label=SiteDomain request=%s requestMethod=%s act=%s msg=%s cs2=%s cs2Label=Country cs3=%s cs3Label=City\n",
				logItem.RuleID, logItem.AttackType, logItem.ClientIP, logItem.TargetHost, logItem.TargetHost, logItem.URI, logItem.Method, logItem.Action, logItem.RuleMsg, logItem.Country, logItem.City,
			)
			payload = []byte(cef)
		}

		if len(payload) > 0 {
			targetAddr := fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.ServerPort)
			if strings.ToLower(cfg.Protocol) == "tcp" {
				conn, err := net.DialTimeout("tcp", targetAddr, 2*time.Second)
				if err == nil {
					_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
					_, _ = conn.Write(payload)
					_ = conn.Close()
				}
			} else {
				conn, err := net.DialTimeout("udp", targetAddr, 2*time.Second)
				if err == nil {
					_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
					_, _ = conn.Write(payload)
					_ = conn.Close()
				}
			}
		}
	}
}

// TestSIEMConnection sends a test heartbeat message to verify SIEM target availability
func TestSIEMConnection(host string, port int, protocol string, format string) error {
	addr := fmt.Sprintf("%s:%d", host, port)
	testMsg := []byte(fmt.Sprintf("CEF:0|DLU WAF|Enterprise WAF|2.0|0|Heartbeat Test|1|msg=DLU WAF SOC SIEM Connection Verified Successfully timestamp=%s\n", time.Now().Format(time.RFC3339)))
	if format == "json_rfc5424" {
		testMsg = []byte(fmt.Sprintf("{\"event\":\"HEARTBEAT\",\"app\":\"DLU WAF\",\"status\":\"VERIFIED\",\"timestamp\":\"%s\"}\n", time.Now().Format(time.RFC3339)))
	}

	proto := strings.ToLower(protocol)
	if proto != "tcp" {
		proto = "udp"
	}

	conn, err := net.DialTimeout(proto, addr, 3*time.Second)
	if err != nil {
		return fmt.Errorf("không thể kết nối tới máy chủ SIEM %s (%s): %w", addr, proto, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(testMsg); err != nil {
		return fmt.Errorf("lỗi khi gửi bản tin kiểm thử: %w", err)
	}

	return nil
}
