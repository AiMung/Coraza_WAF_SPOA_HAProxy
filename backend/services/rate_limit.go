package services

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
	"waf-backend/database"
)

type ipBucket struct {
	count     int
	resetTime time.Time
}

var (
	rateMu      sync.Mutex
	ipBuckets   = make(map[string]*ipBucket)
	rateRules   []database.RateLimitRule
	rulesLoaded bool
)

// LoadRateLimitRules loads active rate limiting policies from database
func LoadRateLimitRules() {
	rateMu.Lock()
	defer rateMu.Unlock()

	if database.DB == nil {
		return
	}

	rows, err := database.DB.Query(`
		SELECT id, name, target_path, limit_reqs, window_secs, action, enabled, created_at
		FROM rate_limit_rules
		WHERE enabled = 1
		ORDER BY id ASC
	`)
	if err != nil {
		return
	}
	defer rows.Close()

	var loaded []database.RateLimitRule
	for rows.Next() {
		var r database.RateLimitRule
		if err := rows.Scan(&r.ID, &r.Name, &r.TargetPath, &r.LimitReqs, &r.WindowSecs, &r.Action, &r.Enabled, &r.CreatedAt); err == nil {
			loaded = append(loaded, r)
		}
	}

	rateRules = loaded
	rulesLoaded = true
	log.Printf("🚦 [Rate Limit] Loaded %d active rate limiting policies", len(rateRules))
}

// InspectRateLimit evaluates incoming request against rate limiting policies
// Returns: allowed (bool), action (string), message (string)
func InspectRateLimit(clientIP, path string) (bool, string, string) {
	if !rulesLoaded {
		LoadRateLimitRules()
	}

	rateMu.Lock()
	defer rateMu.Unlock()

	if len(rateRules) == 0 {
		return true, "allow", ""
	}

	now := time.Now()

	for _, rule := range rateRules {
		if rule.TargetPath != "/" && !strings.HasPrefix(path, rule.TargetPath) {
			continue
		}

		key := fmt.Sprintf("%s:%s", clientIP, rule.TargetPath)
		b, exists := ipBuckets[key]
		if !exists || now.After(b.resetTime) {
			ipBuckets[key] = &ipBucket{
				count:     1,
				resetTime: now.Add(time.Duration(rule.WindowSecs) * time.Second),
			}
			continue
		}

		b.count++
		if b.count > rule.LimitReqs {
			// Trigger penalty action
			duration := "15m"
			if rule.Action == "block_1h" {
				duration = "1h"
			}

			// Autonomous Auto-Ban into Blacklist if action is block
			if rule.Action == "block_15m" || rule.Action == "block_1h" {
				go func(ip, dur, ruleName, targetPath string) {
					reason := fmt.Sprintf("Tự động khóa %s do vi phạm Rate Limit [%s] trên %s", dur, ruleName, targetPath)
					expTime := ParseDurationToExpiration(dur)
					var expStr *string
					if expTime != nil {
						s := expTime.Format(time.RFC3339)
						expStr = &s
					}
					_, _ = database.DB.Exec(`
						INSERT INTO ip_rules (ip, rule_type, reason, created_at, expires_at)
						VALUES (?, 'blacklist', ?, ?, ?)
						ON CONFLICT(ip) DO UPDATE SET rule_type='blacklist', reason=excluded.reason, expires_at=excluded.expires_at
					`, ip, reason, VietnamNowRFC3339(), expStr)
					_ = SyncIPRulesToFile()
					BroadcastIPRulesUpdated("blacklist", ip)
				}(clientIP, duration, rule.Name, rule.TargetPath)

				return false, rule.Action, fmt.Sprintf("IP %s bị khóa %s do gửi quá %d yêu cầu trong %d giây", clientIP, duration, rule.LimitReqs, rule.WindowSecs)
			}

			return false, "http_429", fmt.Sprintf("Vượt quá ngưỡng %d yêu cầu trong %d giây", rule.LimitReqs, rule.WindowSecs)
		}
	}

	return true, "allow", ""
}
