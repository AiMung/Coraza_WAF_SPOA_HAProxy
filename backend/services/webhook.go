package services

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
	"waf-backend/database"
)

type WebhookConfig struct {
	DiscordURL     string `json:"discord_url"`
	DiscordEnabled bool   `json:"discord_enabled"`
	SlackURL       string `json:"slack_url"`
	SlackEnabled   bool   `json:"slack_enabled"`
}

var (
	webhookMu     sync.RWMutex
	webhookConfig WebhookConfig
	webhookClient = &http.Client{Timeout: 8 * time.Second}
)

func LoadWebhookConfig() {
	webhookMu.Lock()
	defer webhookMu.Unlock()

	var discordURL, discordEnabled, slackURL, slackEnabled string
	_ = database.DB.QueryRow("SELECT value FROM settings WHERE key = 'webhook_discord_url'").Scan(&discordURL)
	_ = database.DB.QueryRow("SELECT value FROM settings WHERE key = 'webhook_discord_enabled'").Scan(&discordEnabled)
	_ = database.DB.QueryRow("SELECT value FROM settings WHERE key = 'webhook_slack_url'").Scan(&slackURL)
	_ = database.DB.QueryRow("SELECT value FROM settings WHERE key = 'webhook_slack_enabled'").Scan(&slackEnabled)

	webhookConfig = WebhookConfig{
		DiscordURL:     discordURL,
		DiscordEnabled: discordEnabled == "true",
		SlackURL:       slackURL,
		SlackEnabled:   slackEnabled == "true",
	}
}

func GetWebhookConfig() WebhookConfig {
	webhookMu.RLock()
	defer webhookMu.RUnlock()
	return webhookConfig
}

func SaveWebhookConfig(cfg WebhookConfig) error {
	webhookMu.Lock()
	defer webhookMu.Unlock()

	dEnabledStr := "false"
	if cfg.DiscordEnabled {
		dEnabledStr = "true"
	}
	sEnabledStr := "false"
	if cfg.SlackEnabled {
		sEnabledStr = "true"
	}

	queries := []struct {
		k, v string
	}{
		{"webhook_discord_url", strings.TrimSpace(cfg.DiscordURL)},
		{"webhook_discord_enabled", dEnabledStr},
		{"webhook_slack_url", strings.TrimSpace(cfg.SlackURL)},
		{"webhook_slack_enabled", sEnabledStr},
	}

	for _, q := range queries {
		_, err := database.DB.Exec(
			"INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
			q.k, q.v,
		)
		if err != nil {
			return err
		}
	}

	webhookConfig = cfg
	return nil
}

// SendDiscordAlert sends a rich embed payload to a Discord webhook
func SendDiscordAlert(webhookURL string, logItem database.AttackLog) error {
	if strings.TrimSpace(webhookURL) == "" {
		return fmt.Errorf("discord webhook URL is empty")
	}

	geo := LookupGeoIP(logItem.ClientIP)
	geoStr := fmt.Sprintf("%s %s", geo.Flag, geo.Country)
	if strings.TrimSpace(geoStr) == "" {
		geoStr = "Unknown"
	}

	payload := map[string]interface{}{
		"username":   "DLU WAF Enterprise SOC",
		"avatar_url": "https://raw.githubusercontent.com/corazawaf/coraza/main/docs/static/img/coraza.png",
		"embeds": []map[string]interface{}{
			{
				"title":       "🚨 [CORAZA WAF ALERT] Phát Hiện Tấn Công Độc Hại!",
				"description": fmt.Sprintf("Hệ thống WAF hai tầng (HAProxy Fast-Path + Coraza SPOA Layer 7) vừa phát hiện và triệt tiêu một hành vi xâm phạm an ninh."),
				"color":       14423100, // #DC2626 Dark Red
				"fields": []map[string]interface{}{
					{"name": "🎯 Loại Tấn Công", "value": fmt.Sprintf("`%s`", logItem.AttackType), "inline": true},
					{"name": "🌐 Địa Chỉ IP", "value": fmt.Sprintf("`%s` (%s)", logItem.ClientIP, geoStr), "inline": true},
					{"name": "⛔ Hành Động", "value": fmt.Sprintf("**%s** (403 Forbidden)", logItem.Action), "inline": true},
					{"name": "🛡️ Rule ID & Msg", "value": fmt.Sprintf("`Rule %d`: %s", logItem.RuleID, logItem.RuleMsg), "inline": false},
					{"name": "🔗 Yêu Cầu (HTTP)", "value": fmt.Sprintf("`%s %s`", logItem.Method, logItem.URI), "inline": false},
					{"name": "🕒 Thời Gian Ghi Nhận", "value": logItem.Timestamp, "inline": true},
					{"name": "🏢 Phòng Tuyến", "value": "Coraza SPOA v4 + HAProxy", "inline": true},
				},
				"footer": map[string]interface{}{
					"text": "DLU WAF Enterprise Cybersecurity Center · ISO 27001 / SOC 2 Ready",
				},
			},
		},
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	resp, err := webhookClient.Post(webhookURL, "application/json", bytes.NewBuffer(bodyBytes))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("discord returned status %d", resp.StatusCode)
	}
	return nil
}

// SendSlackAlert sends a formatted message to a Slack incoming webhook
func SendSlackAlert(webhookURL string, logItem database.AttackLog) error {
	if strings.TrimSpace(webhookURL) == "" {
		return fmt.Errorf("slack webhook URL is empty")
	}

	geo := LookupGeoIP(logItem.ClientIP)
	geoStr := fmt.Sprintf("%s %s", geo.Flag, geo.Country)
	if strings.TrimSpace(geoStr) == "" {
		geoStr = "Unknown"
	}

	payload := map[string]interface{}{
		"text": fmt.Sprintf("🚨 *[DLU WAF ALERT]* Phát hiện tấn công `%s` từ IP `%s` (%s)", logItem.AttackType, logItem.ClientIP, geoStr),
		"attachments": []map[string]interface{}{
			{
				"color": "#DC2626",
				"fields": []map[string]interface{}{
					{"title": "Loại tấn công", "value": logItem.AttackType, "short": true},
					{"title": "IP Nguồn", "value": fmt.Sprintf("%s (%s)", logItem.ClientIP, geoStr), "short": true},
					{"title": "Hành động", "value": fmt.Sprintf("%s (403 Forbidden)", logItem.Action), "short": true},
					{"title": "Rule ID", "value": fmt.Sprintf("%d", logItem.RuleID), "short": true},
					{"title": "Quy tắc vi phạm", "value": logItem.RuleMsg, "short": false},
					{"title": "HTTP Request", "value": fmt.Sprintf("%s %s", logItem.Method, logItem.URI), "short": false},
					{"title": "Thời gian", "value": logItem.Timestamp, "short": true},
					{"title": "Hệ thống bảo vệ", "value": "Coraza SPOA Layer 7 + HAProxy Gateway", "short": true},
				},
				"footer": "DLU WAF Enterprise Cybersecurity Center",
			},
		},
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	resp, err := webhookClient.Post(webhookURL, "application/json", bytes.NewBuffer(bodyBytes))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("slack returned status %d", resp.StatusCode)
	}
	return nil
}

// SendTestDiscord sends a test verification card to Discord
func SendTestDiscord(webhookURL string) error {
	if strings.TrimSpace(webhookURL) == "" {
		return fmt.Errorf("vui lòng nhập Discord Webhook URL")
	}

	payload := map[string]interface{}{
		"username":   "DLU WAF Enterprise SOC",
		"avatar_url": "https://raw.githubusercontent.com/corazawaf/coraza/main/docs/static/img/coraza.png",
		"embeds": []map[string]interface{}{
			{
				"title":       "✅ [DLU WAF Webhook] Kết Nối Discord Thành Công!",
				"description": "Kênh thông báo Discord đã được tích hợp thành công với cụm Tường lửa Coraza SPOA WAF + HAProxy Enterprise. Các bản tin cảnh báo mối đe dọa an ninh mạng sẽ được đồng bộ theo thời gian thực.",
				"color":       3066993, // #2ECC71 Green
				"fields": []map[string]interface{}{
					{"name": "Trạng Thái", "value": "🟢 Hoạt Động (Healthy)", "inline": true},
					{"name": "Tiêu Chuẩn", "value": "SOC 2 Type II / ISO 27001", "inline": true},
					{"name": "Thời Gian", "value": time.Now().Format("2006-01-02 15:04:05"), "inline": true},
				},
				"footer": map[string]interface{}{
					"text": "DLU WAF Enterprise Cybersecurity Center",
				},
			},
		},
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	resp, err := webhookClient.Post(webhookURL, "application/json", bytes.NewBuffer(bodyBytes))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("discord trả về mã HTTP %d", resp.StatusCode)
	}
	return nil
}

// SendTestSlack sends a test verification message to Slack
func SendTestSlack(webhookURL string) error {
	if strings.TrimSpace(webhookURL) == "" {
		return fmt.Errorf("vui lòng nhập Slack Webhook URL")
	}

	payload := map[string]interface{}{
		"text": "✅ *[DLU WAF Webhook]* Kết nối thành công tới kênh Slack! Hệ thống cảnh báo tự động sẵn sàng tiếp nhận sự kiện an ninh từ Coraza WAF SPOA.",
		"attachments": []map[string]interface{}{
			{
				"color": "#10B981",
				"fields": []map[string]interface{}{
					{"title": "Trạng thái", "value": "🟢 Đang trực tuyến", "short": true},
					{"title": "Cơ chế bảo vệ", "value": "Two-Tier Enforcement", "short": true},
				},
				"footer": "DLU WAF Enterprise Cybersecurity Center",
			},
		},
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	resp, err := webhookClient.Post(webhookURL, "application/json", bytes.NewBuffer(bodyBytes))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("slack trả về mã HTTP %d", resp.StatusCode)
	}
	return nil
}

// DispatchWebhooks dispatches the attack alert to Discord and Slack asynchronously
func DispatchWebhooks(logItem database.AttackLog) {
	cfg := GetWebhookConfig()

	if cfg.DiscordEnabled && strings.TrimSpace(cfg.DiscordURL) != "" {
		go func(url string, item database.AttackLog) {
			if err := SendDiscordAlert(url, item); err != nil {
				log.Printf("[Webhook] Discord dispatch error: %v", err)
			}
		}(cfg.DiscordURL, logItem)
	}

	if cfg.SlackEnabled && strings.TrimSpace(cfg.SlackURL) != "" {
		go func(url string, item database.AttackLog) {
			if err := SendSlackAlert(url, item); err != nil {
				log.Printf("[Webhook] Slack dispatch error: %v", err)
			}
		}(cfg.SlackURL, logItem)
	}
}
