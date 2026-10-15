package handlers

import (
	"net/http"
	"waf-backend/services"

	"github.com/gin-gonic/gin"
)

// GET /api/webhooks
func GetWebhookSettings(c *gin.Context) {
	cfg := services.GetWebhookConfig()
	c.JSON(http.StatusOK, cfg)
}

// POST /api/webhooks
func SaveWebhookSettings(c *gin.Context) {
	var payload services.WebhookConfig
	if err := c.ShouldBindJSON(&payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Dữ liệu cấu hình Webhook không hợp lệ"})
		return
	}

	if err := services.SaveWebhookConfig(payload); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể lưu cấu hình Webhook: " + err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Đã cập nhật cấu hình thông báo Webhook (Discord / Slack) thành công!"})
}

// POST /api/webhooks/test-discord
func TestDiscordWebhook(c *gin.Context) {
	var req struct {
		WebhookURL string `json:"webhook_url"`
	}
	_ = c.ShouldBindJSON(&req)

	url := req.WebhookURL
	if url == "" {
		cfg := services.GetWebhookConfig()
		url = cfg.DiscordURL
	}

	if err := services.SendTestDiscord(url); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Kiểm thử Discord thất bại: " + err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Bản tin thử nghiệm đã được gửi thành công tới kênh Discord!"})
}

// POST /api/webhooks/test-slack
func TestSlackWebhook(c *gin.Context) {
	var req struct {
		WebhookURL string `json:"webhook_url"`
	}
	_ = c.ShouldBindJSON(&req)

	url := req.WebhookURL
	if url == "" {
		cfg := services.GetWebhookConfig()
		url = cfg.SlackURL
	}

	if err := services.SendTestSlack(url); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Kiểm thử Slack thất bại: " + err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Bản tin thử nghiệm đã được gửi thành công tới kênh Slack!"})
}
