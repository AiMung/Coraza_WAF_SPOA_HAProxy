package handlers

import (
	"fmt"
	"net/http"
	"waf-backend/services"

	"github.com/gin-gonic/gin"
)

// GET /api/crs/status
func GetCRSStatusHandler(c *gin.Context) {
	status := services.GetCRSStatus()
	c.JSON(http.StatusOK, status)
}

// GET /api/crs/check-update
func CheckCRSUpdateHandler(c *gin.Context) {
	status := services.GetCRSStatus()
	latest, err := services.CheckLatestCRSRelease()
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{
			"current_version": status.CurrentVersion,
			"error":           err.Error(),
		})
		return
	}

	hasUpdate := latest.TagName != "" && latest.TagName != status.CurrentVersion
	c.JSON(http.StatusOK, gin.H{
		"current_version": status.CurrentVersion,
		"latest":          latest,
		"has_update":      hasUpdate,
	})
}

// POST /api/crs/update
func UpdateCRSHandler(c *gin.Context) {
	var payload struct {
		Version string `json:"version"`
	}
	_ = c.ShouldBindJSON(&payload)

	newVer, backup, ruleCount, err := services.UpdateCRSRules(payload.Version)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": err.Error(),
		})
		return
	}

	services.LogAdminActionFromContext(c, "UPDATE_CRS", newVer, fmt.Sprintf("Cập nhật OWASP CRS lên %s (%d rule files, backup: %s)", newVer, ruleCount, backup.Filename))
	c.JSON(http.StatusOK, gin.H{
		"success":     true,
		"version":     newVer,
		"rules_count": ruleCount,
		"backup":      backup,
		"message":     fmt.Sprintf("Đã cập nhật OWASP CRS lên %s (%d file luật) và tạo bản sao lưu %s! Custom Rules & Exclusions được giữ nguyên 100%%.", newVer, ruleCount, backup.Filename),
	})
}

// POST /api/crs/rollback
func RollbackCRSHandler(c *gin.Context) {
	var payload struct {
		Filename string `json:"filename"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil || payload.Filename == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Thiếu tên bản sao lưu cần khôi phục"})
		return
	}

	ver, ruleCount, err := services.RollbackCRSRules(payload.Filename)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	services.LogAdminActionFromContext(c, "ROLLBACK_CRS", ver, fmt.Sprintf("Rollback OWASP CRS từ bản sao lưu %s (%d rule files)", payload.Filename, ruleCount))
	c.JSON(http.StatusOK, gin.H{
		"success":     true,
		"version":     ver,
		"rules_count": ruleCount,
		"message":     fmt.Sprintf("Đã rollback OWASP CRS về bản %s (%d file luật) từ %s!", ver, ruleCount, payload.Filename),
	})
}
