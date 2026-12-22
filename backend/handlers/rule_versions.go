package handlers

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"waf-backend/services"

	"github.com/gin-gonic/gin"
)

// GET /api/rule-versions?file=custom_rules.conf|exclusions.conf
func ListRuleVersionsHandler(c *gin.Context) {
	targetFile := c.Query("file")
	items := services.ListRuleVersions(targetFile, 30)
	c.JSON(http.StatusOK, gin.H{"versions": items})
}

// GET /api/rule-versions/diff?id=123
func DiffRuleVersionHandler(c *gin.Context) {
	id, err := strconv.ParseInt(c.Query("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Thiếu ID phiên bản"})
		return
	}

	target, err := services.GetRuleVersion(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Không tìm thấy phiên bản rule"})
		return
	}

	// Compare against previous snapshot of the same file (or empty)
	all := services.ListRuleVersions(target.TargetFile, 50)
	prevContent := ""
	prevID := int64(0)
	for i, v := range all {
		if v.ID == target.ID && i+1 < len(all) {
			if prev, pErr := services.GetRuleVersion(all[i+1].ID); pErr == nil {
				prevContent = prev.Content
				prevID = prev.ID
			}
			break
		}
	}

	diff := services.ComputeLineDiff(prevContent, target.Content)
	c.JSON(http.StatusOK, gin.H{
		"version":     target,
		"previous_id": prevID,
		"diff":        diff,
	})
}

// POST /api/rule-versions/restore
func RestoreRuleVersionHandler(c *gin.Context) {
	var payload struct {
		ID int64 `json:"id"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil || payload.ID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Thiếu ID phiên bản cần khôi phục"})
		return
	}

	v, err := services.GetRuleVersion(payload.ID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Không tìm thấy phiên bản"})
		return
	}

	dirs := []string{"/etc/coraza-spoa/rules", "/app/coraza-spoa/rules", "./coraza-spoa/rules"}
	wrote := 0
	for _, d := range dirs {
		if _, statErr := os.Stat(d); statErr == nil {
			if wErr := os.WriteFile(filepath.Join(d, v.TargetFile), []byte(v.Content), 0644); wErr == nil {
				wrote++
			}
		}
	}
	if wrote == 0 {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể ghi file cấu hình vào thư mục rules"})
		return
	}

	services.RecordRuleSnapshot(v.TargetFile, v.Content, fmt.Sprintf("Restored from #%d (%s)", v.ID, v.Checksum), GetUsernameFromContext(c))
	services.LogAdminActionFromContext(c, "RESTORE_RULE_VERSION", v.TargetFile, fmt.Sprintf("Khôi phục %s từ snapshot #%d (%s)", v.TargetFile, v.ID, v.Checksum))

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("Đã khôi phục %s từ phiên bản #%d (%s)!", v.TargetFile, v.ID, v.Checksum),
	})
}

// GET /api/settings/validate-haproxy
func ValidateHAProxyConfigHandler(c *gin.Context) {
	ok, msg := services.ValidateHAProxyConfig()
	status := http.StatusOK
	if !ok {
		status = http.StatusBadRequest
	}
	c.JSON(status, gin.H{
		"valid":   ok,
		"message": msg,
	})
}
