package handlers

import (
	"fmt"
	"net/http"
	"strconv"
	"time"
	"waf-backend/services"

	"github.com/gin-gonic/gin"
)

// GET /api/audit/logs
func GetAuditLogs(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	actor := c.Query("actor")
	action := c.Query("action")

	logs, total, err := services.GetAdminAuditLogs(limit, offset, actor, action)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể lấy nhật ký quản trị: " + err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"logs":   logs,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

// GET /api/audit/stats
func GetAuditStats(c *gin.Context) {
	stats, err := services.GetAuditStats()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể lấy thống kê kiểm toán: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, stats)
}

// GET /api/audit/export
func ExportAuditLogs(c *gin.Context) {
	format := c.DefaultQuery("format", "csv")
	if format == "json" {
		logs, _, err := services.GetAdminAuditLogs(1000, 0, "", "")
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=dlu_waf_audit_trail_%s.json", time.Now().Format("20060102_150405")))
		c.JSON(http.StatusOK, logs)
		return
	}

	csvData, err := services.ExportAuditLogsCSV()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Lỗi xuất file CSV: " + err.Error()})
		return
	}

	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=dlu_waf_audit_trail_%s.csv", time.Now().Format("20060102_150405")))
	c.Data(http.StatusOK, "text/csv; charset=utf-8", csvData)
}
