package handlers

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"waf-backend/database"
	"waf-backend/services"

	"github.com/gin-gonic/gin"
)

func getPaths() (string, string) {
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "./data/waf.db"
	}
	auditLogPath := os.Getenv("AUDIT_LOG_PATH")
	if auditLogPath == "" {
		auditLogPath = "/var/log/coraza/audit.log"
	}
	return dbPath, auditLogPath
}

// GET /api/logs/storage-stats
func GetStorageStats(c *gin.Context) {
	dbPath, auditLogPath := getPaths()
	stats, err := services.GetStorageStats(dbPath, auditLogPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể lấy thông số lưu trữ: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, stats)
}

// POST /api/logs/prune
func PruneLogsNow(c *gin.Context) {
	var req struct {
		Days int `json:"days"`
	}

	if err := c.ShouldBindJSON(&req); err != nil || req.Days <= 0 {
		if dStr := c.Query("days"); dStr != "" {
			req.Days, _ = strconv.Atoi(dStr)
		}
	}

	if req.Days <= 0 {
		var val string
		if err := database.DB.QueryRow("SELECT value FROM settings WHERE key = 'log_retention_days'").Scan(&val); err == nil {
			req.Days, _ = strconv.Atoi(val)
		}
	}

	if req.Days <= 0 {
		req.Days = 30
	}

	dbPath, auditLogPath := getPaths()
	deleted, archiveInfo, err := services.PruneLogsWithArchive(dbPath, req.Days, true)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Lỗi dọn dẹp log: " + err.Error()})
		return
	}

	var maxAuditMB int64 = 50
	var maxVal string
	if err := database.DB.QueryRow("SELECT value FROM settings WHERE key = 'max_audit_log_size_mb'").Scan(&maxVal); err == nil {
		if m, err := strconv.ParseInt(maxVal, 10, 64); err == nil && m > 0 {
			maxAuditMB = m
		}
	}
	_ = services.TrimAuditLogTail(auditLogPath, maxAuditMB*1024*1024, 15000)

	msg := fmt.Sprintf("Đã dọn dẹp thành công %d bản ghi nhật ký cũ hơn %d ngày.", deleted, req.Days)
	if archiveInfo != nil {
		msg += fmt.Sprintf(" Đã tự động nén lưu trữ lạnh vào %s (%.2f KB) theo Quy tắc 3-2-1.", archiveInfo.Filename, archiveInfo.SizeKB)
	}

	c.JSON(http.StatusOK, gin.H{
		"success":       true,
		"deleted_count": deleted,
		"days":          req.Days,
		"archive":       archiveInfo,
		"message":       msg,
	})
}

// POST /api/logs/archive-now
func CreateArchiveNow(c *gin.Context) {
	dbPath, _ := getPaths()
	archiveInfo, err := services.ArchiveLogsBeforePrune(dbPath, 0, true)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể tạo bản sao lưu kho lạnh: " + err.Error()})
		return
	}

	if archiveInfo == nil {
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"message": "Không có bản ghi nhật ký nào để nén kho lạnh.",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"archive": archiveInfo,
		"message": fmt.Sprintf("Đã nén thành công %d sự kiện vào %s (%.2f KB) và đẩy sang Telegram!", archiveInfo.RecordCount, archiveInfo.Filename, archiveInfo.SizeKB),
	})
}

// GET /api/logs/archives
func ListArchives(c *gin.Context) {
	dbPath, _ := getPaths()
	archives, err := services.ListLogArchives(dbPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể liệt kê tệp lưu trữ: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, archives)
}

// GET /api/logs/archives/:filename
func DownloadArchive(c *gin.Context) {
	filename := c.Param("filename")
	filename = filepath.Base(filename) // Security: prevent path traversal

	dbPath, _ := getPaths()
	dir := services.GetArchivesDir(dbPath)
	filePath := filepath.Join(dir, filename)

	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Tệp lưu trữ không tồn tại"})
		return
	}

	c.Header("Content-Description", "File Transfer")
	c.Header("Content-Disposition", "attachment; filename="+filename)
	c.Header("Content-Type", "application/gzip")
	c.File(filePath)
}

// POST /api/logs/clear-all
func ClearAllLogsNow(c *gin.Context) {
	_, auditLogPath := getPaths()
	if err := services.ClearAllLogs(auditLogPath); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể xóa sạch log: " + err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Đã tạo bản nén sao lưu khẩn cấp, sau đó làm sạch toàn bộ log để thu hồi 100% dung lượng đĩa an toàn.",
	})
}
