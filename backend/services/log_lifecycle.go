package services

import (
	"bufio"
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"
	"waf-backend/database"
)

var (
	lifecycleMu sync.Mutex
)

// StorageStats reports current disk and log metrics
type StorageStats struct {
	DBSizeMB         float64           `json:"db_size_mb"`
	AuditLogSizeMB   float64           `json:"audit_log_size_mb"`
	TotalLogs        int64             `json:"total_logs"`
	OldestLogDate    string            `json:"oldest_log_date"`
	NewestLogDate    string            `json:"newest_log_date"`
	RetentionDays    int               `json:"retention_days"`
	MaxAuditLogMB    int64             `json:"max_audit_log_mb"`
	LastPrunedAt     string            `json:"last_pruned_at"`
	EstimatedSavings string            `json:"estimated_savings"`
	ArchivesCount    int               `json:"archives_count"`
	ArchivesTotalKB  float64           `json:"archives_total_kb"`
	Archives         []ArchiveFileInfo `json:"archives"`
}

type ArchiveFileInfo struct {
	Filename    string  `json:"filename"`
	SizeKB      float64 `json:"size_kb"`
	CreatedAt   string  `json:"created_at"`
	RecordCount int64   `json:"record_count"`
	MinID       int64   `json:"min_id"`
	MaxID       int64   `json:"max_id"`
	FromTime    string  `json:"from_time"`
	ToTime      string  `json:"to_time"`
	Path        string  `json:"path"`
}

var lastPruneTimestamp = "Chưa dọn dẹp"

// GetArchivesDir returns the directory path for storing cold archives
func GetArchivesDir(dbPath string) string {
	baseDir := filepath.Dir(dbPath)
	if baseDir == "." || baseDir == "" {
		baseDir = "./data"
	}
	archiveDir := filepath.Join(baseDir, "archives")
	_ = os.MkdirAll(archiveDir, 0755)
	return archiveDir
}

// inspectArchiveFile reads the compressed .gz file to extract count, min/max ID, and time bounds
func inspectArchiveFile(filePath string) (int64, int64, int64, string, string) {
	file, err := os.Open(filePath)
	if err != nil {
		return 0, 0, 0, "", ""
	}
	defer file.Close()

	gz, err := gzip.NewReader(file)
	if err != nil {
		return 0, 0, 0, "", ""
	}
	defer gz.Close()

	scanner := bufio.NewScanner(gz)
	var count int64 = 0
	var minID, maxID int64 = 0, 0
	var fromTime, toTime string

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var item struct {
			ID        int64  `json:"id"`
			Timestamp string `json:"timestamp"`
		}
		if err := json.Unmarshal(line, &item); err == nil {
			if count == 0 {
				minID = item.ID
				fromTime = item.Timestamp
			}
			maxID = item.ID
			toTime = item.Timestamp
			count++
		}
	}
	return count, minID, maxID, fromTime, toTime
}

// ListLogArchives lists all .json.gz cold storage archive files with rich metadata
func ListLogArchives(dbPath string) ([]ArchiveFileInfo, error) {
	dir := GetArchivesDir(dbPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []ArchiveFileInfo{}, nil
		}
		return []ArchiveFileInfo{}, err
	}

	archives := []ArchiveFileInfo{}
	for _, entry := range entries {
		if !entry.IsDir() && filepath.Ext(entry.Name()) == ".gz" {
			info, err := entry.Info()
			if err != nil {
				continue
			}
			fullPath := filepath.Join(dir, entry.Name())
			recCount, minID, maxID, fromTime, toTime := inspectArchiveFile(fullPath)
			archives = append(archives, ArchiveFileInfo{
				Filename:    entry.Name(),
				SizeKB:      float64(info.Size()) / 1024,
				CreatedAt:   info.ModTime().Format("2006-01-02 15:04:05"),
				RecordCount: recCount,
				MinID:       minID,
				MaxID:       maxID,
				FromTime:    fromTime,
				ToTime:      toTime,
				Path:        fullPath,
			})
		}
	}

	// Sort newest first
	sort.Slice(archives, func(i, j int) bool {
		return archives[i].CreatedAt > archives[j].CreatedAt
	})

	return archives, nil
}

// ArchiveLogsBeforePrune exports expired logs into a compressed .json.gz archive before deletion
func ArchiveLogsBeforePrune(dbPath string, days int, pushTelegram bool) (*ArchiveFileInfo, error) {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	return archiveLogsBeforePruneInternal(dbPath, days, pushTelegram)
}

func archiveLogsBeforePruneInternal(dbPath string, days int, pushTelegram bool) (*ArchiveFileInfo, error) {
	var query string
	var args []interface{}

	if days > 0 {
		query = "SELECT id, txn_id, client_ip, timestamp, method, uri, user_agent, attack_type, rule_id, rule_msg, action, status, raw_payload, COALESCE(target_host,'') FROM attack_logs WHERE timestamp < datetime('now', '-' || ? || ' days') ORDER BY id ASC"
		args = append(args, days)
	} else {
		query = "SELECT id, txn_id, client_ip, timestamp, method, uri, user_agent, attack_type, rule_id, rule_msg, action, status, raw_payload, COALESCE(target_host,'') FROM attack_logs ORDER BY id ASC"
	}

	rows, err := database.DB.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query logs for archiving: %w", err)
	}
	defer rows.Close()

	archiveDir := GetArchivesDir(dbPath)
	timestampStr := time.Now().Format("20060102_150405")
	archiveFilename := fmt.Sprintf("audit_archive_%s.json.gz", timestampStr)
	archivePath := filepath.Join(archiveDir, archiveFilename)

	outFile, err := os.Create(archivePath)
	if err != nil {
		return nil, fmt.Errorf("failed to create archive file: %w", err)
	}

	gzWriter := gzip.NewWriter(outFile)

	var recordCount int64 = 0
	var minID, maxID int64 = 0, 0
	var fromTime, toTime string
	for rows.Next() {
		var l database.AttackLog
		if err := rows.Scan(&l.ID, &l.TxnID, &l.ClientIP, &l.Timestamp, &l.Method, &l.URI, &l.UserAgent, &l.AttackType, &l.RuleID, &l.RuleMsg, &l.Action, &l.Status, &l.RawPayload, &l.TargetHost); err == nil {
			geo := LookupGeoIP(l.ClientIP)
			l.Country = geo.Country
			l.City = geo.City
			l.Flag = geo.Flag

			data, err := json.Marshal(l)
			if err == nil {
				_, _ = gzWriter.Write(data)
				_, _ = gzWriter.Write([]byte("\n"))
				if recordCount == 0 {
					minID = l.ID
					fromTime = l.Timestamp
				}
				maxID = l.ID
				toTime = l.Timestamp
				recordCount++
			}
		}
	}

	// Always flush and close file writers cleanly before processing
	_ = gzWriter.Flush()
	_ = gzWriter.Close()
	_ = outFile.Close()

	if recordCount == 0 {
		_ = os.Remove(archivePath)
		return nil, nil // No records needed archiving
	}

	fi, err := os.Stat(archivePath)
	var sizeKB float64 = 0
	if err == nil {
		sizeKB = float64(fi.Size()) / 1024
	}

	info := &ArchiveFileInfo{
		Filename:    archiveFilename,
		SizeKB:      float64(int(sizeKB*100)) / 100,
		CreatedAt:   time.Now().Format("2006-01-02 15:04:05"),
		RecordCount: recordCount,
		MinID:       minID,
		MaxID:       maxID,
		FromTime:    fromTime,
		ToTime:      toTime,
		Path:        archivePath,
	}

	log.Printf("[Cold Storage] Archived %d records (ID #%d..#%d) into %s (%.2f KB, 3-2-1 Backup)", recordCount, minID, maxID, archiveFilename, sizeKB)

	// Step 2: Offsite Cloud Push to Telegram if requested
	if pushTelegram {
		summary := fmt.Sprintf(
			"📁 <b>Tệp lưu trữ:</b> <code>%s</code>\n📊 <b>Số bản ghi:</b> <code>%d</code> sự kiện\n🔢 <b>Dải ID:</b> <code>#%d ➔ #%d</code>\n⏱️ <b>Thời gian:</b> %s ➔ %s\n💾 <b>Dung lượng:</b> <code>%.2f KB</code>\n📅 <b>Ngày tạo:</b> %s",
			archiveFilename, recordCount, minID, maxID, fromTime, toTime, sizeKB, info.CreatedAt,
		)
		if err := SendTelegramArchive(archivePath, summary); err != nil {
			log.Printf("[Cold Storage] Telegram offsite push warning: %v", err)
		} else {
			log.Println("[Cold Storage] Archive successfully delivered to Telegram offsite storage!")
		}
	}

	return info, nil
}

// PruneLogs archives expired logs and then deletes them from SQLite
func PruneLogsWithArchive(dbPath string, days int, pushTelegram bool) (int64, *ArchiveFileInfo, error) {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	if days <= 0 {
		return 0, nil, nil
	}

	// 1. Auto Archive to Cold Storage before deletion (internal, avoiding deadlock)
	archiveInfo, err := archiveLogsBeforePruneInternal(dbPath, days, pushTelegram)
	if err != nil {
		log.Printf("[Log Retention] Warning: failed to auto-archive before prune: %v", err)
	}

	// 2. Perform deletion from hot SQLite storage
	query := "DELETE FROM attack_logs WHERE timestamp < datetime('now', '-' || ? || ' days')"
	res, err := database.DB.Exec(query, days)
	if err != nil {
		return 0, archiveInfo, fmt.Errorf("failed to prune attack_logs: %w", err)
	}

	deleted, _ := res.RowsAffected()

	// Clean older traffic_stats if older than 90 days
	_, _ = database.DB.Exec("DELETE FROM traffic_stats WHERE timestamp < datetime('now', '-90 days')")

	// Trigger SQLite checkpoint and optimization
	_, _ = database.DB.Exec("PRAGMA optimize")

	lastPruneTimestamp = time.Now().Format("2006-01-02 15:04:05")
	log.Printf("[Log Retention] Pruned %d attack logs older than %d days", deleted, days)
	return deleted, archiveInfo, nil
}

// PruneLogs is a backward compatible wrapper
func PruneLogs(days int) (int64, error) {
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "./data/waf.db"
	}
	deleted, _, err := PruneLogsWithArchive(dbPath, days, true)
	return deleted, err
}

// ClearAllLogs purges all records in attack_logs, empties audit.log after making an emergency archive
func ClearAllLogs(auditLogPath string) error {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "./data/waf.db"
	}

	// Make emergency archive of everything before wiping
	_, _ = ArchiveLogsBeforePrune(dbPath, 0, true)

	_, err := database.DB.Exec("DELETE FROM attack_logs")
	if err != nil {
		return fmt.Errorf("failed to truncate attack_logs: %w", err)
	}

	_, _ = database.DB.Exec("DELETE FROM traffic_stats")
	_, _ = database.DB.Exec("VACUUM")

	if auditLogPath != "" {
		if err := os.Truncate(auditLogPath, 0); err != nil && !os.IsNotExist(err) {
			log.Printf("[Log Retention] Warning: failed to truncate audit log: %v", err)
		}
	}

	lastPruneTimestamp = time.Now().Format("2006-01-02 15:04:05")
	log.Println("[Log Retention] Emergency clean completed: all attack logs purged, storage reclaimed")
	return nil
}

// GetStorageStats inspects database and physical audit log sizes and list archives
func GetStorageStats(dbPath, auditLogPath string) (StorageStats, error) {
	var stats StorageStats
	stats.LastPrunedAt = lastPruneTimestamp

	// 1. Inspect DB size
	if dbPath != "" {
		if fi, err := os.Stat(dbPath); err == nil {
			stats.DBSizeMB = float64(fi.Size()) / (1024 * 1024)
		}
		if walFi, err := os.Stat(dbPath + "-wal"); err == nil {
			stats.DBSizeMB += float64(walFi.Size()) / (1024 * 1024)
		}
	}

	// 2. Inspect Audit Log size
	if auditLogPath != "" {
		if fi, err := os.Stat(auditLogPath); err == nil {
			stats.AuditLogSizeMB = float64(fi.Size()) / (1024 * 1024)
		}
	}

	// 3. Query DB counts and date range
	_ = database.DB.QueryRow("SELECT COUNT(*) FROM attack_logs").Scan(&stats.TotalLogs)

	var oldest, newest sql.NullString
	_ = database.DB.QueryRow("SELECT MIN(timestamp), MAX(timestamp) FROM attack_logs").Scan(&oldest, &newest)
	if oldest.Valid {
		stats.OldestLogDate = oldest.String
	} else {
		stats.OldestLogDate = "Chưa có log"
	}
	if newest.Valid {
		stats.NewestLogDate = newest.String
	} else {
		stats.NewestLogDate = "Chưa có log"
	}

	// 4. Read configured retention settings
	stats.RetentionDays = 30
	var retentionStr string
	err := database.DB.QueryRow("SELECT value FROM settings WHERE key = 'log_retention_days'").Scan(&retentionStr)
	if err == nil {
		if d, err := strconv.Atoi(retentionStr); err == nil {
			stats.RetentionDays = d
		}
	}

	stats.MaxAuditLogMB = 50
	var maxAuditStr string
	err = database.DB.QueryRow("SELECT value FROM settings WHERE key = 'max_audit_log_size_mb'").Scan(&maxAuditStr)
	if err == nil {
		if m, err := strconv.ParseInt(maxAuditStr, 10, 64); err == nil && m > 0 {
			stats.MaxAuditLogMB = m
		}
	}

	// 5. Inspect Cold Storage archives
	archives, _ := ListLogArchives(dbPath)
	stats.Archives = archives
	stats.ArchivesCount = len(archives)
	var totalKB float64 = 0
	for _, a := range archives {
		totalKB += a.SizeKB
	}
	stats.ArchivesTotalKB = float64(int(totalKB*100)) / 100

	// Format rounded MB
	stats.DBSizeMB = float64(int(stats.DBSizeMB*100)) / 100
	stats.AuditLogSizeMB = float64(int(stats.AuditLogSizeMB*100)) / 100

	return stats, nil
}

// TrimAuditLogTail keeps only the newest maxLines of audit.log if file size exceeds maxBytes
func TrimAuditLogTail(auditLogPath string, maxBytes int64, keepLines int) error {
	fi, err := os.Stat(auditLogPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	if fi.Size() <= maxBytes {
		return nil
	}

	log.Printf("[Log Retention] audit.log (%.2f MB) exceeds limit (%d MB), trimming tail to %d lines...",
		float64(fi.Size())/(1024*1024), maxBytes/(1024*1024), keepLines)

	file, err := os.Open(auditLogPath)
	if err != nil {
		return err
	}
	defer file.Close()

	ring := make([]string, keepLines)
	ringIdx := 0
	totalLines := 0

	scanner := bufio.NewScanner(file)
	buf := make([]byte, 1024*1024)
	scanner.Buffer(buf, 10*1024*1024)

	for scanner.Scan() {
		ring[ringIdx] = scanner.Text()
		ringIdx = (ringIdx + 1) % keepLines
		totalLines++
	}

	if err := scanner.Err(); err != nil && err != io.EOF {
		log.Printf("[Log Retention] Warning during scanner read: %v", err)
	}

	tmpPath := auditLogPath + ".tmp"
	tmpFile, err := os.Create(tmpPath)
	if err != nil {
		return err
	}

	writer := bufio.NewWriter(tmpFile)
	start := 0
	count := totalLines
	if count > keepLines {
		count = keepLines
		start = ringIdx
	}

	for i := 0; i < count; i++ {
		idx := (start + i) % keepLines
		_, _ = writer.WriteString(ring[idx] + "\n")
	}
	_ = writer.Flush()
	tmpFile.Close()

	if err := os.Rename(tmpPath, auditLogPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	log.Printf("[Log Retention] Trimmed audit.log successfully, retained %d latest lines", count)
	return nil
}

// StartLogRetentionDaemon initializes periodic background pruning
func StartLogRetentionDaemon(dbPath, auditLogPath string) {
	go func() {
		time.Sleep(30 * time.Second)
		runPruneCycle(dbPath, auditLogPath)

		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()

		for range ticker.C {
			runPruneCycle(dbPath, auditLogPath)
		}
	}()
}

func runPruneCycle(dbPath, auditLogPath string) {
	retentionDays := 30
	var val string
	if err := database.DB.QueryRow("SELECT value FROM settings WHERE key = 'log_retention_days'").Scan(&val); err == nil {
		if d, err := strconv.Atoi(val); err == nil {
			retentionDays = d
		}
	}

	if retentionDays > 0 {
		_, _, _ = PruneLogsWithArchive(dbPath, retentionDays, true)
	}

	var maxAuditMB int64 = 50
	var maxVal string
	if err := database.DB.QueryRow("SELECT value FROM settings WHERE key = 'max_audit_log_size_mb'").Scan(&maxVal); err == nil {
		if m, err := strconv.ParseInt(maxVal, 10, 64); err == nil && m > 0 {
			maxAuditMB = m
		}
	}

	if auditLogPath != "" {
		_ = TrimAuditLogTail(auditLogPath, maxAuditMB*1024*1024, 15000)
	}
}
