package services

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"log"
	"strings"
	"time"
	"waf-backend/database"

	"github.com/gin-gonic/gin"
)

// LogAdminAction records an administrative action for ISO 27001 / SOC 2 compliance
func LogAdminAction(actor, role, action, target, details, clientIP string) {
	if database.DB == nil {
		return
	}

	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "system"
	}
	role = strings.TrimSpace(role)
	if role == "" {
		role = "secops"
	}
	action = strings.TrimSpace(action)
	timestamp := VietnamNowRFC3339()

	go func() {
		_, err := database.DB.Exec(`
			INSERT INTO admin_audit_logs (actor, role, action, target, details, client_ip, timestamp)
			VALUES (?, ?, ?, ?, ?, ?, ?)
		`, actor, role, action, target, details, clientIP, timestamp)
		if err != nil {
			log.Printf("⚠️ [Audit Trail] Error recording action '%s': %v", action, err)
		} else {
			log.Printf("📝 [Audit Trail] Actor: %s [%s] | Action: %s | Target: %s", actor, role, action, target)
		}
	}()
}

// LogAdminActionFromContext extracts actor identity from authenticated Gin context
func LogAdminActionFromContext(c *gin.Context, action, target, details string) {
	actor := "system"
	role := "secops"
	clientIP := ""

	if c != nil {
		if val, exists := c.Get("username"); exists {
			if s, ok := val.(string); ok && s != "" {
				actor = s
			}
		}
		if val, exists := c.Get("role"); exists {
			if s, ok := val.(string); ok && s != "" {
				role = s
			}
		}
		clientIP = c.ClientIP()
	}

	LogAdminAction(actor, role, action, target, details, clientIP)
}

// GetAdminAuditLogs retrieves paginated audit logs with optional filters
func GetAdminAuditLogs(limit, offset int, actorFilter, actionFilter string) ([]database.AdminAuditLog, int, error) {
	if database.DB == nil {
		return nil, 0, fmt.Errorf("database not initialized")
	}

	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	whereClauses := []string{"1=1"}
	var args []interface{}

	if actorFilter != "" {
		whereClauses = append(whereClauses, "actor LIKE ?")
		args = append(args, "%"+actorFilter+"%")
	}
	if actionFilter != "" {
		whereClauses = append(whereClauses, "action = ?")
		args = append(args, actionFilter)
	}

	whereSQL := strings.Join(whereClauses, " AND ")

	// Count total
	var total int
	countQuery := fmt.Sprintf("SELECT COUNT(*) FROM admin_audit_logs WHERE %s", whereSQL)
	if err := database.DB.QueryRow(countQuery, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	// Fetch page
	query := fmt.Sprintf(`
		SELECT id, actor, role, action, target, details, client_ip, timestamp
		FROM admin_audit_logs
		WHERE %s
		ORDER BY id DESC
		LIMIT ? OFFSET ?
	`, whereSQL)

	fetchArgs := append(args, limit, offset)
	rows, err := database.DB.Query(query, fetchArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var logs []database.AdminAuditLog
	for rows.Next() {
		var item database.AdminAuditLog
		if err := rows.Scan(&item.ID, &item.Actor, &item.Role, &item.Action, &item.Target, &item.Details, &item.ClientIP, &item.Timestamp); err == nil {
			logs = append(logs, item)
		}
	}

	return logs, total, nil
}

// GetAuditStats returns summary statistics for the audit dashboard
func GetAuditStats() (map[string]interface{}, error) {
	if database.DB == nil {
		return nil, fmt.Errorf("database not initialized")
	}

	var totalActions int
	_ = database.DB.QueryRow("SELECT COUNT(*) FROM admin_audit_logs").Scan(&totalActions)

	var actionsToday int
	todayStart := time.Now().Format("2006-01-02") + " 00:00:00"
	_ = database.DB.QueryRow("SELECT COUNT(*) FROM admin_audit_logs WHERE timestamp >= ?", todayStart).Scan(&actionsToday)

	var uniqueActors int
	_ = database.DB.QueryRow("SELECT COUNT(DISTINCT actor) FROM admin_audit_logs").Scan(&uniqueActors)

	// Top actions
	rows, err := database.DB.Query(`
		SELECT action, COUNT(*) as cnt 
		FROM admin_audit_logs 
		GROUP BY action 
		ORDER BY cnt DESC 
		LIMIT 5
	`)
	topActions := []map[string]interface{}{}
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var act string
			var count int
			if err := rows.Scan(&act, &count); err == nil {
				topActions = append(topActions, map[string]interface{}{
					"action": act,
					"count":  count,
				})
			}
		}
	}

	return map[string]interface{}{
		"total_actions":  totalActions,
		"actions_today":  actionsToday,
		"unique_actors":  uniqueActors,
		"top_actions":    topActions,
	}, nil
}

// ExportAuditLogsCSV exports all audit records to CSV format
func ExportAuditLogsCSV() ([]byte, error) {
	if database.DB == nil {
		return nil, fmt.Errorf("database not initialized")
	}

	rows, err := database.DB.Query(`
		SELECT id, timestamp, actor, role, action, target, details, client_ip
		FROM admin_audit_logs
		ORDER BY id DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)

	// Header
	_ = writer.Write([]string{"ID", "Timestamp", "Actor", "Role", "Action", "Target", "Details", "Client IP"})

	for rows.Next() {
		var id int64
		var ts, actor, role, action, target, details, ip string
		if err := rows.Scan(&id, &ts, &actor, &role, &action, &target, &details, &ip); err == nil {
			_ = writer.Write([]string{
				fmt.Sprintf("%d", id),
				ts,
				actor,
				role,
				action,
				target,
				details,
				ip,
			})
		}
	}
	writer.Flush()
	return buf.Bytes(), nil
}
