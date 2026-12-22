package handlers

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"waf-backend/database"
	"waf-backend/services"

	"github.com/gin-gonic/gin"
)

var validModuleIDRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,48}$`)

// GET /api/modules
func GetModules(c *gin.Context) {
	rows, err := database.DB.Query(`
		SELECT id, slot, name, version, author, description, driver, endpoint, repo_url, contract, config_json, is_active, is_builtin, COALESCE(updated_at, '')
		FROM waf_modules
		ORDER BY slot ASC, is_active DESC, is_builtin DESC, name ASC
	`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể tải danh sách module: " + err.Error()})
		return
	}
	defer rows.Close()

	modules := []services.WAFModule{}
	for rows.Next() {
		var m services.WAFModule
		var activeInt, builtinInt int
		if err := rows.Scan(&m.ID, &m.Slot, &m.Name, &m.Version, &m.Author, &m.Description, &m.Driver, &m.Endpoint, &m.RepoURL, &m.Contract, &m.ConfigJSON, &activeInt, &builtinInt, &m.UpdatedAt); err == nil {
			m.IsActive = activeInt == 1
			m.IsBuiltin = builtinInt == 1
			modules = append(modules, m)
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"modules": modules,
		"slots": []gin.H{
			{"id": "waf_engine", "label": "WAF Inspection Engine (L7)", "interface": "SPOP v2.0 Binary Agent"},
			{"id": "edge_proxy", "label": "Edge Reverse Proxy (L4/L7)", "interface": "EdgeProxySyncer / Config Adapter"},
			{"id": "ruleset_pack", "label": "WAF Rule Set Pack", "interface": "SecRulePack (*.conf + SIGHUP)"},
			{"id": "bot_challenge", "label": "Bot & Human Challenge", "interface": "ChallengeProvider"},
			{"id": "threat_intel", "label": "Threat Intel & GeoIP", "interface": "GeoIPResolver"},
			{"id": "siem_exporter", "label": "Telemetry & SIEM Sink", "interface": "LogSinkDriver"},
		},
	})
}

// POST /api/modules/switch
func SwitchModule(c *gin.Context) {
	var payload struct {
		ID       string `json:"id"`
		Endpoint string `json:"endpoint"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil || strings.TrimSpace(payload.ID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Thiếu ID module cần kích hoạt"})
		return
	}

	var target services.WAFModule
	var activeInt, builtinInt int
	err := database.DB.QueryRow(`
		SELECT id, slot, name, version, author, description, driver, endpoint, repo_url, contract, config_json, is_active, is_builtin
		FROM waf_modules WHERE id = ?
	`, payload.ID).Scan(&target.ID, &target.Slot, &target.Name, &target.Version, &target.Author, &target.Description, &target.Driver, &target.Endpoint, &target.RepoURL, &target.Contract, &target.ConfigJSON, &activeInt, &builtinInt)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Không tìm thấy module: " + payload.ID})
		return
	}

	newEndpoint := strings.TrimSpace(payload.Endpoint)
	if newEndpoint == "" {
		newEndpoint = target.Endpoint
	}

	tx, err := database.DB.Begin()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Lỗi transaction CSDL"})
		return
	}
	if _, err := tx.Exec("UPDATE waf_modules SET is_active = 0 WHERE slot = ?", target.Slot); err != nil {
		_ = tx.Rollback()
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Lỗi cập nhật slot module"})
		return
	}
	if _, err := tx.Exec("UPDATE waf_modules SET is_active = 1, endpoint = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", newEndpoint, target.ID); err != nil {
		_ = tx.Rollback()
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Lỗi kích hoạt module"})
		return
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể lưu thay đổi module"})
		return
	}

	syncNote := ""
	switch target.Slot {
	case "waf_engine":
		if err := services.SyncSitesToHAProxy(); err != nil {
			syncNote = " (Cảnh báo đồng bộ HAProxy: " + err.Error() + ")"
		} else {
			syncNote = fmt.Sprintf(" — Đã cập nhật SPOP upstream → %s và SIGHUP HAProxy.", newEndpoint)
		}
	case "ruleset_pack":
		if err := services.SyncRulesetModuleOverride(); err != nil {
			syncNote = " (Cảnh báo nạp lại Coraza: " + err.Error() + ")"
		} else {
			syncNote = " — Đã nạp lại module_override.conf và SIGHUP Coraza SPOA (Zero-Downtime)."
		}
	case "bot_challenge":
		_, _ = database.DB.Exec("INSERT INTO settings (key, value) VALUES ('bot_challenge_provider', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", target.ID)
		InvalidateSettingsCache()
		syncNote = " — Đã chuyển nhà cung cấp thử thách trình duyệt."
	case "siem_exporter":
		if target.Driver == "elk-json" {
			_, _ = database.DB.Exec("UPDATE siem_configs SET format = 'json' WHERE id = (SELECT id FROM siem_configs LIMIT 1)")
		} else {
			_, _ = database.DB.Exec("UPDATE siem_configs SET format = 'cef' WHERE id = (SELECT id FROM siem_configs LIMIT 1)")
		}
		services.InitSIEMForwarder()
		syncNote = " — Đã áp dụng định dạng log SIEM mới."
	}

	services.LogAdminActionFromContext(c, "SWITCH_MODULE", target.Slot, fmt.Sprintf("Chuyển module [%s] -> %s (%s)", target.Slot, target.Name, newEndpoint))

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("Đã thay thế module thành công: %s%s", target.Name, syncNote),
		"module":  target,
	})
}

// POST /api/modules/register
func RegisterCustomModule(c *gin.Context) {
	var payload struct {
		ID          string `json:"id"`
		Slot        string `json:"slot"`
		Name        string `json:"name"`
		Version     string `json:"version"`
		Author      string `json:"author"`
		Description string `json:"description"`
		Driver      string `json:"driver"`
		Endpoint    string `json:"endpoint"`
		RepoURL     string `json:"repo_url"`
		Contract    string `json:"contract"`
		ConfigJSON  string `json:"config_json"`
		ActivateNow bool   `json:"activate_now"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Dữ liệu manifest module không hợp lệ"})
		return
	}

	modID := strings.ToLower(strings.TrimSpace(payload.ID))
	slot := strings.TrimSpace(payload.Slot)
	name := strings.TrimSpace(payload.Name)
	if !validModuleIDRegex.MatchString(modID) || name == "" || slot == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ID module (chữ thường/số/gạch ngang), Slot và Tên module là bắt buộc"})
		return
	}

	allowedSlots := map[string]string{
		"waf_engine":    "SPOP v2.0 Binary Agent",
		"edge_proxy":    "EdgeProxyAdapter",
		"ruleset_pack":  "SecRulePack",
		"bot_challenge": "ChallengeProvider",
		"threat_intel":  "GeoIPResolver",
		"siem_exporter": "LogSinkDriver",
	}
	defaultContract, ok := allowedSlots[slot]
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Slot module không được hỗ trợ"})
		return
	}

	if strings.TrimSpace(payload.Version) == "" {
		payload.Version = "v1.0.0"
	}
	if strings.TrimSpace(payload.Author) == "" {
		payload.Author = "Open-Source Contributor"
	}
	if strings.TrimSpace(payload.Driver) == "" {
		payload.Driver = "custom-plugin"
	}
	if strings.TrimSpace(payload.Contract) == "" {
		payload.Contract = defaultContract
	}
	if strings.TrimSpace(payload.ConfigJSON) == "" {
		payload.ConfigJSON = "{}"
	}

	_, err := database.DB.Exec(`
		INSERT INTO waf_modules (id, slot, name, version, author, description, driver, endpoint, repo_url, contract, config_json, is_active, is_builtin, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, CURRENT_TIMESTAMP)
		ON CONFLICT(id) DO UPDATE SET
			slot = excluded.slot,
			name = excluded.name,
			version = excluded.version,
			author = excluded.author,
			description = excluded.description,
			driver = excluded.driver,
			endpoint = excluded.endpoint,
			repo_url = excluded.repo_url,
			contract = excluded.contract,
			config_json = excluded.config_json,
			updated_at = CURRENT_TIMESTAMP
	`, modID, slot, name, payload.Version, payload.Author, payload.Description, payload.Driver, strings.TrimSpace(payload.Endpoint), strings.TrimSpace(payload.RepoURL), payload.Contract, payload.ConfigJSON)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Không thể đăng ký module: " + err.Error()})
		return
	}

	services.LogAdminActionFromContext(c, "REGISTER_MODULE", modID, fmt.Sprintf("Đăng ký module mở rộng [%s] cho slot %s (%s)", name, slot, payload.Endpoint))

	c.JSON(http.StatusCreated, gin.H{
		"success": true,
		"message": fmt.Sprintf("Đã nạp module mã nguồn mở '%s' vào slot %s!", name, slot),
		"id":      modID,
	})
}

// DELETE /api/modules/:id
func DeleteCustomModule(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	var isBuiltin, isActive int
	err := database.DB.QueryRow("SELECT is_builtin, is_active FROM waf_modules WHERE id = ?", id).Scan(&isBuiltin, &isActive)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Không tìm thấy module"})
		return
	}
	if isBuiltin == 1 {
		c.JSON(http.StatusForbidden, gin.H{"error": "Không thể xóa module lõi mặc định của hệ thống"})
		return
	}
	if isActive == 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Vui lòng chuyển sang module khác trong slot trước khi gỡ bỏ module đang chạy"})
		return
	}

	_, _ = database.DB.Exec("DELETE FROM waf_modules WHERE id = ?", id)
	services.LogAdminActionFromContext(c, "DELETE_MODULE", id, "Gỡ bỏ module tùy chỉnh khỏi Module Hub")
	c.JSON(http.StatusOK, gin.H{"success": true, "message": "Đã gỡ bỏ module tùy chỉnh"})
}

// POST /api/modules/test
func TestModuleHealth(c *gin.Context) {
	var payload struct {
		ID       string `json:"id"`
		Endpoint string `json:"endpoint"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil || strings.TrimSpace(payload.ID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Thiếu ID module"})
		return
	}

	var m services.WAFModule
	var activeInt, builtinInt int
	err := database.DB.QueryRow(`
		SELECT id, slot, name, version, author, description, driver, endpoint, repo_url, contract, config_json, is_active, is_builtin
		FROM waf_modules WHERE id = ?
	`, payload.ID).Scan(&m.ID, &m.Slot, &m.Name, &m.Version, &m.Author, &m.Description, &m.Driver, &m.Endpoint, &m.RepoURL, &m.Contract, &m.ConfigJSON, &activeInt, &builtinInt)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Không tìm thấy module"})
		return
	}
	if strings.TrimSpace(payload.Endpoint) != "" {
		m.Endpoint = strings.TrimSpace(payload.Endpoint)
	}

	ok, detail := services.TestModuleConnectivity(m)
	c.JSON(http.StatusOK, gin.H{
		"ok":      ok,
		"message": detail,
		"module":  m.ID,
	})
}

// GET /api/modules/adapter-config?provider=nginx-openresty|envoy-extauthz|haproxy-2.8
func ExportEdgeAdapterConfig(c *gin.Context) {
	provider := strings.TrimSpace(c.DefaultQuery("provider", "nginx-openresty"))
	cfgText := services.GenerateEdgeProxyAdapterConfig(provider)
	c.JSON(http.StatusOK, gin.H{
		"provider": provider,
		"config":   cfgText,
	})
}
