package services

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"waf-backend/database"
)

var (
	geoRulesMu    sync.RWMutex
	activeGeoRules []database.GeoRule
)

// LoadGeoRules reads all geo rules from SQLite and caches them in memory
func LoadGeoRules() ([]database.GeoRule, error) {
	geoRulesMu.Lock()
	defer geoRulesMu.Unlock()

	rows, err := database.DB.Query(`
		SELECT id, country_code, country_name, action, site_domain, enabled, created_at
		FROM geo_rules
		ORDER BY id DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var rules []database.GeoRule
	for rows.Next() {
		var r database.GeoRule
		if err := rows.Scan(&r.ID, &r.CountryCode, &r.CountryName, &r.Action, &r.SiteDomain, &r.Enabled, &r.CreatedAt); err == nil {
			rules = append(rules, r)
		}
	}

	if rules == nil {
		rules = []database.GeoRule{}
	}

	activeGeoRules = rules
	return rules, nil
}

// GetCachedGeoRules returns active in-memory cached geo rules
func GetCachedGeoRules() []database.GeoRule {
	geoRulesMu.RLock()
	defer geoRulesMu.RUnlock()
	copied := make([]database.GeoRule, len(activeGeoRules))
	copy(copied, activeGeoRules)
	return copied
}

// IsCountryBlocked checks whether a country is blocked by an active Geo-Fencing rule
func IsCountryBlocked(countryCode string, siteDomain string) (bool, string) {
	if strings.TrimSpace(countryCode) == "" || countryCode == "--" {
		return false, ""
	}

	countryCode = strings.ToUpper(strings.TrimSpace(countryCode))
	siteDomain = strings.ToLower(strings.TrimSpace(siteDomain))

	geoRulesMu.RLock()
	defer geoRulesMu.RUnlock()

	for _, r := range activeGeoRules {
		if !r.Enabled {
			continue
		}
		if strings.ToUpper(r.CountryCode) == countryCode {
			// Check domain match
			ruleDomain := strings.ToLower(strings.TrimSpace(r.SiteDomain))
			if ruleDomain == "*" || ruleDomain == "" || ruleDomain == siteDomain {
				if r.Action == "block" {
					return true, fmt.Sprintf("Geo-Fencing: Quốc gia [%s] %s bị chặn theo chính sách an ninh", r.CountryCode, r.CountryName)
				}
			}
		}
	}
	return false, ""
}

// AddGeoRule persists a new Geo-Fencing rule and reloads cache
func AddGeoRule(rule database.GeoRule) error {
	rule.CountryCode = strings.ToUpper(strings.TrimSpace(rule.CountryCode))
	rule.CountryName = strings.TrimSpace(rule.CountryName)
	if rule.CountryName == "" {
		rule.CountryName = rule.CountryCode
	}
	if rule.Action == "" {
		rule.Action = "block"
	}
	if rule.SiteDomain == "" {
		rule.SiteDomain = "*"
	}
	rule.CreatedAt = VietnamNowRFC3339()

	_, err := database.DB.Exec(`
		INSERT INTO geo_rules (country_code, country_name, action, site_domain, enabled, created_at)
		VALUES (?, ?, ?, ?, 1, ?)
	`, rule.CountryCode, rule.CountryName, rule.Action, rule.SiteDomain, rule.CreatedAt)
	if err != nil {
		return err
	}

	_, _ = LoadGeoRules()
	_ = SyncGeoRulesToHAProxy()
	return nil
}

// DeleteGeoRule deletes a Geo-Fencing rule
func DeleteGeoRule(id int64) error {
	_, err := database.DB.Exec("DELETE FROM geo_rules WHERE id = ?", id)
	if err != nil {
		return err
	}
	_, _ = LoadGeoRules()
	_ = SyncGeoRulesToHAProxy()
	return nil
}

// ToggleGeoRule toggles the enabled state of a Geo-Fencing rule
func ToggleGeoRule(id int64) error {
	_, err := database.DB.Exec("UPDATE geo_rules SET enabled = CASE WHEN enabled = 1 THEN 0 ELSE 1 END WHERE id = ?", id)
	if err != nil {
		return err
	}
	_, _ = LoadGeoRules()
	_ = SyncGeoRulesToHAProxy()
	return nil
}

// SeedDefaultGeoRules seeds standard high-threat origin countries if geo_rules table is empty
func SeedDefaultGeoRules() {
	var count int
	_ = database.DB.QueryRow("SELECT COUNT(*) FROM geo_rules").Scan(&count)
	if count == 0 {
		now := VietnamNowRFC3339()
		defaults := []struct {
			code, name, action string
			enabled            int
		}{
			{"KP", "North Korea", "block", 1},
			{"IR", "Iran", "block", 1},
			{"SY", "Syria", "block", 1},
		}

		for _, d := range defaults {
			_, _ = database.DB.Exec(`
				INSERT INTO geo_rules (country_code, country_name, action, site_domain, enabled, created_at)
				VALUES (?, ?, ?, '*', ?, ?)
			`, d.code, d.name, d.action, d.enabled, now)
		}
		_, _ = LoadGeoRules()
	}
	_ = SyncGeoRulesToHAProxy()
}

// SyncGeoRulesToHAProxy writes active blocked country codes to HAProxy rules and reloads engines
func SyncGeoRulesToHAProxy() error {
	rules, err := LoadGeoRules()
	if err != nil {
		return err
	}

	var blockedCountries []string
	for _, r := range rules {
		if r.Enabled && strings.EqualFold(r.Action, "block") {
			blockedCountries = append(blockedCountries, strings.ToUpper(r.CountryCode))
		}
	}

	content := strings.Join(blockedCountries, "\n") + "\n"
	candidateDirs := []string{
		"/app/rules",
		"./haproxy/rules",
		"/usr/local/etc/haproxy/rules",
	}

	for _, dir := range candidateDirs {
		if _, statErr := os.Stat(dir); statErr == nil {
			_ = os.WriteFile(filepath.Join(dir, "blocked_countries.lst"), []byte(content), 0644)
			mapPath := filepath.Join(dir, "geoip.map")
			if _, mapErr := os.Stat(mapPath); os.IsNotExist(mapErr) {
				defaultMap := `# DLU WAF GeoIP IP-to-Country Mapping (CIDR -> ISO Alpha-2)
127.0.0.1/32 VN
::1/128 VN
10.0.0.0/8 VN
172.16.0.0/12 VN
192.168.0.0/16 VN
220.181.0.0/16 CN
185.178.208.0/22 RU
175.45.176.0/22 KP
5.200.0.0/15 IR
8.8.8.8/32 US
1.1.1.1/32 US
`
				_ = os.WriteFile(mapPath, []byte(defaultMap), 0644)
			}
		}
	}

	reloadWAFEngines()
	return nil
}
