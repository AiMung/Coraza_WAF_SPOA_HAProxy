package services

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"waf-backend/database"
)

const (
	defaultCRSVersion     = "v4.9.0"
	crsGitHubLatestAPI    = "https://api.github.com/repos/coreruleset/coreruleset/releases/latest"
	crsGitHubArchiveTmpl  = "https://github.com/coreruleset/coreruleset/archive/refs/tags/%s.tar.gz"
	crsContainerTargetDir = "coraza-spoa:/etc/coraza-spoa/coreruleset"
)

var crsOpMu sync.Mutex

type CRSBackupItem struct {
	Filename  string `json:"filename"`
	Version   string `json:"version"`
	SizeBytes int64  `json:"size_bytes"`
	CreatedAt string `json:"created_at"`
}

type CRSReleaseInfo struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	PublishedAt string `json:"published_at"`
	HTMLURL     string `json:"html_url"`
	Body        string `json:"body"`
}

type CRSStatus struct {
	CurrentVersion  string          `json:"current_version"`
	RulesCount      int             `json:"rules_count"`
	LastUpdatedAt   string          `json:"last_updated_at"`
	BackupDir       string          `json:"backup_dir"`
	Backups         []CRSBackupItem `json:"backups"`
	CustomRulesSafe bool            `json:"custom_rules_safe"`
	EngineTarget    string          `json:"engine_target"`
}

func getCRSBackupDir() string {
	candidates := []string{
		"/app/data/crs_backups",
		"./data/crs_backups",
		"./backend/data/crs_backups",
	}
	for _, p := range candidates {
		parent := filepath.Dir(p)
		if info, err := os.Stat(parent); err == nil && info.IsDir() {
			_ = os.MkdirAll(p, 0755)
			return p
		}
	}
	fallback := filepath.Join(os.TempDir(), "dlu-waf-crs-backups")
	_ = os.MkdirAll(fallback, 0755)
	return fallback
}

func getSettingValue(key, fallback string) string {
	if database.DB == nil {
		return fallback
	}
	var val string
	if err := database.DB.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&val); err == nil && strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fallback
}

func setSettingValue(key, value string) {
	if database.DB == nil {
		return
	}
	_, _ = database.DB.Exec(
		"INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
		key, value,
	)
}

func countCRSRuleFilesInContainer() int {
	cmd := exec.Command("docker", "exec", "coraza-spoa", "sh", "-c", "ls -1 /etc/coraza-spoa/coreruleset/rules/*.conf 2>/dev/null | wc -l")
	out, err := cmd.Output()
	if err != nil {
		return 0
	}
	var n int
	_, _ = fmt.Sscanf(strings.TrimSpace(string(out)), "%d", &n)
	return n
}

func ListCRSBackups() []CRSBackupItem {
	dir := getCRSBackupDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []CRSBackupItem{}
	}

	items := make([]CRSBackupItem, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		// Filename pattern: crs-<version>-<timestamp>.tar.gz
		ver := "unknown"
		trimmed := strings.TrimSuffix(strings.TrimPrefix(e.Name(), "crs-"), ".tar.gz")
		if idx := strings.Index(trimmed, "-20"); idx > 0 {
			ver = trimmed[:idx]
		} else if trimmed != "" {
			ver = trimmed
		}
		items = append(items, CRSBackupItem{
			Filename:  e.Name(),
			Version:   ver,
			SizeBytes: info.Size(),
			CreatedAt: info.ModTime().Format(time.RFC3339),
		})
	}

	sort.Slice(items, func(i, j int) bool {
		return items[i].CreatedAt > items[j].CreatedAt
	})
	return items
}

func GetCRSStatus() CRSStatus {
	ver := getSettingValue("crs_current_version", defaultCRSVersion)
	lastUpdated := getSettingValue("crs_last_updated_at", "")
	return CRSStatus{
		CurrentVersion:  ver,
		RulesCount:      countCRSRuleFilesInContainer(),
		LastUpdatedAt:   lastUpdated,
		BackupDir:       getCRSBackupDir(),
		Backups:         ListCRSBackups(),
		CustomRulesSafe: true,
		EngineTarget:    crsContainerTargetDir,
	}
}

func CheckLatestCRSRelease() (*CRSReleaseInfo, error) {
	client := &http.Client{Timeout: 8 * time.Second}
	req, err := http.NewRequest("GET", crsGitHubLatestAPI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "DLU-WAF-CRS-Updater/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("không thể kết nối GitHub API: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API trả mã %d", resp.StatusCode)
	}

	var rel CRSReleaseInfo
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, fmt.Errorf("lỗi đọc dữ liệu release từ GitHub: %w", err)
	}
	if len(rel.Body) > 1200 {
		rel.Body = rel.Body[:1200] + "\n..."
	}
	return &rel, nil
}

// CreateCRSBackup archives the live /etc/coraza-spoa/coreruleset directory from coraza-spoa into a .tar.gz snapshot.
func CreateCRSBackup(currentVersion string) (*CRSBackupItem, error) {
	backupDir := getCRSBackupDir()
	safeVer := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' {
			return r
		}
		return '_'
	}, currentVersion)
	if safeVer == "" {
		safeVer = defaultCRSVersion
	}

	fname := fmt.Sprintf("crs-%s-%s.tar.gz", safeVer, time.Now().Format("20060102_150405"))
	outPath := filepath.Join(backupDir, fname)

	tmpDir, err := os.MkdirTemp("", "dluwaf-crs-bk-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	copiedDir := filepath.Join(tmpDir, "coreruleset")
	cpCmd := exec.Command("docker", "cp", crsContainerTargetDir, copiedDir)
	if out, err := cpCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("không thể sao lưu CRS từ container coraza-spoa: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	if err := writeTarGzDir(copiedDir, outPath); err != nil {
		return nil, fmt.Errorf("lỗi nén bản sao lưu CRS: %w", err)
	}

	info, _ := os.Stat(outPath)
	var size int64
	if info != nil {
		size = info.Size()
	}
	return &CRSBackupItem{
		Filename:  fname,
		Version:   currentVersion,
		SizeBytes: size,
		CreatedAt: time.Now().Format(time.RFC3339),
	}, nil
}

func writeTarGzDir(srcDir, dstFile string) error {
	f, err := os.Create(dstFile)
	if err != nil {
		return err
	}
	defer f.Close()

	gw := gzip.NewWriter(f)
	defer gw.Close()
	tw := tar.NewWriter(gw)
	defer tw.Close()

	return filepath.Walk(srcDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		_, err = io.Copy(tw, in)
		return err
	})
}

func extractTarGzStripTop(r io.Reader, dstDir string) (int, error) {
	gr, err := gzip.NewReader(r)
	if err != nil {
		return 0, err
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	ruleConfCount := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ruleConfCount, err
		}
		name := filepath.ToSlash(hdr.Name)
		parts := strings.SplitN(name, "/", 2)
		if len(parts) < 2 || parts[1] == "" {
			continue
		}
		rel := filepath.Clean(parts[1])
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			continue
		}
		targetPath := filepath.Join(dstDir, rel)
		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(targetPath, 0755); err != nil {
				return ruleConfCount, err
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
			return ruleConfCount, err
		}
		out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
		if err != nil {
			return ruleConfCount, err
		}
		if _, err := io.Copy(out, tr); err != nil {
			out.Close()
			return ruleConfCount, err
		}
		out.Close()
		if strings.HasPrefix(filepath.ToSlash(rel), "rules/") && strings.HasSuffix(rel, ".conf") {
			ruleConfCount++
		}
	}
	return ruleConfCount, nil
}

func extractTarGzRaw(srcFile, dstDir string) (int, error) {
	f, err := os.Open(srcFile)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return 0, err
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	ruleConfCount := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ruleConfCount, err
		}
		rel := filepath.Clean(hdr.Name)
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) || rel == "." {
			continue
		}
		targetPath := filepath.Join(dstDir, rel)
		if hdr.Typeflag == tar.TypeDir {
			_ = os.MkdirAll(targetPath, 0755)
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		_ = os.MkdirAll(filepath.Dir(targetPath), 0755)
		out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
		if err != nil {
			return ruleConfCount, err
		}
		_, _ = io.Copy(out, tr)
		out.Close()
		if strings.HasPrefix(filepath.ToSlash(rel), "rules/") && strings.HasSuffix(rel, ".conf") {
			ruleConfCount++
		}
	}
	return ruleConfCount, nil
}

// UpdateCRSRules downloads a GitHub release tag of OWASP CRS, validates it, backs up the live version, applies it, and reloads coraza-spoa.
func UpdateCRSRules(targetVersion string) (string, *CRSBackupItem, int, error) {
	crsOpMu.Lock()
	defer crsOpMu.Unlock()

	tag := strings.TrimSpace(targetVersion)
	if tag == "" {
		rel, err := CheckLatestCRSRelease()
		if err != nil {
			return "", nil, 0, err
		}
		tag = rel.TagName
	}

	// Validate safe tag characters
	for _, r := range tag {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_') {
			return "", nil, 0, fmt.Errorf("tag phiên bản không hợp lệ: %s", tag)
		}
	}

	currentVer := getSettingValue("crs_current_version", defaultCRSVersion)

	// 1. Download & extract new CRS into temp staging dir
	dlURL := fmt.Sprintf(crsGitHubArchiveTmpl, tag)
	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Get(dlURL)
	if err != nil {
		return "", nil, 0, fmt.Errorf("lỗi tải gói OWASP CRS %s: %w", tag, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, 0, fmt.Errorf("không tìm thấy bản phát hành OWASP CRS %s (HTTP %d)", tag, resp.StatusCode)
	}

	stageDir, err := os.MkdirTemp("", "dluwaf-crs-new-*")
	if err != nil {
		return "", nil, 0, err
	}
	defer os.RemoveAll(stageDir)

	ruleCount, err := extractTarGzStripTop(resp.Body, stageDir)
	if err != nil {
		return "", nil, 0, fmt.Errorf("lỗi giải nén gói CRS %s: %w", tag, err)
	}

	// 2. Validate extracted structure before touching running container
	setupExample := filepath.Join(stageDir, "crs-setup.conf.example")
	setupTarget := filepath.Join(stageDir, "crs-setup.conf")
	if ruleCount == 0 {
		return "", nil, 0, fmt.Errorf("gói CRS %s không hợp lệ (không tìm thấy file luật rules/*.conf)", tag)
	}
	if _, err := os.Stat(setupExample); err == nil {
		if data, rErr := os.ReadFile(setupExample); rErr == nil {
			_ = os.WriteFile(setupTarget, data, 0644)
		}
	}
	if _, err := os.Stat(setupTarget); err != nil {
		return "", nil, 0, fmt.Errorf("gói CRS %s thiếu file crs-setup.conf", tag)
	}

	// 3. Create backup of currently running CRS before swapping
	backup, err := CreateCRSBackup(currentVer)
	if err != nil {
		return "", nil, 0, err
	}

	// 4. Copy validated CRS into coraza-spoa:/etc/coraza-spoa/coreruleset (custom_rules.conf & exclusions.conf untouched)
	rmCmd := exec.Command("docker", "exec", "coraza-spoa", "sh", "-c", "rm -rf /etc/coraza-spoa/coreruleset/rules/*.conf /etc/coraza-spoa/coreruleset/crs-setup.conf")
	if out, err := rmCmd.CombinedOutput(); err != nil {
		return "", backup, 0, fmt.Errorf("lỗi dọn thư mục CRS cũ: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	applyCmd := exec.Command("docker", "cp", stageDir+"/.", crsContainerTargetDir)
	if out, err := applyCmd.CombinedOutput(); err != nil {
		return "", backup, 0, fmt.Errorf("lỗi nạp CRS mới vào coraza-spoa: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// 5. Persist version metadata & hot-reload coraza-spoa
	setSettingValue("crs_current_version", tag)
	setSettingValue("crs_last_updated_at", time.Now().Format(time.RFC3339))
	go reloadCorazaSPOA()

	log.Printf("[CRS Updater] Updated OWASP CRS from %s -> %s (%d rule files). Backup: %s", currentVer, tag, ruleCount, backup.Filename)
	return tag, backup, ruleCount, nil
}

// RollbackCRSRules restores a previous CRS snapshot from crs_backups and reloads coraza-spoa.
func RollbackCRSRules(filename string) (string, int, error) {
	crsOpMu.Lock()
	defer crsOpMu.Unlock()

	clean := filepath.Base(strings.TrimSpace(filename))
	if clean == "" || !strings.HasSuffix(clean, ".tar.gz") {
		return "", 0, fmt.Errorf("tên file backup không hợp lệ")
	}

	srcPath := filepath.Join(getCRSBackupDir(), clean)
	if _, err := os.Stat(srcPath); err != nil {
		return "", 0, fmt.Errorf("không tìm thấy bản sao lưu: %s", clean)
	}

	stageDir, err := os.MkdirTemp("", "dluwaf-crs-rb-*")
	if err != nil {
		return "", 0, err
	}
	defer os.RemoveAll(stageDir)

	ruleCount, err := extractTarGzRaw(srcPath, stageDir)
	if err != nil || ruleCount == 0 {
		return "", 0, fmt.Errorf("bản sao lưu %s bị lỗi hoặc thiếu file rules/*.conf", clean)
	}

	rmCmd := exec.Command("docker", "exec", "coraza-spoa", "sh", "-c", "rm -rf /etc/coraza-spoa/coreruleset/rules/*.conf /etc/coraza-spoa/coreruleset/crs-setup.conf")
	if out, err := rmCmd.CombinedOutput(); err != nil {
		return "", 0, fmt.Errorf("lỗi dọn thư mục CRS: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	applyCmd := exec.Command("docker", "cp", stageDir+"/.", crsContainerTargetDir)
	if out, err := applyCmd.CombinedOutput(); err != nil {
		return "", 0, fmt.Errorf("lỗi khôi phục CRS vào coraza-spoa: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	ver := "restored"
	trimmed := strings.TrimSuffix(strings.TrimPrefix(clean, "crs-"), ".tar.gz")
	if idx := strings.Index(trimmed, "-20"); idx > 0 {
		ver = trimmed[:idx]
	}
	setSettingValue("crs_current_version", ver)
	setSettingValue("crs_last_updated_at", time.Now().Format(time.RFC3339))
	go reloadCorazaSPOA()

	log.Printf("[CRS Rollback] Restored OWASP CRS from %s (%d rule files)", clean, ruleCount)
	return ver, ruleCount, nil
}
