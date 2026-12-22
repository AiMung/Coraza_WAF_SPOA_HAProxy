package services

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"waf-backend/database"
)

type RuleVersion struct {
	ID         int64  `json:"id"`
	TargetFile string `json:"target_file"`
	Content    string `json:"content,omitempty"`
	Checksum   string `json:"checksum"`
	Summary    string `json:"summary"`
	Author     string `json:"author"`
	CreatedAt  string `json:"created_at"`
}

type DiffLine struct {
	Type string `json:"type"` // "same" | "add" | "del"
	Text string `json:"text"`
}

// RecordRuleSnapshot stores a Git-style version snapshot if the content checksum changed from the latest snapshot.
func RecordRuleSnapshot(targetFile, content, summary, author string) {
	if database.DB == nil {
		return
	}
	h := sha256.Sum256([]byte(content))
	sum := hex.EncodeToString(h[:])[:12]

	var lastSum string
	_ = database.DB.QueryRow("SELECT checksum FROM rule_versions WHERE target_file = ? ORDER BY id DESC LIMIT 1", targetFile).Scan(&lastSum)
	if lastSum == sum {
		return // No change
	}

	if strings.TrimSpace(author) == "" {
		author = "system"
	}
	if strings.TrimSpace(summary) == "" {
		summary = fmt.Sprintf("Auto snapshot of %s", targetFile)
	}

	_, _ = database.DB.Exec(
		"INSERT INTO rule_versions (target_file, content, checksum, summary, author) VALUES (?, ?, ?, ?, ?)",
		targetFile, content, sum, summary, author,
	)

	// Keep the latest 50 snapshots per file to prevent DB bloat
	_, _ = database.DB.Exec(`
		DELETE FROM rule_versions
		WHERE target_file = ? AND id NOT IN (
			SELECT id FROM rule_versions WHERE target_file = ? ORDER BY id DESC LIMIT 50
		)
	`, targetFile, targetFile)
}

// ListRuleVersions returns recent snapshots (metadata only) for a target file or all files.
func ListRuleVersions(targetFile string, limit int) []RuleVersion {
	if database.DB == nil {
		return []RuleVersion{}
	}
	if limit <= 0 || limit > 100 {
		limit = 25
	}

	var query string
	var args []interface{}
	if strings.TrimSpace(targetFile) != "" {
		query = "SELECT id, target_file, checksum, summary, author, COALESCE(created_at, '') FROM rule_versions WHERE target_file = ? ORDER BY id DESC LIMIT ?"
		args = []interface{}{targetFile, limit}
	} else {
		query = "SELECT id, target_file, checksum, summary, author, COALESCE(created_at, '') FROM rule_versions ORDER BY id DESC LIMIT ?"
		args = []interface{}{limit}
	}

	rows, err := database.DB.Query(query, args...)
	if err != nil {
		return []RuleVersion{}
	}
	defer rows.Close()

	items := []RuleVersion{}
	for rows.Next() {
		var v RuleVersion
		if err := rows.Scan(&v.ID, &v.TargetFile, &v.Checksum, &v.Summary, &v.Author, &v.CreatedAt); err == nil {
			items = append(items, v)
		}
	}
	return items
}

// GetRuleVersion returns a single snapshot including full content.
func GetRuleVersion(id int64) (*RuleVersion, error) {
	var v RuleVersion
	err := database.DB.QueryRow(
		"SELECT id, target_file, content, checksum, summary, author, COALESCE(created_at, '') FROM rule_versions WHERE id = ?",
		id,
	).Scan(&v.ID, &v.TargetFile, &v.Content, &v.Checksum, &v.Summary, &v.Author, &v.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// ComputeLineDiff produces a simple Git-style line diff between two text snapshots.
func ComputeLineDiff(oldText, newText string) []DiffLine {
	oldLines := strings.Split(strings.ReplaceAll(oldText, "\r\n", "\n"), "\n")
	newLines := strings.Split(strings.ReplaceAll(newText, "\r\n", "\n"), "\n")

	oldSet := make(map[string]int, len(oldLines))
	for _, l := range oldLines {
		oldSet[l]++
	}
	newSet := make(map[string]int, len(newLines))
	for _, l := range newLines {
		newSet[l]++
	}

	diff := make([]DiffLine, 0, len(oldLines)+len(newLines))
	for _, l := range oldLines {
		if newSet[l] > 0 {
			newSet[l]--
		} else {
			diff = append(diff, DiffLine{Type: "del", Text: l})
		}
	}
	for _, l := range newLines {
		if oldSet[l] > 0 {
			oldSet[l]--
			diff = append(diff, DiffLine{Type: "same", Text: l})
		} else {
			diff = append(diff, DiffLine{Type: "add", Text: l})
		}
	}
	return diff
}
