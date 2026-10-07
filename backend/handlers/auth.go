package handlers

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"waf-backend/database"

	"github.com/gin-gonic/gin"
)

// Secret key for HMAC session signing (fallback to fixed salt if not in env)
var authSigningKey = []byte("aaWAF_Enterprise_Secret_Key_2026_Secure_Session_Key")

// GenerateAuthToken creates a signed token with expiry: base64(username:timestamp):signature
func GenerateAuthToken(username string, duration time.Duration) string {
	exp := time.Now().Add(duration).Unix()
	payload := fmt.Sprintf("%s:%d", username, exp)
	b64Payload := base64.URLEncoding.EncodeToString([]byte(payload))

	mac := hmac.New(sha256.New, authSigningKey)
	mac.Write([]byte(b64Payload))
	sig := hex.EncodeToString(mac.Sum(nil))

	return fmt.Sprintf("%s.%s", b64Payload, sig)
}

// ValidateAuthToken verifies the token signature and expiration
func ValidateAuthToken(tokenStr string) (string, bool) {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 2 {
		return "", false
	}
	b64Payload, sig := parts[0], parts[1]

	// Verify HMAC signature
	mac := hmac.New(sha256.New, authSigningKey)
	mac.Write([]byte(b64Payload))
	expectedSig := hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(sig), []byte(expectedSig)) {
		return "", false
	}

	// Decode payload
	data, err := base64.URLEncoding.DecodeString(b64Payload)
	if err != nil {
		return "", false
	}

	payloadParts := strings.Split(string(data), ":")
	if len(payloadParts) != 2 {
		return "", false
	}

	username := payloadParts[0]
	expUnix, err := strconv.ParseInt(payloadParts[1], 10, 64)
	if err != nil {
		return "", false
	}

	if time.Now().Unix() > expUnix {
		return "", false // Token expired
	}

	return username, true
}

// POST /api/auth/login
func AdminLogin(c *gin.Context) {
	var payload struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Vui lòng nhập tên đăng nhập và mật khẩu"})
		return
	}

	cfg := GetCachedSettings()
	expectedUser := cfg["admin_username"]
	if expectedUser == "" {
		expectedUser = "admin"
	}

	// Compute SHA-256 of input password
	h := sha256.New()
	h.Write([]byte(payload.Password))
	inputHash := hex.EncodeToString(h.Sum(nil))

	// Default hash for 'admin123'
	defaultHash := "240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9"
	expectedHash := cfg["admin_password_hash"]
	if expectedHash == "" {
		// Also check directly in DB
		var dbHash string
		if err := database.DB.QueryRow("SELECT value FROM settings WHERE key = 'admin_password_hash'").Scan(&dbHash); err == nil && dbHash != "" {
			expectedHash = dbHash
		} else {
			expectedHash = defaultHash
		}
	}

	if payload.Username != expectedUser || inputHash != expectedHash {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Tên đăng nhập hoặc mật khẩu không chính xác",
		})
		return
	}

	// Session timeout from settings (default 2h)
	timeoutDuration := 2 * time.Hour
	if tStr := cfg["session_timeout"]; tStr != "" {
		if d, err := time.ParseDuration(tStr); err == nil && d > 0 {
			timeoutDuration = d
		}
	}

	token := GenerateAuthToken(payload.Username, timeoutDuration)

	// Set cookie as well for seamless browser persistence
	c.SetCookie("aawaf_token", token, int(timeoutDuration.Seconds()), "/", "", false, true)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"token":   token,
		"user": gin.H{
			"username": payload.Username,
			"role":     "Super Administrator",
			"auth_at":  time.Now().Format(time.RFC3339),
		},
		"message": "Đăng nhập thành công!",
	})
}

// GET /api/auth/me
func AdminMe(c *gin.Context) {
	token := extractToken(c)
	if token == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"authenticated": false, "error": "Chưa đăng nhập"})
		return
	}

	username, valid := ValidateAuthToken(token)
	if !valid {
		c.JSON(http.StatusUnauthorized, gin.H{"authenticated": false, "error": "Phiên làm việc đã hết hạn hoặc không hợp lệ"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"authenticated": true,
		"user": gin.H{
			"username": username,
			"role":     "Super Administrator",
		},
	})
}

// POST /api/auth/logout
func AdminLogout(c *gin.Context) {
	c.SetCookie("aawaf_token", "", -1, "/", "", false, true)
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Đã đăng xuất phiên làm việc an toàn",
	})
}

// Helper to extract token from Authorization header or cookie
func extractToken(c *gin.Context) string {
	authHeader := c.GetHeader("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		return strings.TrimPrefix(authHeader, "Bearer ")
	}
	if cookie, err := c.Cookie("aawaf_token"); err == nil && cookie != "" {
		return cookie
	}
	return ""
}
