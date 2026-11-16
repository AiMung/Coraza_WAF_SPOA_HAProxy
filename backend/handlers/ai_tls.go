package handlers

import (
	"net/http"
	"waf-backend/services"

	"github.com/gin-gonic/gin"
)

type AIInspectRequest struct {
	Method    string `json:"method"`
	URI       string `json:"uri"`
	UserAgent string `json:"user_agent"`
	Body      string `json:"body"`
}

type TLSInspectRequest struct {
	JA3Hash   string `json:"ja3_hash"`
	UserAgent string `json:"user_agent"`
}

// POST /api/ai/inspect
func InspectPayloadWithAI(c *gin.Context) {
	var req AIInspectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Dữ liệu payload kiểm tra không hợp lệ: " + err.Error()})
		return
	}

	if req.Method == "" {
		req.Method = "GET"
	}

	result := services.InspectWithAI(req.Method, req.URI, req.UserAgent, req.Body)
	c.JSON(http.StatusOK, result)
}

// POST /api/tls/inspect
func InspectClientTLS(c *gin.Context) {
	var req TLSInspectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Dữ liệu JA3 TLS không hợp lệ"})
		return
	}

	profile := services.InspectTLSFingerprint(req.JA3Hash, req.UserAgent)
	c.JSON(http.StatusOK, profile)
}

// GET /api/tls/signatures
func GetKnownTLSSignatures(c *gin.Context) {
	list := services.GetKnownJA3SignaturesList()
	c.JSON(http.StatusOK, gin.H{
		"total":      len(list),
		"signatures": list,
	})
}
