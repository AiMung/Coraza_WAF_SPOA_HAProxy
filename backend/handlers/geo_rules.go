package handlers

import (
	"net/http"
	"strconv"
	"waf-backend/database"
	"waf-backend/services"

	"github.com/gin-gonic/gin"
)

// GET /api/geo-rules
func GetGeoRules(c *gin.Context) {
	rules, err := services.LoadGeoRules()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, rules)
}

// POST /api/geo-rules
func AddGeoRule(c *gin.Context) {
	var req database.GeoRule
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Dữ liệu cấu hình quốc gia không hợp lệ"})
		return
	}

	if req.CountryCode == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Mã quốc gia (Country Code) không được để trống"})
		return
	}

	if err := services.AddGeoRule(req); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	services.LogAdminActionFromContext(c, "CREATE_GEO_RULE", req.CountryCode, "Tạo quy tắc chặn/cho phép quốc gia "+req.CountryName)
	c.JSON(http.StatusOK, gin.H{"message": "Đã thêm quy tắc kiểm soát địa lý (Geo-Fencing) thành công"})
}

// DELETE /api/geo-rules/:id
func DeleteGeoRule(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ID không hợp lệ"})
		return
	}

	if err := services.DeleteGeoRule(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	services.LogAdminActionFromContext(c, "DELETE_GEO_RULE", idStr, "Xóa quy tắc Geo-Fencing ID "+idStr)
	c.JSON(http.StatusOK, gin.H{"message": "Đã xóa quy tắc Geo-Fencing"})
}

// POST /api/geo-rules/:id/toggle
func ToggleGeoRule(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ID không hợp lệ"})
		return
	}

	if err := services.ToggleGeoRule(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	services.LogAdminActionFromContext(c, "TOGGLE_GEO_RULE", idStr, "Chuyển trạng thái quy tắc Geo-Fencing ID "+idStr)
	c.JSON(http.StatusOK, gin.H{"message": "Đã chuyển đổi trạng thái quy tắc Geo-Fencing"})
}
