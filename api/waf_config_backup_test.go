package api

import (
	"SamWaf/enums"
	"SamWaf/middleware"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// TestConfigBackupRBACSuperAdminOnly 验证配置备份接口仅放行超级管理员（含空角色兼容），
// 拒绝系统管理员、安全管理员、审计管理员。
func TestConfigBackupRBACSuperAdminOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	roles := []struct {
		role        string
		wantReached bool
	}{
		{enums.ROLE_SUPER_ADMIN, true},
		{"", true}, // 历史空角色经 NormalizeRole 视为超管
		{enums.ROLE_SYSTEM_ADMIN, false},
		{enums.ROLE_SECURITY_ADMIN, false},
		{enums.ROLE_AUDIT_ADMIN, false},
	}

	for _, tc := range roles {
		t.Run("role="+tc.role, func(t *testing.T) {
			r := gin.New()
			r.Use(func(c *gin.Context) {
				c.Set("userRole", tc.role)
				c.Set("loginAccount", "tester")
				c.Next()
			})
			reached := false
			g := r.Group("")
			g.Use(middleware.RequireRole(enums.ROLE_SYSTEM_ADMIN), middleware.RequireRole(enums.ROLE_SUPER_ADMIN))
			g.GET("/api/v1/configbackup/summary", func(c *gin.Context) {
				reached = true
				c.String(http.StatusOK, "ok")
			})

			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/configbackup/summary", nil))
			if reached != tc.wantReached {
				t.Fatalf("role=%q reached=%v want=%v body=%s", tc.role, reached, tc.wantReached, w.Body.String())
			}
			if !tc.wantReached && !strings.Contains(w.Body.String(), `"code":-403`) {
				t.Fatalf("role=%q 期望返回 -403 拒绝码，实际 body=%s", tc.role, w.Body.String())
			}
		})
	}
}

// TestConfigBackupApplyRequiresConfirm 验证未勾选 confirm 时拒绝执行导入与回滚。
func TestConfigBackupApplyRequiresConfirm(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("loginAccount", "admin")
		c.Set("userRole", enums.ROLE_SUPER_ADMIN)
		c.Next()
	})
	bapi := &WafConfigBackupApi{}
	r.POST("/api/v1/configbackup/apply", bapi.ApplyApi)
	r.POST("/api/v1/configbackup/rollback", bapi.RollbackApi)

	// Apply confirm=false
	body, _ := json.Marshal(map[string]any{"preview_token": "tok", "mode": "replace", "confirm": false})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/configbackup/apply", bytes.NewReader(body)))
	if !strings.Contains(w.Body.String(), "确认") {
		t.Fatalf("未确认导入应当返回拒绝提示，实际: %s", w.Body.String())
	}

	// Rollback confirm=false
	body2, _ := json.Marshal(map[string]any{"file_name": "pre_import_20261201_120000.samwafconfig", "confirm": false})
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, httptest.NewRequest(http.MethodPost, "/api/v1/configbackup/rollback", bytes.NewReader(body2)))
	if !strings.Contains(w2.Body.String(), "确认") {
		t.Fatalf("未确认回滚应当返回拒绝提示，实际: %s", w2.Body.String())
	}
}
