package router

import (
	"SamWaf/api"

	"github.com/gin-gonic/gin"
)

type WafConfigBackupRouter struct{}

// InitWafConfigBackupRouter 配置备份与一键迁移路由。
// 挂载在 TokenOnly + 超级管理员专属组（见 wafmangeweb/localserver.go），拒绝 OpenAPI Key 与非超管角色。
func (r *WafConfigBackupRouter) InitWafConfigBackupRouter(group *gin.RouterGroup) {
	backupApi := api.APIGroupAPP.WafConfigBackupApi
	g := group.Group("")
	g.GET("/api/v1/configbackup/summary", backupApi.GetSummaryApi)
	g.POST("/api/v1/configbackup/export", backupApi.ExportApi)
	g.POST("/api/v1/configbackup/inspect", backupApi.InspectApi)
	g.POST("/api/v1/configbackup/preview", backupApi.PreviewApi)
	g.POST("/api/v1/configbackup/apply", backupApi.ApplyApi)
	g.POST("/api/v1/configbackup/rollback", backupApi.RollbackApi)
	g.POST("/api/v1/configbackup/snapshot/delete", backupApi.DeleteSnapshotApi)
}
