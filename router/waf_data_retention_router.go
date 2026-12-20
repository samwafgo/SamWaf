package router

import (
	"SamWaf/api"
	"github.com/gin-gonic/gin"
)

type WafDataRetentionRouter struct{}

func (receiver *WafDataRetentionRouter) InitWafDataRetentionRouter(group *gin.RouterGroup) {
	wafApi := api.APIGroupAPP.WafDataRetentionApi
	router := group.Group("")
	router.POST("/api/v1/wafhost/dataretention/list", wafApi.GetListApi)
	router.GET("/api/v1/wafhost/dataretention/detail", wafApi.GetDetailApi)
	router.POST("/api/v1/wafhost/dataretention/edit", wafApi.ModifyApi)
	router.GET("/api/v1/wafhost/dataretention/stats_status", wafApi.GetStatsStatusApi)
	router.POST("/api/v1/wafhost/dataretention/run_cleanup", wafApi.RunCleanupApi)
	router.POST("/api/v1/wafhost/dataretention/vacuum", wafApi.VacuumStatsApi)
	router.GET("/api/v1/wafhost/dataretention/log_status", wafApi.GetLogStatusApi)
	router.POST("/api/v1/wafhost/dataretention/log_run_cleanup", wafApi.RunLogCleanupApi)
	router.POST("/api/v1/wafhost/dataretention/log_vacuum", wafApi.VacuumLogApi)
}
