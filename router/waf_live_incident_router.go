package router

import (
	"SamWaf/api"

	"github.com/gin-gonic/gin"
)

type WafLiveIncidentRouter struct{}

func (s *WafLiveIncidentRouter) InitWafLiveIncidentRouter(group *gin.RouterGroup) {
	liveApi := api.APIGroupAPP.WafLiveIncidentApi
	r := group.Group("")
	r.GET("/api/v1/live_incident/active", liveApi.GetActiveApi)
	r.POST("/api/v1/live_incident/list", liveApi.ListApi)
	r.POST("/api/v1/live_incident/mute", liveApi.MuteApi)
	r.GET("/api/v1/live_incident/policy", liveApi.GetPolicyApi)
	r.POST("/api/v1/live_incident/policy", liveApi.SavePolicyApi)
}
