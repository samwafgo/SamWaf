package router

import (
	"SamWaf/api"
	"SamWaf/model/common/response"

	"github.com/gin-gonic/gin"
)

type WafBotPackRouter struct{}

// denyOpenAPIForBotPackOps 禁止通过 OpenAPI Key 触发爬虫库磁盘落盘升级与磁盘热重载，仅允许后台登录操作。
func denyOpenAPIForBotPackOps() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetBool("is_openapi") {
			response.AuthFailWithMessage("该接口不允许通过 API Key 访问，请使用后台账号登录", c)
			c.Abort()
			return
		}
		c.Next()
	}
}

func (r *WafBotPackRouter) InitWafBotPackRouter(group *gin.RouterGroup) {
	botApi := api.APIGroupAPP.WafBotPackApi
	g := group.Group("")
	{
		g.GET("/api/v1/wafhost/botpack/list", botApi.ListApi)
		g.POST("/api/v1/wafhost/botpack/save", botApi.SaveApi)
		g.POST("/api/v1/wafhost/botpack/toggle", botApi.ToggleApi)
		g.POST("/api/v1/wafhost/botpack/del", botApi.DelApi)
		g.POST("/api/v1/wafhost/botpack/test", botApi.TestApi)
		g.POST("/api/v1/wafhost/botpack/threat_link", botApi.ThreatLinkApi)
		g.GET("/api/v1/wafhost/botpack/update/check", botApi.UpdateCheckApi)
		g.POST("/api/v1/wafhost/botpack/update/apply", denyOpenAPIForBotPackOps(), botApi.UpdateApplyApi)
		g.POST("/api/v1/wafhost/botpack/reload", denyOpenAPIForBotPackOps(), botApi.ReloadApi)
	}
}
