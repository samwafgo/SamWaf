package router

import (
	"SamWaf/api"
	"SamWaf/model/common/response"

	"github.com/gin-gonic/gin"
)

type WafSpecialRuleRouter struct{}

// denyOpenAPIForSpecialRuleOps 禁止通过 OpenAPI Key 触发规则库磁盘落盘升级与磁盘热重载，仅允许后台登录操作。
func denyOpenAPIForSpecialRuleOps() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetBool("is_openapi") {
			response.AuthFailWithMessage("该接口不允许通过 API Key 访问，请使用后台账号登录", c)
			c.Abort()
			return
		}
		c.Next()
	}
}

func (r *WafSpecialRuleRouter) InitWafSpecialRuleRouter(group *gin.RouterGroup) {
	specialApi := api.APIGroupAPP.WafSpecialRuleApi
	g := group.Group("")
	{
		g.GET("/api/v1/wafhost/specialrule/list", specialApi.ListApi)
		g.POST("/api/v1/wafhost/specialrule/save", specialApi.SaveApi)
		g.POST("/api/v1/wafhost/specialrule/reset", specialApi.ResetApi)
		g.GET("/api/v1/wafhost/specialrule/update/check", specialApi.UpdateCheckApi)
		g.POST("/api/v1/wafhost/specialrule/update/apply", denyOpenAPIForSpecialRuleOps(), specialApi.UpdateApplyApi)
		g.POST("/api/v1/wafhost/specialrule/reload", denyOpenAPIForSpecialRuleOps(), specialApi.ReloadApi)
	}
}
