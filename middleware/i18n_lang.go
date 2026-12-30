package middleware

import (
	"SamWaf/utils"

	"github.com/gin-gonic/gin"
)

// LangMiddleware 在请求入口解析语言并写入上下文供响应层与业务层复用。
func LangMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		lang := utils.ResolveRequestLang(c)
		c.Set("samwaf_lang", lang)
		c.Next()
	}
}
