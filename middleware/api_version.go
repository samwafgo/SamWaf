package middleware

import (
	"SamWaf/model/common/response"

	"github.com/gin-gonic/gin"
)

// APIVersion 校验请求头 X-SamWaf-Api-Version 的合法性。
//
// 只做校验，不做改写：响应改写发生在 response.Result 里，因为那一层才拿到最终响应体，
// 且 OpenAPI 与加密通道都汇聚在那里。把校验前移到这里是为了让「写错版本号」得到
// 明确的失败，而不是静默按最新行为返回——后者会让客户端以为自己拿到了旧形状。
//
// 未携带版本头一律放行：该能力必须对存量调用方完全无感。
func APIVersion() gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := c.GetHeader(response.HeaderAPIVersion)
		version, declared, err := response.APIVersionFromHeader(raw)
		if err != nil {
			response.FailWithMessage(err.Error(), c)
			c.Abort()
			return
		}
		if declared {
			// 回显最终生效日期，客户端据此确认服务端与其理解一致。
			c.Header(response.ResponseHeaderAPIVersion, version)
		}
		c.Next()
	}
}
