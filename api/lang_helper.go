package api

import (
	"SamWaf/utils"
	"strings"

	"github.com/gin-gonic/gin"
)

// resolveRequestLang 统一解析管理端请求语言：优先显式入参 explicit（如 POST body 中的 req.Lang），
// 否则走 utils.ResolveRequestLang：middleware 写入的 samwaf_lang > X-Lang 头 > ?lang= > zh_CN。
func resolveRequestLang(c *gin.Context, explicit ...string) string {
	for _, e := range explicit {
		if strings.TrimSpace(e) != "" {
			return utils.ResolveLang(explicit...)
		}
	}
	return utils.ResolveRequestLang(c)
}
