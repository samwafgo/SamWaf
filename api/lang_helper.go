package api

import (
	"SamWaf/utils"

	"github.com/gin-gonic/gin"
)

// resolveRequestLang 统一解析管理端请求语言：优先 X-Lang 请求头，其次显式入参/旧 ?lang= 查询参数，最终回退 zh_CN。
// 若调用方传入了显式非空 explicit（如 POST body 中的 req.Lang），且非默认值，优先采用 explicit，保证向后兼容。
func resolveRequestLang(c *gin.Context, explicit ...string) string {
	candidates := make([]string, 0, len(explicit)+2)
	if c != nil {
		// 显式参数优先于默认回退；若请求头 X-Lang 存在且显式参数为空，直接取 X-Lang
		for _, e := range explicit {
			candidates = append(candidates, e)
		}
		candidates = append(candidates, c.GetHeader("X-Lang"), c.Query("lang"))
	} else {
		candidates = append(candidates, explicit...)
	}
	return utils.ResolveLang(candidates...)
}
