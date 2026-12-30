package utils

import (
	"SamWaf/common/i18n"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	LangZH = "zh_CN"
	LangEN = "en_US"
	LangRU = "ru_RU"
)

// NormalizeLang 将前端请求头、查询参数或 Accept-Language 片段归一为标准语言标识。
// 与 i18n.NormalizeLang 保持完全一致：仅支持 zh_CN / en_US / ru_RU，其余回退 zh_CN。
func NormalizeLang(raw string) string {
	return i18n.NormalizeLang(raw)
}

// LangBase 提取短语种码（如 zh_CN -> zh, en_US -> en, ru_RU -> ru），用于 i18n Map 查找。
func LangBase(lang string) string {
	norm := NormalizeLang(lang)
	if idx := strings.IndexByte(norm, '_'); idx > 0 {
		return strings.ToLower(norm[:idx])
	}
	return strings.ToLower(norm)
}

// ResolveLang 按优先级从多个候选语言值中取首个非空项并归一化，全空时回退 zh_CN。
func ResolveLang(candidates ...string) string {
	for _, c := range candidates {
		if strings.TrimSpace(c) != "" {
			return NormalizeLang(c)
		}
	}
	return LangZH
}

// ResolveRequestLang 解析管理端请求语言：middleware 写入的 samwaf_lang > X-Lang 头 > ?lang= > zh_CN。
func ResolveRequestLang(c *gin.Context) string {
	if c == nil {
		return LangZH
	}
	if v, ok := c.Get("samwaf_lang"); ok {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			return NormalizeLang(s)
		}
	}
	if c.Request == nil {
		return LangZH
	}
	if s := c.GetHeader("X-Lang"); strings.TrimSpace(s) != "" {
		return NormalizeLang(s)
	}
	if s := c.Query("lang"); strings.TrimSpace(s) != "" {
		return NormalizeLang(s)
	}
	return LangZH
}
