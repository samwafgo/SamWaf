package utils

import "strings"

const (
	LangZH = "zh_CN"
	LangEN = "en_US"
	LangRU = "ru_RU"
)

// NormalizeLang 将前端请求头、查询参数或 Accept-Language 片段归一为标准语言标识。
// 空值或非法值统一回退为 zh_CN。
func NormalizeLang(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return LangZH
	}
	// 兼容 Accept-Language 列表格式（如 "ru-RU,ru;q=0.9,en;q=0.8"）
	if idx := strings.IndexByte(s, ','); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if idx := strings.IndexByte(s, ';'); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if s == "" {
		return LangZH
	}
	s = strings.ReplaceAll(s, "-", "_")
	lower := strings.ToLower(s)
	switch {
	case lower == "zh" || strings.HasPrefix(lower, "zh_"):
		return LangZH
	case lower == "en" || strings.HasPrefix(lower, "en_"):
		return LangEN
	case lower == "ru" || strings.HasPrefix(lower, "ru_"):
		return LangRU
	}
	// 保留未来社区语言的规范形式（如 ja_JP / de_DE / fr）
	parts := strings.Split(s, "_")
	base := strings.ToLower(strings.TrimSpace(parts[0]))
	if len(base) < 2 || len(base) > 3 {
		return LangZH
	}
	for i := 0; i < len(base); i++ {
		if base[i] < 'a' || base[i] > 'z' {
			return LangZH
		}
	}
	if len(parts) >= 2 && len(parts[1]) == 2 {
		region := strings.ToUpper(strings.TrimSpace(parts[1]))
		validRegion := true
		for i := 0; i < len(region); i++ {
			if region[i] < 'A' || region[i] > 'Z' {
				validRegion = false
				break
			}
		}
		if validRegion {
			return base + "_" + region
		}
	}
	return base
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
