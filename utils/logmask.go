package utils

import (
	"net/url"
	"strings"
	"unicode"
)

const LogMaskedMarker = "[MASKED]"

// sensitiveLogFieldTokens 字段名按分隔符和 camelCase 拆词后命中的敏感词。
var sensitiveLogFieldTokens = map[string]struct{}{
	"session":    {},
	"auth":       {},
	"token":      {},
	"secret":     {},
	"passwd":     {},
	"password":   {},
	"credential": {},
	"key":        {},
	"sid":        {},
	"jwt":        {},
}

// sensitiveLogFieldCompounds 常见的不拆分连写字段名。
var sensitiveLogFieldCompounds = map[string]struct{}{
	"apikey":        {},
	"accesstoken":   {},
	"refreshtoken":  {},
	"idtoken":       {},
	"authtoken":     {},
	"sessionid":     {},
	"jsessionid":    {},
	"phpsessid":     {},
	"csrftoken":     {},
	"secretkey":     {},
	"privatekey":    {},
	"clientsecret":  {},
	"authorization": {},
	"pushkey":       {},
	"credentials":   {},
}

// IsSensitiveLogField 按词边界判断字段名是否携带凭证。
// 拆词规则：非字母数字分隔符 + camelCase 边界（pushKey -> push/key，api_key -> api/key），
// 常见连写（apikey、accessToken 小写化后 accesstoken）走白名单，避免把 keyword/author/inside 误判。
func IsSensitiveLogField(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	if _, ok := sensitiveLogFieldCompounds[strings.ToLower(name)]; ok {
		return true
	}
	for _, token := range splitLogFieldTokens(name) {
		if _, ok := sensitiveLogFieldTokens[token]; ok {
			return true
		}
	}
	return false
}

func splitLogFieldTokens(name string) []string {
	runes := []rune(name)
	tokens := make([]string, 0, 2)
	start := 0
	flush := func(end int) {
		if end > start {
			tokens = append(tokens, strings.ToLower(string(runes[start:end])))
		}
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush(i)
			start = i + 1
			continue
		}
		if i == start || !unicode.IsUpper(r) {
			continue
		}
		prev := runes[i-1]
		nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
		if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
			flush(i)
			start = i
		}
	}
	flush(len(runes))
	return tokens
}

// MaskSensitiveQuery 抹掉查询串中敏感参数的值，保留参数名与原编码。
func MaskSensitiveQuery(query string) string {
	if query == "" {
		return ""
	}
	parts := strings.Split(query, "&")
	changed := false
	for i, part := range parts {
		name, _, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		check := name
		if dec, err := url.QueryUnescape(name); err == nil {
			check = dec
		}
		if IsSensitiveLogField(check) {
			parts[i] = name + "=" + LogMaskedMarker
			changed = true
		}
	}
	if !changed {
		return query
	}
	return strings.Join(parts, "&")
}
