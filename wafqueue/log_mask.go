package wafqueue

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// 落库前报文脱敏：event_payload 的 HEADER/COOKIES/ResHeader/POST_FORM/BODY/RES_BODY 原样落库会把
// Basic 凭据、会话令牌、表单密码、JSON 字段里的 token 和 499 诊断头留在日志库里；
// 窄行 URL/RawQuery 也要抹，GET 凭证常挂查询串上。
// 脱敏只在副本上做、不改动原始 WebLog 对象。

// persistSensitiveHeaders 请求侧一律整体脱敏的头。
var persistSensitiveHeaders = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
}

// persistSensitiveHeaderKeywords 头名带这些关键字的一律脱敏（自定义鉴权头五花八门，按关键字兜底）。
// 与 wafenginecore/clientip_probe.go 的探针脱敏规则同源，改这里要同步改那边。
var persistSensitiveHeaderKeywords = []string{"token", "secret", "password", "passwd", "credential", "api-key", "apikey", "auth", "session", "signature"}

// persistSensitiveFieldKeywords Cookie/表单字段名带这些关键字的，值一律脱敏。
var persistSensitiveFieldKeywords = []string{"session", "auth", "token", "secret", "passwd", "password", "credential", "key", "sid", "jwt"}

const maskedMarker = "[MASKED]"

func isPersistSensitiveHeader(lowerName string) bool {
	if _, ok := persistSensitiveHeaders[lowerName]; ok {
		return true
	}
	for _, kw := range persistSensitiveHeaderKeywords {
		if strings.Contains(lowerName, kw) {
			return true
		}
	}
	return false
}

func isPersistSensitiveField(name string) bool {
	lower := strings.ToLower(name)
	for _, kw := range persistSensitiveFieldKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// maskPersistedHeaderLines 逐行脱敏 joinHeader 拼出的头串（"Name: value\r\n"）。
// res=true 按响应侧规则：只有 Set-Cookie 携带凭据，其余头保留便于排查回源问题。
func maskPersistedHeaderLines(header string, res bool) string {
	if header == "" {
		return ""
	}
	lines := strings.Split(header, "\r\n")
	for i, line := range lines {
		name, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		lower := strings.ToLower(strings.TrimSpace(name))
		sensitive := lower == "set-cookie"
		if !res {
			sensitive = isPersistSensitiveHeader(lower)
		}
		if sensitive {
			lines[i] = name + ": " + maskedMarker
		}
	}
	return strings.Join(lines, "\r\n")
}

// maskPersistedCookies COOKIES 列是 r.Cookies() 的 JSON 数组，按 cookie 名脱敏值。
// JSON 解析失败原样返回：值此时已在 HEADER 的 Cookie 行里被抹掉，不再二次处理。
func maskPersistedCookies(cookies string) string {
	if cookies == "" {
		return ""
	}
	var list []http.Cookie
	if err := json.Unmarshal([]byte(cookies), &list); err != nil {
		return cookies
	}
	changed := false
	for i := range list {
		if isPersistSensitiveField(list[i].Name) {
			list[i].Value = maskedMarker
			changed = true
		}
	}
	if !changed {
		return cookies
	}
	out, err := json.Marshal(list)
	if err != nil {
		return cookies
	}
	return string(out)
}

// maskPersistedForm 表单编码串按字段名脱敏（登录表单密码等）。
func maskPersistedForm(form string) string {
	if form == "" {
		return ""
	}
	parts := strings.Split(form, "&")
	for i, part := range parts {
		name, _, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		if isPersistSensitiveField(name) {
			parts[i] = name + "=" + maskedMarker
		}
	}
	return strings.Join(parts, "&")
}

// maskPersistedQuery 查询串按参数名脱敏（GET 请求的凭证常挂在 ?api_key= 上）。
// RawQuery 入库前已做多轮解码，参数名一般是明文；残留编码再解一次做判定。
func maskPersistedQuery(query string) string {
	if query == "" {
		return ""
	}
	parts := strings.Split(query, "&")
	for i, part := range parts {
		name, _, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		check := name
		if dec, err := url.QueryUnescape(name); err == nil {
			check = dec
		}
		if isPersistSensitiveField(check) {
			parts[i] = name + "=" + maskedMarker
		}
	}
	return strings.Join(parts, "&")
}

// maskPersistedRequestURI 只抹 ? 后的查询串，路径不动（路径做关键字匹配误伤太大）。
func maskPersistedRequestURI(uri string) string {
	path, query, found := strings.Cut(uri, "?")
	if !found {
		return uri
	}
	return path + "?" + maskPersistedQuery(query)
}

var (
	// Go map 打印的请求头（499 诊断 RES_BODY）：Authorization:[Bearer xxx]
	persistedHeaderMapEntryRegex = regexp.MustCompile(`\b([A-Za-z0-9_-]+):\[([^\]]*)\]`)
	// 文本里的头行：Authorization: Bearer xxx
	persistedHeaderLineRegex = regexp.MustCompile(`(?m)^([ \t]*[A-Za-z0-9_-]+[ \t]*:[ \t]*)([^\r\n]+)`)
	persistedBearerRegex     = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	persistedJWTRegex        = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
)

// maskPersistedBody 对落库副本中的请求/响应正文脱敏：
// JSON 按字段名、表单按字段名，文本兜底抹头值/Bearer/JWT。
func maskPersistedBody(body string) string {
	if body == "" {
		return ""
	}
	prefix := ""
	payload := body
	if strings.HasPrefix(payload, "【已脱敏】") {
		prefix = "【已脱敏】"
		payload = strings.TrimPrefix(payload, prefix)
	}
	if masked, ok := maskPersistedJSONBody(payload); ok {
		payload = masked
	} else if strings.Contains(payload, "=") && !strings.ContainsAny(payload, "\r\n") {
		payload = maskPersistedForm(payload)
	}
	payload = maskPersistedInlineSecrets(payload)
	return prefix + payload
}

// maskPersistedJSONBody 递归替换敏感字段的值为 [MASKED]。返回 ok=true 表示原文是合法 JSON。
func maskPersistedJSONBody(body string) (string, bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return body, false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return body, false
	}
	masked, changed := maskPersistedJSONValue(v)
	if !changed {
		return body, true
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(masked); err != nil {
		return body, false
	}
	return strings.TrimRight(buf.String(), "\n"), true
}

func maskPersistedJSONValue(v any) (any, bool) {
	switch x := v.(type) {
	case map[string]any:
		changed := false
		for k, val := range x {
			if isPersistSensitiveField(k) {
				x[k] = maskedMarker
				changed = true
				continue
			}
			if masked, ok := maskPersistedJSONValue(val); ok {
				x[k] = masked
				changed = true
			}
		}
		return x, changed
	case []any:
		changed := false
		for i, val := range x {
			if masked, ok := maskPersistedJSONValue(val); ok {
				x[i] = masked
				changed = true
			}
		}
		return x, changed
	default:
		return v, false
	}
}

// maskPersistedInlineSecrets 处理正文里混入的头行、Go map 头打印（499 RES_BODY）和独立令牌。
func maskPersistedInlineSecrets(s string) string {
	s = persistedHeaderMapEntryRegex.ReplaceAllStringFunc(s, func(m string) string {
		name, _, _ := strings.Cut(m, ":")
		if isPersistSensitiveHeader(strings.ToLower(name)) {
			return name + ":" + maskedMarker
		}
		return m
	})
	s = persistedHeaderLineRegex.ReplaceAllStringFunc(s, func(m string) string {
		name, _, _ := strings.Cut(m, ":")
		if isPersistSensitiveHeader(strings.ToLower(strings.TrimSpace(name))) {
			return name + ": " + maskedMarker
		}
		return m
	})
	s = persistedBearerRegex.ReplaceAllString(s, "Bearer "+maskedMarker)
	s = persistedJWTRegex.ReplaceAllString(s, maskedMarker)
	return s
}
