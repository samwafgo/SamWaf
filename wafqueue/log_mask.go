package wafqueue

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"SamWaf/utils"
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

// persistPublicMetadataHeaders 名称命中敏感关键字但内容仅为公开元数据的标准头（RFC 9421），
// 不含私钥或用户凭据，保留原值便于排障；Signature 签名值本身与自定义签名头仍继续脱敏。
var persistPublicMetadataHeaders = map[string]struct{}{
	"signature-agent": {},
	"signature-input": {},
}

// persistSensitiveHeaderKeywords 头名带这些关键字的一律脱敏（自定义鉴权头五花八门，按关键字兜底）。
// 与 wafenginecore/clientip_probe.go 的探针脱敏规则同源，改这里要同步改那边。
var persistSensitiveHeaderKeywords = []string{"token", "secret", "password", "passwd", "credential", "api-key", "apikey", "auth", "session", "signature"}

const maskedMarker = utils.LogMaskedMarker

func isPersistSensitiveHeader(lowerName string) bool {
	if _, ok := persistPublicMetadataHeaders[lowerName]; ok {
		return false
	}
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
	return utils.IsSensitiveLogField(name)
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

// maskPersistedQuery 查询串按参数名脱敏（GET 请求的凭证常挂在 ?api_key= 上）。
// RawQuery 入库前已做多轮解码，参数名一般是明文；残留编码再解一次做判定。
func maskPersistedQuery(query string) string {
	return utils.MaskSensitiveQuery(query)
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

var persistedInlineHeaderHints = []string{"authorization", "cookie", "token", "secret", "password", "passwd", "credential", "api-key", "apikey", "auth", "session", "signature"}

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

// maskPersistedJSONBody 扫描 JSON 键值对并就地替换敏感字段的值为 [MASKED]。
// 不要求 JSON 完整（Body 可能已被截断），保持原格式和键顺序；返回 ok=true 表示看起来是 JSON。
func maskPersistedJSONBody(body string) (string, bool) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return body, false
	}
	type replacement struct {
		start, end int
		text       string
	}
	var reps []replacement
	for i := 0; i < len(body); {
		if body[i] != '"' {
			i++
			continue
		}
		keyEnd, closed := scanJSONString(body, i)
		if !closed {
			break
		}
		var key string
		if err := json.Unmarshal([]byte(body[i:keyEnd]), &key); err != nil {
			i = keyEnd
			continue
		}
		j := keyEnd
		for j < len(body) && isJSONSpace(body[j]) {
			j++
		}
		if j >= len(body) || body[j] != ':' {
			i = keyEnd
			continue
		}
		j++
		for j < len(body) && isJSONSpace(body[j]) {
			j++
		}
		if j >= len(body) {
			break
		}
		valStart := j
		var valEnd int
		switch body[j] {
		case '"':
			valEnd, closed = scanJSONString(body, j)
			if !closed {
				valEnd = len(body)
			}
		case '{', '[':
			// 敏感键对应对象/数组时不整体替换，继续扫描内部键值对。
			i = j
			continue
		default:
			valEnd = j
			for valEnd < len(body) && !isJSONSpace(body[valEnd]) && body[valEnd] != ',' && body[valEnd] != '}' && body[valEnd] != ']' {
				valEnd++
			}
			if valEnd == valStart {
				i = j
				continue
			}
		}
		if isPersistSensitiveField(key) {
			reps = append(reps, replacement{valStart, valEnd, `"` + maskedMarker + `"`})
		}
		i = valEnd
	}
	if len(reps) == 0 {
		return body, true
	}
	var b strings.Builder
	last := 0
	for _, r := range reps {
		b.WriteString(body[last:r.start])
		b.WriteString(r.text)
		last = r.end
	}
	b.WriteString(body[last:])
	return b.String(), true
}

// scanJSONString 从 start 处的引号开始扫描 JSON 字符串，返回结束位置（含右引号）和是否闭合。
func scanJSONString(s string, start int) (int, bool) {
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1, true
		}
	}
	return len(s), false
}

func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

// maskPersistedInlineSecrets 处理正文里混入的头行、Go map 头打印（499 RES_BODY）和独立令牌。
func maskPersistedInlineSecrets(s string) string {
	lower := strings.ToLower(s)
	if strings.Contains(s, ":") && containsPersistedInlineHeaderHint(lower) {
		if strings.Contains(s, "[") {
			s = persistedHeaderMapEntryRegex.ReplaceAllStringFunc(s, func(m string) string {
				name, _, _ := strings.Cut(m, ":")
				if isPersistSensitiveHeader(strings.ToLower(name)) {
					return name + ":" + maskedMarker
				}
				return m
			})
		}
		s = persistedHeaderLineRegex.ReplaceAllStringFunc(s, func(m string) string {
			name, _, _ := strings.Cut(m, ":")
			if isPersistSensitiveHeader(strings.ToLower(strings.TrimSpace(name))) {
				return name + ": " + maskedMarker
			}
			return m
		})
	}
	if strings.Contains(lower, "bearer") {
		s = persistedBearerRegex.ReplaceAllString(s, "Bearer "+maskedMarker)
	}
	if strings.Contains(lower, "eyj") {
		s = persistedJWTRegex.ReplaceAllString(s, maskedMarker)
	}
	return s
}

func containsPersistedInlineHeaderHint(lower string) bool {
	for _, hint := range persistedInlineHeaderHints {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}
