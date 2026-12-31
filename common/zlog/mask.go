package zlog

import (
	"fmt"
	"reflect"
	"regexp"
	"strings"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// mask.go: secret masking for server logs (no translation).

var (
	pemPrivateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)

	// URL credentials: scheme://user:password@host -> scheme://user:***@host
	// 用户名可为空：scheme://:password@host -> scheme://:***@host
	urlCredRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s]*:)[^@\s/]+(@)`)

	// group 1 = 前缀(可选边界符号 + 键 + 分隔符), group 2 = 值整体
	// 左边界 (?:^|[^A-Za-z0-9]) 保留前缀中出现的符号，允许 smtp_password / gpt_token 等复合键。
	secretKVRe   = regexp.MustCompile(`(?i)((?:^|[^A-Za-z0-9])["']?(?:password|passwd|passphrase|pwd|token|secret|app[-_]?secret|access[-_]?token|refresh[-_]?token|api[-_]?key|apikey|private[-_]?key|access[-_]?key|secret[-_]?key|encrypt[-_]?key|aes[-_]?key|hmac(?:[-_]?key)?|proxy[-_]?authorization|authorization|auth|cookie|set[-_]?cookie|初始口令|密码|密钥|口令)["']?\s*(?:=|:|：)\s*)("[^"]*"|'[^']*'|[^\s,;\]}"']+)`)
	secretAuthRe = regexp.MustCompile(`(?i)((?:authorization|proxy-authorization)\s*(?:=|:|：)\s*)("[^"]*"|'[^']*'|(?:Bearer|Basic|Token)\s+[^\s,;\r\n]+|[^\s,;\r\n]+)`)
	cookieKVRe   = regexp.MustCompile(`(?i)((?:cookie|set-cookie)["']?\s*(?:=|:|：)\s*)("[^"]*"|'[^']*'|[^\r\n]+)`)
	headerKeyRe  = regexp.MustCompile(`(?i)((?:x-token|x-api-key|x-key-id)(?:["']?\s*(?:=|:|：)\s*|\s+))("[^"]*"|'[^']*'|[^,\s;"\r\n\]]+)`)
)

func replaceByGroups(s string, re *regexp.Regexp, fn func(prefix, val string) string) string {
	matches := re.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range matches {
		b.WriteString(s[last:m[0]])
		prefix := s[m[2]:m[3]]
		val := s[m[4]:m[5]]
		b.WriteString(fn(prefix, val))
		last = m[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

func maskValueKeepQuotes(val string) string {
	if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
		return `"***"`
	}
	if len(val) >= 2 && val[0] == '\'' && val[len(val)-1] == '\'' {
		return `'***'`
	}
	return "***"
}

// containsASCIIFold reports whether s contains sub, comparing ASCII letters case-insensitively
// without allocating (sub must be lowercase ASCII).
func containsASCIIFold(s, sub string) bool {
	n := len(sub)
	if n == 0 {
		return true
	}
	if len(s) < n {
		return false
	}
	for i := 0; i+n <= len(s); i++ {
		matched := true
		for j := 0; j < n; j++ {
			if s[i+j]|0x20 != sub[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// needsSecretMasking 是 maskServerLogSecretsInText 的零分配预筛。
func needsSecretMasking(s string) bool {
	if strings.Contains(s, "-----BEGIN") ||
		strings.Contains(s, "口令") || strings.Contains(s, "密码") || strings.Contains(s, "密钥") {
		return true
	}
	if strings.IndexByte(s, '@') >= 0 && strings.Contains(s, "://") {
		return true
	}
	for _, marker := range [...]string{"pass", "pwd", "token", "secret", "key", "auth", "cookie", "hmac"} {
		if containsASCIIFold(s, marker) {
			return true
		}
	}
	return false
}

// maskServerLogSecretsInText 掩码字符串内的密码、令牌、Cookie、私钥 PEM 等敏感值。
func maskServerLogSecretsInText(s string) string {
	if s == "" || !needsSecretMasking(s) {
		return s
	}
	out := pemPrivateKeyRe.ReplaceAllString(s, "***PRIVATE_KEY***")
	out = urlCredRe.ReplaceAllString(out, "${1}***${2}")
	out = replaceByGroups(out, secretAuthRe, func(prefix, _ string) string { return prefix + "***" })
	out = replaceByGroups(out, cookieKVRe, func(prefix, val string) string { return prefix + maskValueKeepQuotes(val) })
	out = replaceByGroups(out, secretKVRe, func(prefix, val string) string { return prefix + maskValueKeepQuotes(val) })
	out = replaceByGroups(out, headerKeyRe, func(prefix, val string) string { return prefix + maskValueKeepQuotes(val) })
	return out
}

func isSensitiveLogFieldKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "error" || k == "err" || k == "caller" || k == "ip" {
		return false
	}
	switch k {
	case "access_key", "encrypt_key", "aes_key", "hmac", "secret_key", "api_key":
		return true
	}
	for _, sub := range []string{
		"pass", "pwd", "token", "secret", "cookie", "authorization",
		"api_key", "apikey", "api-key", "credential", "private", "private-key", "salt", "session",
		"access_key", "encrypt_key", "aes_key", "hmac",
		"password", "初始口令", "密码", "密钥", "口令",
	} {
		if strings.Contains(k, sub) {
			return true
		}
	}
	// bare "auth"/"http auth" header names, without catching "author"
	if strings.Contains(k, "auth") && !strings.Contains(k, "author") {
		return true
	}
	return false
}

const sanitizeMaxDepth = 6

func sanitizeLogValue(v interface{}) interface{} {
	return sanitizeLogValueDepth(v, 0)
}

func sanitizeLogValueDepth(v interface{}, depth int) interface{} {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return maskServerLogSecretsInText(x)
	case error:
		rv := reflect.ValueOf(x)
		if rv.Kind() == reflect.Ptr && rv.IsNil() {
			return "<nil>"
		}
		return maskServerLogSecretsInText(x.Error())
	case zap.Field:
		return sanitizeZapField(x)
	case map[string]interface{}:
		out := make(map[string]interface{}, len(x))
		for k, val := range x {
			if isSensitiveLogFieldKey(k) {
				out[k] = "***"
			} else {
				out[k] = sanitizeLogValueDepth(val, depth+1)
			}
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, val := range x {
			if isSensitiveLogFieldKey(k) {
				out[k] = "***"
			} else {
				out[k] = maskServerLogSecretsInText(val)
			}
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			out[i] = maskServerLogSecretsInText(s)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(x))
		for i, item := range x {
			out[i] = sanitizeLogValueDepth(item, depth+1)
		}
		return out
	}
	if depth >= sanitizeMaxDepth {
		return "[truncated]"
	}
	// Typed structs / pointers may implement marshalers/Stringer consumed by zap:
	// sanitize their output before it reaches the encoder.
	if om, ok := v.(interface {
		MarshalLogObject(zapcore.ObjectEncoder) error
	}); ok {
		rv0 := reflect.ValueOf(v)
		if rv0.Kind() == reflect.Ptr && rv0.IsNil() {
			return "<nil>"
		}
		enc := zapcore.NewMapObjectEncoder()
		if err := om.MarshalLogObject(enc); err != nil {
			return "***"
		}
		return sanitizeLogValueDepth(enc.Fields, depth+1)
	}
	if st, ok := v.(fmt.Stringer); ok {
		rv0 := reflect.ValueOf(v)
		if rv0.Kind() == reflect.Ptr && rv0.IsNil() {
			return "<nil>"
		}
		return maskServerLogSecretsInText(st.String())
	}
	// Typed structs / slices / maps (e.g. []model.HttpAuthBase logged via zap.Any):
	// walk fields and mask any value whose field/json name looks like a credential.
	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Ptr || rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return v
		}
		rv = rv.Elem()
	}
	switch rv.Kind() {
	case reflect.Struct:
		out := make(map[string]interface{}, rv.NumField())
		rt := rv.Type()
		for i := 0; i < rv.NumField(); i++ {
			f := rt.Field(i)
			if f.PkgPath != "" { // unexported
				continue
			}
			name := f.Name
			if tag := f.Tag.Get("json"); tag != "" {
				if jn := strings.Split(tag, ",")[0]; jn != "" && jn != "-" {
					name = jn
				}
			}
			if isSensitiveLogFieldKey(name) || isSensitiveLogFieldKey(f.Name) {
				out[name] = "***"
			} else {
				out[name] = sanitizeLogValueDepth(rv.Field(i).Interface(), depth+1)
			}
		}
		return out
	case reflect.Slice, reflect.Array:
		out := make([]interface{}, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			out[i] = sanitizeLogValueDepth(rv.Index(i).Interface(), depth+1)
		}
		return out
	case reflect.Map:
		out := make(map[string]interface{}, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			k := fmt.Sprint(iter.Key().Interface())
			if isSensitiveLogFieldKey(k) {
				out[k] = "***"
			} else {
				out[k] = sanitizeLogValueDepth(iter.Value().Interface(), depth+1)
			}
		}
		return out
	default:
		return v
	}
}

// prepareLogInter 归一化 inter 参数：转换 error、对敏感 key 和 value 做掩码。
func prepareLogInter(inter []interface{}) []interface{} {
	if len(inter) == 0 {
		return inter
	}
	norm := normalizeLogArgs(inter)
	out := make([]interface{}, len(norm))
	for i := 0; i < len(norm); i += 2 {
		if i+1 >= len(norm) {
			out[i] = sanitizeLogValue(norm[i])
			break
		}
		key := norm[i]
		userDataKey := false
		if ks, ok := key.(string); ok {
			sensitive := isSensitiveLogFieldKey(ks)
			if sensitive {
				out[i] = key
				out[i+1] = "***"
				continue
			}
			userDataKey = isUserEntityNameLogKey(ks)
		}
		out[i] = key
		if userDataKey {
			out[i+1] = sanitizeUserLogValue(norm[i+1])
		} else {
			out[i+1] = sanitizeLogValue(norm[i+1])
		}
	}
	return out
}

// isUserEntityNameLogKey identifies log fields whose value is a user-supplied
// entity name (channel/site/rule etc.): mask secrets, but never translate.
func isUserEntityNameLogKey(k string) bool {
	switch k {
	case "channel_name", "channel", "site_name", "host_name", "website_name",
		"group_name", "rule_name", "plugin_name", "nick_name", "account_name",
		"user_name", "name":
		return true
	}
	return false
}

func sanitizeUserLogValue(v interface{}) interface{} {
	switch x := v.(type) {
	case string:
		return maskServerLogSecretsInText(x)
	case error:
		rv := reflect.ValueOf(x)
		if rv.Kind() == reflect.Ptr && rv.IsNil() {
			return "<nil>"
		}
		return maskServerLogSecretsInText(x.Error())
	default:
		return sanitizeLogValue(v)
	}
}

func sanitizeZapField(f zap.Field) zap.Field {
	if isSensitiveLogFieldKey(f.Key) {
		return zap.String(f.Key, "***")
	}
	switch f.Type {
	case zapcore.StringType:
		return zap.String(f.Key, maskServerLogSecretsInText(f.String))
	case zapcore.ErrorType:
		if err, ok := f.Interface.(error); ok && err != nil {
			return zap.String(f.Key, sanitizeLogValue(err).(string))
		}
		if f.Interface != nil {
			return zap.String(f.Key, maskServerLogSecretsInText(fmt.Sprint(f.Interface)))
		}
		if f.String != "" {
			return zap.String(f.Key, maskServerLogSecretsInText(f.String))
		}
	case zapcore.BinaryType:
		if b, ok := f.Interface.([]byte); ok {
			return zap.String(f.Key, maskServerLogSecretsInText(string(b)))
		}
	case zapcore.StringerType:
		if f.Interface != nil {
			return zap.String(f.Key, maskServerLogSecretsInText(fmt.Sprint(f.Interface)))
		}
	case zapcore.ReflectType:
		if f.Interface != nil {
			return zap.Any(f.Key, sanitizeLogValue(f.Interface))
		}
	}
	return f
}

func sanitizeZapFields(fields []zap.Field) []zap.Field {
	if len(fields) == 0 {
		return fields
	}
	out := make([]zap.Field, len(fields))
	for i, f := range fields {
		out[i] = sanitizeZapField(f)
	}
	return out
}
