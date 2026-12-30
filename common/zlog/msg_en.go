package zlog

import (
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// 服务器日志始终输出英文技术文本，与界面 X-Lang 无关。
// 所有消息与字段在写入 zap 前经过 localizeServerLog + 密钥掩码处理。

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

// serverLogKeyEN 仅翻译明确的日志结构化 key（偶数位 inter），不碰奇数位的 value。
var serverLogKeyEN = map[string]string{
	"条数":     "count",
	"数量":     "count",
	"耗时":     "elapsed",
	"耗时(毫秒)": "elapsed_ms",
	"耗时(ms)": "elapsed_ms",
	"主机":     "host",
	"域名":     "domain",
	"端口":     "port",
	"路径":     "path",
	"文件":     "file",
	"目录":     "dir",
	"动作":     "action",
	"原因":     "reason",
	"类型":     "type",
	"状态":     "status",
	"错误":     "error",
	"来源":     "source",
	"目标":     "target",
	"用户":     "user",
	"账号":     "account",
	"方法":     "method",
	"参数":     "params",
	"表":      "table",
	"表名":     "table",
	"分区":     "partition",
	"任务":     "task",
	"规则":     "rule",
	"规则ID":   "rule_id",
	"证书":     "cert",
	"后端":     "backend",
	"后端ID":   "backend_id",
	"后端IP":   "backend_ip",
	"后端端口":   "backend_port",
	"超时":     "timeout",
	"重试次数":   "retries",
	"次数":     "count",
	"字节":     "bytes",
	"大小":     "size",
	"长度":     "length",
	"协议":     "protocol",
	"服务":     "service",
	"模块":     "module",
	"版本":     "version",
	"结果":     "result",
	"事件":     "event",
	"消息":     "message",
	"字段":     "field",
	"值":      "value",
	"键":      "key",
	"过期时间":   "expire_time",
	"更新时间":   "update_time",
	"创建时间":   "create_time",
	"客户端IP":  "client_ip",
	"索引":     "index",
	"总数":     "total",
	"成功数":    "success_count",
	"失败数":    "fail_count",
	"剩余":     "remaining",
	"模式":     "mode",
	"节点":     "node",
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
		return localizeServerLog(maskServerLogSecretsInText(x))
	case error:
		rv := reflect.ValueOf(x)
		if rv.Kind() == reflect.Ptr && rv.IsNil() {
			return "<nil>"
		}
		return localizeServerLog(maskServerLogSecretsInText(x.Error()))
	case zap.Field:
		return sanitizeZapField(x)
	case map[string]interface{}:
		out := make(map[string]interface{}, len(x))
		for k, val := range x {
			if isSensitiveLogFieldKey(k) {
				out[k] = "***"
			} else {
				out[localizeLogMapKey(k)] = sanitizeLogValueDepth(val, depth+1)
			}
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, val := range x {
			if isSensitiveLogFieldKey(k) {
				out[k] = "***"
			} else {
				out[localizeLogMapKey(k)] = localizeServerLog(maskServerLogSecretsInText(val))
			}
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			out[i] = localizeServerLog(maskServerLogSecretsInText(s))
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
		return v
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
		if t, ok := rv.Interface().(interface {
			MarshalLogObject(zapcore.ObjectEncoder) error
		}); ok {
			_ = t
			return v
		}
		if _, ok := rv.Interface().(interface{ String() string }); ok {
			return v
		}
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
				out[localizeLogMapKey(k)] = sanitizeLogValueDepth(iter.Value().Interface(), depth+1)
			}
		}
		return out
	default:
		return v
	}
}

// localizeLogMapKey 翻译 map key 中的 Han 片段；ASCII/敏感 key 由调用方单独处理。
func localizeLogMapKey(k string) string {
	if !hasHanRune(k) {
		return k
	}
	return localizeServerLog(maskServerLogSecretsInText(k))
}

// prepareLogInter 归一化 inter 参数：转换 error、翻译 key、对 value 做掩码并翻译。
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
			if en, found := serverLogKeyEN[ks]; found {
				key = en
			} else if !sensitive {
				key = localizeLogMapKey(ks)
			}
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
	userName := isUserEntityNameLogKey(f.Key)
	switch f.Type {
	case zapcore.StringType:
		if userName {
			return zap.String(f.Key, maskServerLogSecretsInText(f.String))
		}
		return zap.String(f.Key, localizeServerLog(maskServerLogSecretsInText(f.String)))
	case zapcore.ErrorType:
		if err, ok := f.Interface.(error); ok && err != nil {
			return zap.String(f.Key, sanitizeLogValue(err).(string))
		}
		if f.Interface != nil {
			return zap.String(f.Key, localizeServerLog(maskServerLogSecretsInText(fmt.Sprint(f.Interface))))
		}
		if f.String != "" {
			return zap.String(f.Key, localizeServerLog(maskServerLogSecretsInText(f.String)))
		}
	case zapcore.BinaryType:
		if b, ok := f.Interface.([]byte); ok {
			return zap.String(f.Key, localizeServerLog(maskServerLogSecretsInText(string(b))))
		}
	case zapcore.StringerType:
		if f.Interface != nil {
			return zap.String(f.Key, localizeServerLog(maskServerLogSecretsInText(fmt.Sprint(f.Interface))))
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

// ---- 英文消息翻译 ----

func isFormatVerbEnd(b byte) bool {
	return strings.IndexByte("vTtbcdoOqxXUeEfFgGsxp", b) >= 0
}

type logFormatPattern struct {
	en     string
	re     *regexp.Regexp
	chunk0 string // 第一段静态文本，用于快速预筛
}

var (
	compiledFormatsOnce sync.Once
	compiledFormats     []logFormatPattern
)

func buildFormatRegex(format string) (*regexp.Regexp, int, string) {
	var b strings.Builder
	b.WriteString("^")
	verbs := 0
	firstChunk := ""
	for i := 0; i < len(format); {
		if format[i] != '%' {
			start := i
			for i < len(format) && format[i] != '%' {
				i++
			}
			lit := format[start:i]
			if firstChunk == "" {
				firstChunk = lit
			}
			b.WriteString(regexp.QuoteMeta(lit))
			continue
		}
		if i+1 < len(format) && format[i+1] == '%' {
			b.WriteString(regexp.QuoteMeta("%"))
			i += 2
			continue
		}
		j := i + 1
		for j < len(format) && !isFormatVerbEnd(format[j]) {
			j++
		}
		if j < len(format) {
			b.WriteString("(.*)")
			verbs++
			i = j + 1
		} else {
			b.WriteString("%")
			i++
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, 0, ""
	}
	return re, verbs, firstChunk
}

func getCompiledFormats() []logFormatPattern {
	compiledFormatsOnce.Do(func() {
		for zh, en := range serverLogEN {
			if !strings.Contains(zh, "%") {
				continue
			}
			re, verbs, chunk0 := buildFormatRegex(zh)
			if re == nil || verbs == 0 {
				continue
			}
			_, enVerbs, _ := buildFormatRegex(en)
			if enVerbs != verbs {
				continue
			}
			compiledFormats = append(compiledFormats, logFormatPattern{en: en, re: re, chunk0: chunk0})
		}
		sort.Slice(compiledFormats, func(i, j int) bool {
			return compiledFormats[i].re.String() < compiledFormats[j].re.String()
		})
	})
	return compiledFormats
}

func replaceVerbsSequential(enTpl string, captures []string) string {
	var b strings.Builder
	ci := 0
	for i := 0; i < len(enTpl); {
		if enTpl[i] != '%' {
			b.WriteByte(enTpl[i])
			i++
			continue
		}
		if i+1 < len(enTpl) && enTpl[i+1] == '%' {
			b.WriteString("%%")
			i += 2
			continue
		}
		j := i + 1
		for j < len(enTpl) && !isFormatVerbEnd(enTpl[j]) {
			j++
		}
		if j < len(enTpl) && ci < len(captures) {
			b.WriteString(captures[ci])
			ci++
			i = j + 1
		} else {
			b.WriteByte(enTpl[i])
			i++
		}
	}
	return b.String()
}

// matchLogFormatMessage 用格式模板匹配运行时 fmt.Sprintf 已经展开的消息。
func matchLogFormatMessage(msg string) (string, bool) {
	for _, p := range getCompiledFormats() {
		if p.chunk0 != "" && !strings.Contains(msg, p.chunk0) {
			continue
		}
		m := p.re.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		return replaceVerbsSequential(p.en, m[1:]), true
	}
	return "", false
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

func hasHanRune(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

// localizeServerLog 将服务器日志消息本地化为英文技术文本。
// 不含多字节字符或不含 Han 的消息零分配直接返回；X-Lang 不参与此选择。
func localizeServerLog(message string) string {
	if message == "" || !hasNonASCII(message) {
		return message
	}
	// 所有字典 key 与格式模板都包含 Han；俄语/符号等非 Han 多字节文本直接原样返回。
	if !hasHanRune(message) {
		return message
	}
	if en, ok := serverLogEN[message]; ok && en != "" {
		return en
	}
	if en, ok := matchLogFormatMessage(message); ok {
		return en
	}
	// 动态拼接但不在模板库里的中文日志：按 Han/非 Han 分段贪心翻译，保留全部动态参数。
	return translateUnmappedHanMessage(message)
}
