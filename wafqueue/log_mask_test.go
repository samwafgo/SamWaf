package wafqueue

import (
	"SamWaf/global"
	"SamWaf/innerbean"
	"strings"
	"testing"
)

// webdavLog 复刻 issue #1050 场景：WebDAV Basic 认证请求。
// 敏感值统一带字母 n，命中旧展示层正则的断尾盲区。
func webdavLog() *innerbean.WebLog {
	return &innerbean.WebLog{
		REQ_UUID:  "mask-1",
		HOST_CODE: "h1",
		USER_CODE: "u1",
		URL:       "/dav/files?api_key=9n8kss&path=/x",
		RawQuery:  "api_key=9n8kss&path=%2Fx",
		HEADER: "Host: xxxx.com\r\n" +
			"Authorization: Basic dXNlcjpwYXNzd29yZA0K\r\n" + // base64(用户:密码)，含 n
			"X-Custom-Token: tok3nvalue\r\n" +
			"User-Agent: curl\r\n",
		COOKIES:   `[{"name":"sessionid","value":"sessi0nvalue"},{"name":"theme","value":"dark"}]`,
		POST_FORM: "username=alice&password=p4ssw0rd&page=1",
		ResHeader: "HTTP/1.1 401 Unauthorized\r\n" +
			"WWW-Authenticate: Basic realm=\"WebDAV\"\r\n" +
			"Set-Cookie: sessionid=abc123; Path=/\r\n",
		Day:    20261105,
		SrcURL: []byte("/dav/files?api_key=9n8kss&path=/x"),
	}
}

func TestExtractPayloadMasksCredentials(t *testing.T) {
	old := global.GCONFIG_RECORD_LOG_DESENSITIZE
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 1
	defer func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = old }()

	lg := webdavLog()
	rawHeader := lg.HEADER
	p := extractPayload(lg, PayloadKindEvent)
	if p == nil {
		t.Fatal("报文不应为空")
	}

	// 敏感头整体抹掉
	for _, secret := range []string{"dXNlcjpwYXNzd29yZA0K", "tok3nvalue"} {
		if strings.Contains(p.HEADER, secret) {
			t.Fatalf("HEADER 仍含明文凭证 %q: %q", secret, p.HEADER)
		}
	}
	if !strings.Contains(p.HEADER, "Authorization: [MASKED]") ||
		!strings.Contains(p.HEADER, "X-Custom-Token: [MASKED]") {
		t.Fatalf("敏感头未脱敏: %q", p.HEADER)
	}
	// 非敏感头保留
	if !strings.Contains(p.HEADER, "User-Agent: curl") || !strings.Contains(p.HEADER, "Host: xxxx.com") {
		t.Fatalf("非敏感头不应被动过: %q", p.HEADER)
	}

	// Cookie：敏感名脱敏、普通名保留
	if strings.Contains(p.COOKIES, "sessi0nvalue") || !strings.Contains(p.COOKIES, maskedMarker) {
		t.Fatalf("敏感 Cookie 未脱敏: %q", p.COOKIES)
	}
	if !strings.Contains(p.COOKIES, "dark") {
		t.Fatalf("普通 Cookie 不应被脱敏: %q", p.COOKIES)
	}

	// 表单：密码脱敏、其他字段保留
	if strings.Contains(p.POST_FORM, "p4ssw0rd") || !strings.Contains(p.POST_FORM, "password="+maskedMarker) {
		t.Fatalf("表单密码未脱敏: %q", p.POST_FORM)
	}
	// 查询串：敏感参数抹值、普通参数保留（窄行 URL/RawQuery 与报文 SrcURL 同规则）
	if !strings.Contains(p.POST_FORM, "username=alice") {
		t.Fatalf("普通表单字段不应被脱敏: %q", p.POST_FORM)
	}
	if strings.Contains(string(p.SrcURL), "9n8kss") ||
		!strings.Contains(string(p.SrcURL), "api_key="+maskedMarker) ||
		!strings.Contains(string(p.SrcURL), "path=/x") {
		t.Fatalf("SrcURL 查询串脱敏不对: %q", p.SrcURL)
	}

	// 响应头：Set-Cookie 脱敏，WWW-Authenticate realm 保留（排查认证流程要用）
	if strings.Contains(p.ResHeader, "abc123") || !strings.Contains(p.ResHeader, "Set-Cookie: [MASKED]") {
		t.Fatalf("Set-Cookie 未脱敏: %q", p.ResHeader)
	}
	if !strings.Contains(p.ResHeader, `WWW-Authenticate: Basic realm="WebDAV"`) {
		t.Fatalf("WWW-Authenticate 不应被脱敏: %q", p.ResHeader)
	}

	// 脱敏只作用于副本：原对象仍是完整报文（检测/出口要用）
	if lg.HEADER != rawHeader || !strings.Contains(lg.HEADER, "dXNlcjpwYXNzd29yZA0K") {
		t.Fatal("extractPayload 不应改动原始 WebLog")
	}
}

func TestExtractPayloadMaskDisabledStoresRaw(t *testing.T) {
	old := global.GCONFIG_RECORD_LOG_DESENSITIZE
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 0
	defer func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = old }()

	p := extractPayload(webdavLog(), PayloadKindEvent)
	if p == nil {
		t.Fatal("报文不应为空")
	}
	if !strings.Contains(p.HEADER, "dXNlcjpwYXNzd29yZA0K") {
		t.Fatalf("开关关闭时应原样落库: %q", p.HEADER)
	}
}

// TestExtractPayloadMaskNotTruncated 脱敏缩短内容不得误标 Truncated。
func TestExtractPayloadMaskNotTruncated(t *testing.T) {
	old := global.GCONFIG_RECORD_LOG_DESENSITIZE
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 1
	defer func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = old }()

	p := extractPayload(webdavLog(), PayloadKindEvent)
	if p.Truncated != 0 {
		t.Fatalf("脱敏不等于截断，Truncated 应为 0，实际 %d", p.Truncated)
	}
}

// TestNarrowMasksQueryCredentials 窄行 URL/RawQuery 的查询串凭证同样落库前抹掉。
func TestNarrowMasksQueryCredentials(t *testing.T) {
	old := global.GCONFIG_RECORD_LOG_DESENSITIZE
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 1
	defer func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = old }()

	ln := narrowFromLog(webdavLog())
	if strings.Contains(ln.URL, "9n8kss") || !strings.Contains(ln.URL, "api_key="+maskedMarker) {
		t.Fatalf("窄行 URL 查询串未脱敏: %q", ln.URL)
	}
	if strings.Contains(ln.RawQuery, "9n8kss") || !strings.Contains(ln.RawQuery, "api_key="+maskedMarker) ||
		!strings.Contains(ln.RawQuery, "path=%2Fx") {
		t.Fatalf("窄行 RawQuery 未脱敏: %q", ln.RawQuery)
	}
	if ln.Truncated != 0 {
		t.Fatalf("脱敏不等于截断，Truncated 应为 0，实际 %d", ln.Truncated)
	}

	global.GCONFIG_RECORD_LOG_DESENSITIZE = 0
	ln = narrowFromLog(webdavLog())
	if !strings.Contains(ln.URL, "9n8kss") {
		t.Fatalf("开关关闭时窄行应原样落库: %q", ln.URL)
	}
}

// TestExtractPayloadMasksResBodyErrorDump 499 断连时 RES_BODY 里是 fmt 打印的请求头 map，
// 保存前必须把 Authorization/Cookie 值抹掉，同时保留可排查的 Method/URL/普通头。
func TestExtractPayloadMasksResBodyErrorDump(t *testing.T) {
	old := global.GCONFIG_RECORD_LOG_DESENSITIZE
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 1
	defer func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = old }()

	lg := webdavLog()
	rawResBody := "类型:client_canceled \r\n请求相关信息:Method: POST \r\nURL: http://x/api/plugin \r\n" +
		"Headers: map[Accept:[*/*] Authorization:[Bearer oc_client_secret_token_123456] " +
		"Cookie:[oc_ui_session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig123456] " +
		"User-Agent:[curl]] \r\n 错误信息:context canceled \r\n ctxErr:context canceled \r\n"
	lg.RES_BODY = rawResBody

	p := extractPayload(lg, PayloadKindEvent)
	if p == nil {
		t.Fatal("报文不应为空")
	}
	for _, secret := range []string{
		"oc_client_secret_token_123456",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig123456",
	} {
		if strings.Contains(p.RES_BODY, secret) {
			t.Fatalf("RES_BODY 仍含明文凭证 %q: %q", secret, p.RES_BODY)
		}
	}
	if !strings.Contains(p.RES_BODY, maskedMarker) {
		t.Fatalf("RES_BODY 敏感头未脱敏: %q", p.RES_BODY)
	}
	for _, keep := range []string{"Method: POST", "http://x/api/plugin", "User-Agent:[curl]"} {
		if !strings.Contains(p.RES_BODY, keep) {
			t.Fatalf("RES_BODY 丢失排查信息 %q: %q", keep, p.RES_BODY)
		}
	}
	if lg.RES_BODY != rawResBody {
		t.Fatal("extractPayload 不应改动原始 WebLog.RES_BODY")
	}
	if p.Truncated != 0 {
		t.Fatalf("脱敏不等于截断，Truncated 应为 0，实际 %d", p.Truncated)
	}
}

// JSON 请求体里的 token/pushKey 在落库副本上按字段名脱敏，其余字段保持可读。
func TestExtractPayloadMasksJSONBodySecrets(t *testing.T) {
	old := global.GCONFIG_RECORD_LOG_DESENSITIZE
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 1
	defer func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = old }()

	lg := webdavLog()
	rawBody := `【已脱敏】{"token":"apns-raw-token-1234567890","platform":"android","pushKey":"push-key-secret-value","note":"keep-me"}`
	lg.BODY = rawBody

	p := extractPayload(lg, PayloadKindEvent)
	if p == nil {
		t.Fatal("报文不应为空")
	}
	for _, secret := range []string{"apns-raw-token-1234567890", "push-key-secret-value"} {
		if strings.Contains(p.BODY, secret) {
			t.Fatalf("BODY 仍含明文凭证 %q: %q", secret, p.BODY)
		}
	}
	if !strings.Contains(p.BODY, maskedMarker) {
		t.Fatalf("BODY 敏感字段未脱敏: %q", p.BODY)
	}
	if !strings.Contains(p.BODY, "android") || !strings.Contains(p.BODY, "keep-me") {
		t.Fatalf("BODY 普通字段不应丢失: %q", p.BODY)
	}
	if lg.BODY != rawBody {
		t.Fatal("extractPayload 不应改动原始 WebLog.BODY")
	}
	if p.Truncated != 0 {
		t.Fatalf("脱敏不等于截断，Truncated 应为 0，实际 %d", p.Truncated)
	}
}

// 表单体与普通文本中的 Bearer/头行同样在落库前抹掉。
func TestExtractPayloadMasksFormAndTextBodySecrets(t *testing.T) {
	old := global.GCONFIG_RECORD_LOG_DESENSITIZE
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 1
	defer func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = old }()

	lg := webdavLog()
	lg.BODY = "username=alice&password=p4ssw0rd&page=1"
	p := extractPayload(lg, PayloadKindEvent)
	if p == nil {
		t.Fatal("报文不应为空")
	}
	if strings.Contains(p.BODY, "p4ssw0rd") || !strings.Contains(p.BODY, "password="+maskedMarker) {
		t.Fatalf("表单密码未脱敏: %q", p.BODY)
	}
	if !strings.Contains(p.BODY, "username=alice") || !strings.Contains(p.BODY, "page=1") {
		t.Fatalf("表单普通字段不应丢失: %q", p.BODY)
	}

	lg.RES_BODY = "upstream failed\nAuthorization: Bearer oc_client_secret_token_123456\n"
	p = extractPayload(lg, PayloadKindEvent)
	if p == nil {
		t.Fatal("报文不应为空")
	}
	if strings.Contains(p.RES_BODY, "oc_client_secret_token_123456") || !strings.Contains(p.RES_BODY, maskedMarker) {
		t.Fatalf("文本体里的 Bearer 未脱敏: %q", p.RES_BODY)
	}
	if !strings.Contains(p.RES_BODY, "upstream failed") {
		t.Fatalf("文本体普通内容不应丢失: %q", p.RES_BODY)
	}
}

// 关闭脱敏开关时 BODY/RES_BODY 仍按原样落库。
func TestExtractPayloadBodyMaskDisabledStoresRaw(t *testing.T) {
	old := global.GCONFIG_RECORD_LOG_DESENSITIZE
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 0
	defer func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = old }()

	lg := webdavLog()
	lg.BODY = `{"token":"apns-raw-token-1234567890"}`
	lg.RES_BODY = "Authorization: Bearer oc_client_secret_token_123456"
	p := extractPayload(lg, PayloadKindEvent)
	if p == nil {
		t.Fatal("报文不应为空")
	}
	if !strings.Contains(p.BODY, "apns-raw-token-1234567890") || !strings.Contains(p.RES_BODY, "oc_client_secret_token_123456") {
		t.Fatalf("开关关闭时应原样落库: body=%q res_body=%q", p.BODY, p.RES_BODY)
	}
}

// JSON 字段名按词边界匹配：普通字段 keyword/author/inside 不能被误伤；格式与键顺序保持原样。
func TestExtractPayloadJSONFieldBoundariesAndFormatting(t *testing.T) {
	old := global.GCONFIG_RECORD_LOG_DESENSITIZE
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 1
	defer func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = old }()

	lg := webdavLog()
	lg.BODY = `{ "keyword": "select * from users", "author": "alice", "inside": "keep", ` +
		`"token": "tok-secret-123456", "pushKey": "push-secret-123456", "api_key": "api-secret-123456" }`
	p := extractPayload(lg, PayloadKindEvent)
	if p == nil {
		t.Fatal("报文不应为空")
	}
	for _, secret := range []string{"tok-secret-123456", "push-secret-123456", "api-secret-123456"} {
		if strings.Contains(p.BODY, secret) {
			t.Fatalf("BODY 仍含明文凭证 %q: %q", secret, p.BODY)
		}
	}
	for _, keep := range []string{`"keyword": "select * from users"`, `"author": "alice"`, `"inside": "keep"`, `"token": "[MASKED]"`} {
		if !strings.Contains(p.BODY, keep) {
			t.Fatalf("BODY 字段边界或格式不对，缺少 %q: %q", keep, p.BODY)
		}
	}
	if strings.Index(p.BODY, `"keyword"`) > strings.Index(p.BODY, `"token"`) {
		t.Fatalf("JSON 键顺序被改变: %q", p.BODY)
	}
}

// 截断的 JSON 不能因为解析失败就漏掉敏感字段，也不能丢前缀/已有内容。
func TestExtractPayloadMasksTruncatedJSONBody(t *testing.T) {
	old := global.GCONFIG_RECORD_LOG_DESENSITIZE
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 1
	defer func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = old }()

	lg := webdavLog()
	lg.BODY = `【已脱敏】{"token":"tok-secret-123456","platform":"android","pushKey":"push-secret-truncated`
	p := extractPayload(lg, PayloadKindEvent)
	if p == nil {
		t.Fatal("报文不应为空")
	}
	for _, secret := range []string{"tok-secret-123456", "push-secret-truncated"} {
		if strings.Contains(p.BODY, secret) {
			t.Fatalf("截断 JSON 仍含明文凭证 %q: %q", secret, p.BODY)
		}
	}
	if !strings.Contains(p.BODY, `"platform":"android"`) || !strings.Contains(p.BODY, maskedMarker) {
		t.Fatalf("截断 JSON 脱敏结果异常: %q", p.BODY)
	}
}

// 表单字段名可能被 URL 编码，解码后再判断是否敏感。
func TestExtractPayloadMasksEscapedFormFieldNames(t *testing.T) {
	old := global.GCONFIG_RECORD_LOG_DESENSITIZE
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 1
	defer func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = old }()

	lg := webdavLog()
	lg.BODY = "user=alice&pass%77ord=p4ss%77ord&api%5Fkey=api-secret-123456"
	p := extractPayload(lg, PayloadKindEvent)
	if p == nil {
		t.Fatal("报文不应为空")
	}
	for _, secret := range []string{"p4ss%77ord", "api-secret-123456"} {
		if strings.Contains(p.BODY, secret) {
			t.Fatalf("编码字段仍未脱敏 %q: %q", secret, p.BODY)
		}
	}
	if !strings.Contains(p.BODY, "user=alice") {
		t.Fatalf("普通表单字段不应丢失: %q", p.BODY)
	}
}

func TestMaskPersistedHeaderLines_RFC9421MetadataPreserved(t *testing.T) {
	raw := "Signature-Agent: \"https://crawler.exa.ai\"\r\n" +
		"Signature-Input: sig1=(\"@authority\" \"signature-agent\");created=1735021027;tag=\"web-bot-auth\"\r\n" +
		"Signature: sig1=:dGVzdHNpZ25hdHVyZQ==:\r\n" +
		"X-Hub-Signature-256: sha256=deadbeef\r\n"

	got := maskPersistedHeaderLines(raw, false)
	if !strings.Contains(got, `Signature-Agent: "https://crawler.exa.ai"`) {
		t.Fatalf("Signature-Agent 应保留原值: %q", got)
	}
	if !strings.Contains(got, `Signature-Input: sig1=("@authority" "signature-agent");created=1735021027;tag="web-bot-auth"`) {
		t.Fatalf("Signature-Input 应保留原值: %q", got)
	}
	if strings.Contains(got, "dGVzdHNpZ25hdHVyZQ==") || !strings.Contains(got, "Signature: [MASKED]") {
		t.Fatalf("Signature 签名值本身仍应脱敏: %q", got)
	}
	if strings.Contains(got, "deadbeef") || !strings.Contains(got, "X-Hub-Signature-256: [MASKED]") {
		t.Fatalf("自定义签名头仍应脱敏: %q", got)
	}
}
