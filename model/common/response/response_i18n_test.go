package response

import (
	"SamWaf/common/i18n"
	"SamWaf/global"
	"SamWaf/utils"
	"SamWaf/wafsec"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode"

	"github.com/gin-gonic/gin"
)

func newI18nTestCtx(t *testing.T, headerLang, queryLang string) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/test", nil)
	if queryLang != "" {
		q := req.URL.Query()
		q.Set("lang", queryLang)
		req.URL.RawQuery = q.Encode()
	}
	if headerLang != "" {
		req.Header.Set("X-Lang", headerLang)
	}
	c.Request = req
	return c, rec
}

func hasHanRune(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func assertResponseShape(t *testing.T, body []byte) {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("响应不是合法 JSON: %v", err)
	}
	if len(m) != 3 {
		t.Fatalf("Response 顶层字段应为 code/data/msg，实际: %v", m)
	}
	for _, k := range []string{"code", "data", "msg"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("Response 缺少字段 %q: %v", k, m)
		}
	}
}

func TestPlainHelpersI18nMsg(t *testing.T) {
	const zhOk = "查询成功"
	const zhFail = "操作失败"
	cases := []struct {
		name       string
		headerLang string
		queryLang  string
		wantLang   string
	}{
		{"no lang defaults zh", "", "", "zh_CN"},
		{"explicit zh header", "zh_CN", "", "zh_CN"},
		{"explicit zh query", "", "zh", "zh_CN"},
		{"header ru", "ru_RU", "", "ru_RU"},
		{"header en", "en_US", "", "en_US"},
		{"query ru", "", "ru", "ru_RU"},
		{"header beats query", "ru_RU", "en_US", "ru_RU"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantOk := i18n.Message(tc.wantLang, zhOk)
			wantFail := i18n.Message(tc.wantLang, zhFail)

			c, rec := newI18nTestCtx(t, tc.headerLang, tc.queryLang)
			OkWithPlainData(gin.H{"pub": "abc"}, c)
			assertResponseShape(t, rec.Body.Bytes())
			resp := decodeBody(t, rec)
			if resp.Code != SUCCESS {
				t.Fatalf("code = %d, want %d", resp.Code, SUCCESS)
			}
			if resp.Msg != wantOk {
				t.Fatalf("msg = %q, want %q", resp.Msg, wantOk)
			}
			if tc.wantLang == "zh_CN" {
				if resp.Msg != zhOk {
					t.Fatalf("zh msg = %q, want %q", resp.Msg, zhOk)
				}
			} else {
				if resp.Msg == "" || resp.Msg == zhOk || hasHanRune(resp.Msg) {
					t.Fatalf("lang=%s msg не переведён: %q", tc.wantLang, resp.Msg)
				}
			}
			m, ok := resp.Data.(map[string]interface{})
			if !ok || m["pub"] != "abc" {
				t.Fatalf("data повреждена: %#v", resp.Data)
			}

			c2, rec2 := newI18nTestCtx(t, tc.headerLang, tc.queryLang)
			FailWithPlainMessage(zhFail, c2)
			assertResponseShape(t, rec2.Body.Bytes())
			resp2 := decodeBody(t, rec2)
			if resp2.Code != ERROR {
				t.Fatalf("code = %d, want %d", resp2.Code, ERROR)
			}
			if resp2.Msg != wantFail {
				t.Fatalf("msg = %q, want %q", resp2.Msg, wantFail)
			}
			if tc.wantLang != "zh_CN" && (resp2.Msg == "" || resp2.Msg == zhFail || hasHanRune(resp2.Msg)) {
				t.Fatalf("lang=%s msg не переведён: %q", tc.wantLang, resp2.Msg)
			}
			if resp2.Data != "" {
				t.Fatalf("data = %v, want empty", resp2.Data)
			}
		})
	}
}

func TestResultI18nMsg(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name       string
		headerLang string
		queryLang  string
		wantLang   string
	}{
		{"no lang defaults zh", "", "", "zh_CN"},
		{"header zh", "zh_CN", "", "zh_CN"},
		{"header ru", "ru_RU", "", "ru_RU"},
		{"header en", "en_US", "", "en_US"},
		{"query ru", "", "ru", "ru_RU"},
		{"header beats query", "ru_RU", "en_US", "ru_RU"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, rec := newI18nTestCtx(t, tc.headerLang, tc.queryLang)
			c.Set("is_openapi", true) // plaintext JSON branch: проверяем сам msg и структуру
			OkWithData(map[string]string{"k": "v"}, c)
			assertResponseShape(t, rec.Body.Bytes())
			resp := decodeBody(t, rec)
			if resp.Code != SUCCESS {
				t.Fatalf("code = %d, want %d", resp.Code, SUCCESS)
			}
			wantMsg := i18n.Message(tc.wantLang, "查询成功")
			if resp.Msg != wantMsg {
				t.Fatalf("msg = %q, want %q", resp.Msg, wantMsg)
			}
			if tc.wantLang != "zh_CN" && (resp.Msg == "" || hasHanRune(resp.Msg)) {
				t.Fatalf("lang=%s msg не переведён: %q", tc.wantLang, resp.Msg)
			}
			m, ok := resp.Data.(map[string]interface{})
			if !ok || m["k"] != "v" {
				t.Fatalf("data повреждена: %#v", resp.Data)
			}
		})
	}
}

func TestRUAndENTranslationsDiffer(t *testing.T) {
	ru := i18n.Message("ru_RU", "查询成功")
	en := i18n.Message("en_US", "查询成功")
	if ru == en {
		t.Fatalf("ru и en переводы совпали: %q", ru)
	}
}

func TestNeedRehandshakeMsgI18n(t *testing.T) {
	setupSession(t)
	old := global.GCONFIG_COMM_LEGACY_KEY
	global.GCONFIG_COMM_LEGACY_KEY = false
	t.Cleanup(func() { global.GCONFIG_COMM_LEGACY_KEY = old })

	c, rec := newI18nTestCtx(t, "ru_RU", "")
	OkWithData(map[string]string{}, c)
	resp := decodeBody(t, rec)
	if resp.Code != NEED_REHANDSHAKE {
		t.Fatalf("code = %d, want %d", resp.Code, NEED_REHANDSHAKE)
	}
	want := i18n.Message("ru_RU", "会话密钥不可用，请重新握手")
	if resp.Msg != want || resp.Msg == "" || hasHanRune(resp.Msg) {
		t.Fatalf("msg = %q, want %q", resp.Msg, want)
	}
}

func TestRequestLangContextPriority(t *testing.T) {
	c, rec := newI18nTestCtx(t, "en_US", "en_US")
	c.Set("samwaf_lang", "ru_RU")
	c.Set("is_openapi", true)
	OkWithData(map[string]string{"k": "v"}, c)
	resp := decodeBody(t, rec)
	want := i18n.Message("ru_RU", "查询成功")
	if resp.Code != SUCCESS || resp.Msg != want || hasHanRune(resp.Msg) {
		t.Fatalf("context priority failed: code=%d msg=%q want=%q", resp.Code, resp.Msg, want)
	}
	m, ok := resp.Data.(map[string]interface{})
	if !ok || m["k"] != "v" {
		t.Fatalf("data damaged: %#v", resp.Data)
	}

	// Без контекста X-Lang побеждает ?lang.
	c2, rec2 := newI18nTestCtx(t, "en_US", "ru_RU")
	c2.Set("is_openapi", true)
	OkWithData(map[string]string{"k": "v"}, c2)
	resp2 := decodeBody(t, rec2)
	wantEN := i18n.Message("en_US", "查询成功")
	if resp2.Msg != wantEN || hasHanRune(resp2.Msg) {
		t.Fatalf("header priority failed: msg=%q want=%q", resp2.Msg, wantEN)
	}
}

func TestRequestLangMatchesUtilsResolveRequestLang(t *testing.T) {
	type tc struct {
		name   string
		hasCtx bool
		ctxVal interface{}
		header string
		query  string
		want   string
	}
	cases := []tc{
		{"empty defaults zh", false, nil, "", "", "zh_CN"},
		{"header ru", false, nil, "ru_RU", "", "ru_RU"},
		{"header accept list", false, nil, "ru-RU,ru;q=0.9", "", "ru_RU"},
		{"header en beats query ru", false, nil, "en_US", "ru_RU", "en_US"},
		{"query ru", false, nil, "", "ru_RU", "ru_RU"},
		{"query zh-CN", false, nil, "", "zh-CN", "zh_CN"},
		{"unsupported header falls back zh", false, nil, "de_DE", "", "zh_CN"},
		{"unsupported query falls back zh", false, nil, "", "ja_JP", "zh_CN"},
		{"unsupported header beats valid query", false, nil, "fr", "ru_RU", "zh_CN"},
		{"ctx ru beats header en and query en", true, "ru_RU", "en_US", "en_US", "ru_RU"},
		{"ctx empty ignored", true, "  ", "ru_RU", "en_US", "ru_RU"},
		{"ctx non-string ignored", true, 42, "en_US", "ru_RU", "en_US"},
		{"ctx unsupported normalizes zh", true, "de_DE", "ru_RU", "en_US", "zh_CN"},
		{"ctx lowercase normalizes", true, "en-us", "ru_RU", "", "en_US"},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			c, _ := newI18nTestCtx(t, item.header, item.query)
			if item.hasCtx {
				c.Set("samwaf_lang", item.ctxVal)
			}
			got := requestLang(c)
			gotUtils := utils.ResolveRequestLang(c)
			if got != gotUtils {
				t.Fatalf("requestLang=%q, utils.ResolveRequestLang=%q", got, gotUtils)
			}
			if got != item.want {
				t.Fatalf("lang=%q, want %q", got, item.want)
			}
		})
	}
	if got, gotUtils := requestLang(nil), utils.ResolveRequestLang(nil); got != "zh_CN" || gotUtils != "zh_CN" {
		t.Fatalf("nil ctx: requestLang=%q utils=%q, want zh_CN", got, gotUtils)
	}
	cNoReq, _ := gin.CreateTestContext(httptest.NewRecorder())
	if got, gotUtils := requestLang(cNoReq), utils.ResolveRequestLang(cNoReq); got != "zh_CN" || gotUtils != "zh_CN" {
		t.Fatalf("no request: requestLang=%q utils=%q, want zh_CN", got, gotUtils)
	}
}

func TestPlainHelpersContextPriority(t *testing.T) {
	c, rec := newI18nTestCtx(t, "en_US", "en_US")
	c.Set("samwaf_lang", "ru_RU")
	OkWithPlainData(map[string]string{"pub": "abc"}, c)
	resp := decodeBody(t, rec)
	want := i18n.Message("ru_RU", "查询成功")
	if resp.Code != SUCCESS || resp.Msg != want || hasHanRune(resp.Msg) {
		t.Fatalf("plain ok: code=%d msg=%q want=%q", resp.Code, resp.Msg, want)
	}
	m, ok := resp.Data.(map[string]interface{})
	if !ok || m["pub"] != "abc" {
		t.Fatalf("plain ok data damaged: %#v", resp.Data)
	}

	c2, rec2 := newI18nTestCtx(t, "en_US", "en_US")
	c2.Set("samwaf_lang", "ru_RU")
	FailWithPlainMessage("操作失败", c2)
	resp2 := decodeBody(t, rec2)
	wantFail := i18n.Message("ru_RU", "操作失败")
	if resp2.Code != ERROR || resp2.Msg != wantFail || resp2.Msg == "" || hasHanRune(resp2.Msg) {
		t.Fatalf("plain fail: code=%d msg=%q want=%q", resp2.Code, resp2.Msg, wantFail)
	}
	if resp2.Data != "" {
		t.Fatalf("plain fail data changed: %#v", resp2.Data)
	}
}

func TestEncryptedBranchI18nMsg(t *testing.T) {
	keyid := setupSession(t)
	c, rec := newI18nTestCtx(t, "ru_RU", "")
	c.Request.Header.Set(HeaderKeyID, keyid)
	c.Request.Header.Set("X-Sec-Ver", "2")

	OkWithData(map[string]string{"hello": "world"}, c)

	resp := decodeBody(t, rec)
	if resp.Code != SUCCESS {
		t.Fatalf("code = %d, want %d", resp.Code, SUCCESS)
	}
	wantMsg := i18n.Message("ru_RU", "查询成功")
	if resp.Msg != wantMsg || resp.Msg == "" || hasHanRune(resp.Msg) {
		t.Fatalf("msg = %q, want %q", resp.Msg, wantMsg)
	}
	data, ok := resp.Data.(string)
	if !ok || !strings.HasPrefix(data, wafsec.TransportPrefixV2) {
		t.Fatalf("expected v2 encrypted data, got %#v", resp.Data)
	}
	plain, gotKeyID, err := wafsec.TransportDecrypt(data)
	if err != nil {
		t.Fatalf("TransportDecrypt failed: %v", err)
	}
	if gotKeyID != keyid {
		t.Fatalf("keyid = %q, want %q", gotKeyID, keyid)
	}
	var decoded map[string]string
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatalf("decrypted payload not JSON: %v (%s)", err, plain)
	}
	if decoded["hello"] != "world" {
		t.Fatalf("decrypted payload = %#v, want hello=world", decoded)
	}
}

func TestLegacyEncryptedBranchI18nMsg(t *testing.T) {
	setupSession(t)
	oldLegacy := global.GCONFIG_COMM_LEGACY_KEY
	global.GCONFIG_COMM_LEGACY_KEY = true
	t.Cleanup(func() { global.GCONFIG_COMM_LEGACY_KEY = oldLegacy })

	c, rec := newI18nTestCtx(t, "ru_RU", "")
	OkWithData(map[string]string{"hello": "world"}, c)

	resp := decodeBody(t, rec)
	if resp.Code != SUCCESS {
		t.Fatalf("code = %d, want %d", resp.Code, SUCCESS)
	}
	wantMsg := i18n.Message("ru_RU", "查询成功")
	if resp.Msg != wantMsg || resp.Msg == "" || hasHanRune(resp.Msg) {
		t.Fatalf("msg = %q, want %q", resp.Msg, wantMsg)
	}
	data, ok := resp.Data.(string)
	if !ok || strings.HasPrefix(data, wafsec.TransportPrefixV2) {
		t.Fatalf("expected legacy encrypted string, got %#v", resp.Data)
	}
	plain, err := wafsec.AesDecrypt(data, global.GWAF_COMMUNICATION_KEY)
	if err != nil {
		t.Fatalf("AesDecrypt failed: %v", err)
	}
	var decoded map[string]string
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatalf("decrypted payload not JSON: %v (%s)", err, plain)
	}
	if decoded["hello"] != "world" {
		t.Fatalf("decrypted payload = %#v, want hello=world", decoded)
	}
}
