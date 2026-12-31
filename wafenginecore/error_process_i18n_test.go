package wafenginecore

import (
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode"
)

func hasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func templatePlaceholders(s string) []string {
	re := regexp.MustCompile(`\[\[\.SAMWAF_[A-Z0-9_]+\]\]`)
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllString(s, -1) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

func emptyHostSafe() *wafenginmodel.HostSafe {
	return &wafenginmodel.HostSafe{BlockingPage: map[string]model.BlockingPage{}}
}

func TestPublicPageTemplatesPlaceholdersAndLanguages(t *testing.T) {
	if got := global.DefaultBlockInfoForLang("zh"); got != global.GLOBAL_DEFAULT_BLOCK_INFO {
		t.Fatal("zh block page must be byte-identical to GLOBAL_DEFAULT_BLOCK_INFO")
	}
	if got := global.NotMatchWebsiteTemplateForLang("zh"); got != global.GLOBAL_DEFAULT_NOT_MATCH_WEBSITE {
		t.Fatal("zh unmatched template must be byte-identical to GLOBAL_DEFAULT_NOT_MATCH_WEBSITE")
	}
	if got := global.BackendUnavailableTemplateForLang("zh"); got != global.GLOBAL_DEFAULT_BACKEND_UNAVAILABLE {
		t.Fatal("zh backend unavailable template must be byte-identical to GLOBAL_DEFAULT_BACKEND_UNAVAILABLE")
	}
	if got := global.ClosedWebsiteTemplateForLang("zh"); got != global.GLOBAL_DEFAULT_CLOSED_WEBSITE {
		t.Fatal("zh closed website template must be byte-identical to upstream")
	}
	if got := global.GLOBAL_DEFAULT_CLOSED_WEBSITE; got != `<html><head><title>网站已关闭</title></head><body><center><h1>当前访问网站已关闭</h1> <br><h3></h3></center></body> </html>` {
		t.Fatalf("zh closed website template changed: %q", got)
	}

	blockZH := templatePlaceholders(global.DefaultBlockInfoForLang("zh"))
	for _, lang := range []string{"en", "ru"} {
		block := global.DefaultBlockInfoForLang(lang)
		if hasHan(block) {
			t.Fatalf("block page (%s) contains Han characters", lang)
		}
		if got := templatePlaceholders(block); strings.Join(got, ",") != strings.Join(blockZH, ",") {
			t.Fatalf("block page (%s) placeholders %v differ from zh %v", lang, got, blockZH)
		}

		unmatched := global.NotMatchWebsiteTemplateForLang(lang)
		if hasHan(unmatched) {
			t.Fatalf("unmatched template (%s) contains Han characters", lang)
		}
		if got := templatePlaceholders(unmatched); strings.Join(got, ",") != "[[.SAMWAF_HOST]]" {
			t.Fatalf("unmatched template (%s) placeholders = %v", lang, got)
		}

		if hasHan(global.BackendUnavailableTemplateForLang(lang)) {
			t.Fatalf("backend unavailable template (%s) contains Han characters", lang)
		}
		if hasHan(global.ClosedWebsiteTemplateForLang(lang)) {
			t.Fatalf("closed website template (%s) contains Han characters", lang)
		}
	}
	if got := templatePlaceholders(global.DefaultBlockInfoForLang("zh")); len(got) != 2 {
		t.Fatalf("expected 2 placeholders in zh block page, got %v", got)
	}
}

func TestResolvePublicPageLangByAcceptLanguage(t *testing.T) {
	orig := global.GWAF_PUBLIC_PAGE_LANG
	t.Cleanup(func() { global.GWAF_PUBLIC_PAGE_LANG = orig })
	global.GWAF_PUBLIC_PAGE_LANG = "auto"

	cases := []struct {
		name   string
		header string
		want   string
	}{
		{"ru", "ru", "ru"},
		{"ru-RU q list", "ru-RU,ru;q=0.9", "ru"},
		{"en-US q list", "en-US,en;q=0.8", "en"},
		{"zh-CN", "zh-CN", "zh"},
		{"empty", "", "zh"},
		{"wildcard", "*", "zh"},
		{"unrecognized", "fr-FR,fr;q=0.9", "zh"},
		{"priority by q", "en;q=0.5,ru;q=0.9", "ru"},
		{"q zero ignored", "ru;q=0,en;q=0.4", "en"},
		{"unsupported top falls back to supported", "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7", "en"},
		{"unsupported tags before zh", "fr-FR,fr;q=0.9,zh;q=0.5", "zh"},
		{"supported order by q not position", "en;q=0.5,ru;q=0.9,de;q=1", "ru"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
			if tc.header != "" {
				r.Header.Set("Accept-Language", tc.header)
			}
			if got := global.ResolvePublicPageLang(r); got != tc.want {
				t.Fatalf("ResolvePublicPageLang(%q) = %q, want %q", tc.header, got, tc.want)
			}
		})
	}
}

func TestResolvePublicPageLangExplicitSetting(t *testing.T) {
	orig := global.GWAF_PUBLIC_PAGE_LANG
	t.Cleanup(func() { global.GWAF_PUBLIC_PAGE_LANG = orig })

	cases := []struct {
		setting string
		header  string
		want    string
	}{
		{"en", "ru-RU,ru;q=0.9", "en"},
		{"ru", "en-US,en;q=0.8", "ru"},
		{"zh", "ru-RU,ru;q=0.9", "zh"},
		{"zh_CN", "ru-RU", "zh"},
		{"en_US", "ru-RU", "en"},
		{"ru_RU", "en-US", "ru"},
		{"auto", "ru-RU,ru;q=0.9", "ru"},
		{"", "en-US,en;q=0.8", "en"},
	}
	for _, tc := range cases {
		global.GWAF_PUBLIC_PAGE_LANG = tc.setting
		r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
		r.Header.Set("Accept-Language", tc.header)
		if got := global.ResolvePublicPageLang(r); got != tc.want {
			t.Fatalf("setting %q header %q: got %q, want %q", tc.setting, tc.header, got, tc.want)
		}
	}
}

func TestEchoErrorInfoLanguageSelection(t *testing.T) {
	orig := global.GWAF_PUBLIC_PAGE_LANG
	t.Cleanup(func() { global.GWAF_PUBLIC_PAGE_LANG = orig })
	global.GWAF_PUBLIC_PAGE_LANG = "auto"

	const reqUUID = "12345678-1234-1234-1234-123456789abc"
	cases := []struct {
		name    string
		header  string
		marker  string
		wantHan bool
	}{
		{"ru", "ru-RU,ru;q=0.9", "Ваш доступ заблокирован", false},
		{"en", "en-US,en;q=0.8", "Your access has been blocked", false},
		{"zh", "zh-CN", "您的访问被阻止", true},
		{"empty", "", "您的访问被阻止", true},
		{"wildcard", "*", "您的访问被阻止", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
			if tc.header != "" {
				r.Header.Set("Accept-Language", tc.header)
			}
			w := httptest.NewRecorder()
			lg := &innerbean.WebLog{REQ_UUID: reqUUID, SRC_IP: "203.0.113.10"}
			code := EchoErrorInfo(w, r, lg, "SQL注入", "blocked", emptyHostSafe(), emptyHostSafe(), false, "sql_injection")
			if code != 403 || w.Code != 403 {
				t.Fatalf("status = %d/%d, want 403", code, w.Code)
			}
			body := w.Body.String()
			if !strings.Contains(body, tc.marker) {
				t.Fatalf("body missing marker %q: %s", tc.marker, body)
			}
			if !strings.Contains(body, reqUUID) || !strings.Contains(body, "203.0.113.10") {
				t.Fatalf("placeholders were not rendered: %s", body)
			}
			if tc.wantHan && !hasHan(body) {
				t.Fatal("zh body should contain Han characters")
			}
			if !tc.wantHan && hasHan(body) {
				t.Fatalf("localized body should not contain Han characters: %s", body)
			}
		})
	}

	// empty Accept-Language is byte-equivalent to the upstream zh template
	r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	w := httptest.NewRecorder()
	lg := &innerbean.WebLog{REQ_UUID: reqUUID, SRC_IP: "203.0.113.10"}
	EchoErrorInfo(w, r, lg, "SQL注入", "blocked", emptyHostSafe(), emptyHostSafe(), false, "sql_injection")
	renderData := map[string]interface{}{
		"SAMWAF_REQ_UUID":   reqUUID,
		"SAMWAF_BLOCK_INFO": "blocked",
		"SAMWAF_IP":         "203.0.113.10",
	}
	want, err := renderTemplate(global.GLOBAL_DEFAULT_BLOCK_INFO, renderData)
	if err != nil {
		t.Fatal(err)
	}
	if w.Body.String() != string(want) {
		t.Fatal("zh default block page changed for empty Accept-Language")
	}
}

func TestEchoErrorInfoCustomBlockingPageUntranslated(t *testing.T) {
	orig := global.GWAF_PUBLIC_PAGE_LANG
	t.Cleanup(func() { global.GWAF_PUBLIC_PAGE_LANG = orig })
	global.GWAF_PUBLIC_PAGE_LANG = "auto"

	custom := model.BlockingPage{
		ResponseCode:    "403",
		ResponseContent: "CUSTOM_PAGE uuid=[[.SAMWAF_REQ_UUID]] 自定义页面",
	}
	hostSafe := &wafenginmodel.HostSafe{BlockingPage: map[string]model.BlockingPage{"403": custom}}
	r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	r.Header.Set("Accept-Language", "ru-RU,ru;q=0.9")
	w := httptest.NewRecorder()
	lg := &innerbean.WebLog{REQ_UUID: "u-custom", SRC_IP: "203.0.113.10"}
	EchoErrorInfo(w, r, lg, "SQL注入", "blocked", hostSafe, emptyHostSafe(), false, "sql_injection")
	if got, want := w.Body.String(), "CUSTOM_PAGE uuid=u-custom 自定义页面"; got != want {
		t.Fatalf("custom blocking page changed: got %q, want %q", got, want)
	}
}

func TestEchoResponseErrorInfoLanguageSelection(t *testing.T) {
	orig := global.GWAF_PUBLIC_PAGE_LANG
	t.Cleanup(func() { global.GWAF_PUBLIC_PAGE_LANG = orig })
	global.GWAF_PUBLIC_PAGE_LANG = "auto"

	makeResp := func(req *http.Request) *http.Response {
		return &http.Response{
			StatusCode: 200,
			Status:     "200 OK",
			Header:     http.Header{},
			Body:       io.NopCloser(bytes.NewBufferString("backend")),
			Request:    req,
		}
	}
	lg := &innerbean.WebLog{REQ_UUID: "resp-uuid", SRC_IP: "203.0.113.10"}

	reqRU := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	reqRU.Header.Set("Accept-Language", "ru-RU,ru;q=0.9")
	resp := makeResp(reqRU)
	EchoResponseErrorInfo(resp, lg, "SQL注入", "blocked", emptyHostSafe(), emptyHostSafe(), false, "sql_injection")
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "Ваш доступ заблокирован") || hasHan(string(body)) {
		t.Fatalf("response page should be Russian without Han: %s", body)
	}

	respNoReq := makeResp(nil)
	EchoResponseErrorInfo(respNoReq, lg, "SQL注入", "blocked", emptyHostSafe(), emptyHostSafe(), false, "sql_injection")
	bodyNoReq, err := io.ReadAll(respNoReq.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bodyNoReq), "您的访问被阻止") {
		t.Fatalf("response page without request should default to zh: %s", bodyNoReq)
	}
}
