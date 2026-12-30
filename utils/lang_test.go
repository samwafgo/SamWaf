package utils

import (
	"SamWaf/common/i18n"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestNormalizeLang(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", LangZH},
		{"   ", LangZH},
		{"zh", LangZH},
		{"zh-CN", LangZH},
		{"zh_CN", LangZH},
		{"en", LangEN},
		{"en-US", LangEN},
		{"EN_us", LangEN},
		{"ru", LangRU},
		{"ru-RU", LangRU},
		{"ru_RU", LangRU},
		{"ru-RU,ru;q=0.9,en;q=0.8", LangRU},
		{"en-GB,en;q=0.9", LangEN},
		{"ja-JP", LangZH},
		{"de_DE", LangZH},
		{"fr", LangZH},
		{"123_invalid", LangZH},
	}
	for _, tc := range cases {
		if got := NormalizeLang(tc.in); got != tc.want {
			t.Errorf("NormalizeLang(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeLangParity(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", LangZH},
		{"   ", LangZH},
		{"zh", LangZH},
		{"ZH", LangZH},
		{"zh-CN", LangZH},
		{"zh_CN", LangZH},
		{"zh-TW", LangZH},
		{"zh-Hans,zh;q=0.9", LangZH},
		{"en", LangEN},
		{"EN", LangEN},
		{"en-US", LangEN},
		{"en_US", LangEN},
		{"en-GB", LangEN},
		{"en-US,en;q=0.9", LangEN},
		{" en-us ", LangEN},
		{"ru", LangRU},
		{"RU", LangRU},
		{"ru-RU", LangRU},
		{"ru_RU", LangRU},
		{"ru-RU,ru;q=0.9,en;q=0.8", LangRU},
		{"de", LangZH},
		{"de_DE", LangZH},
		{"de-DE", LangZH},
		{"fr", LangZH},
		{"fr_FR", LangZH},
		{"ja", LangZH},
		{"ja-JP", LangZH},
		{"es-ES", LangZH},
		{"123", LangZH},
		{"zh_", LangZH},
	}
	if len(cases) < 30 {
		t.Fatalf("parity table has %d cases, want at least 30", len(cases))
	}
	for _, tc := range cases {
		gotUtils := NormalizeLang(tc.in)
		gotI18n := i18n.NormalizeLang(tc.in)
		if gotUtils != gotI18n {
			t.Errorf("NormalizeLang(%q): utils=%q i18n=%q mismatch", tc.in, gotUtils, gotI18n)
		}
		if gotUtils != tc.want {
			t.Errorf("NormalizeLang(%q) = %q, want %q", tc.in, gotUtils, tc.want)
		}
	}
}

func TestLangBaseAndResolve(t *testing.T) {
	if got := LangBase("ru-RU"); got != "ru" {
		t.Fatalf("LangBase(ru-RU) = %q, want ru", got)
	}
	if got := LangBase("en_US"); got != "en" {
		t.Fatalf("LangBase(en_US) = %q, want en", got)
	}
	if got := LangBase(""); got != "zh" {
		t.Fatalf("LangBase('') = %q, want zh", got)
	}
	if got := ResolveLang("", "ru_RU", "en_US"); got != LangRU {
		t.Fatalf("ResolveLang = %q, want %q", got, LangRU)
	}
	if got := ResolveLang("en", "ru_RU"); got != LangEN {
		t.Fatalf("ResolveLang = %q, want %q", got, LangEN)
	}
	if got := ResolveLang("", " "); got != LangZH {
		t.Fatalf("ResolveLang empty = %q, want %q", got, LangZH)
	}
}

func TestResolveRequestLang(t *testing.T) {
	gin.SetMode(gin.TestMode)
	newCtx := func(headerLang, queryLang string) *gin.Context {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		req := httptest.NewRequest(http.MethodGet, "/t", nil)
		if queryLang != "" {
			q := req.URL.Query()
			q.Set("lang", queryLang)
			req.URL.RawQuery = q.Encode()
		}
		if headerLang != "" {
			req.Header.Set("X-Lang", headerLang)
		}
		c.Request = req
		return c
	}
	cases := []struct {
		name       string
		ctxKey     interface{}
		hasKey     bool
		headerLang string
		queryLang  string
		want       string
	}{
		{"nil context", nil, false, "", "", LangZH},
		{"default", nil, false, "", "", LangZH},
		{"header ru", nil, false, "ru", "", LangRU},
		{"header ru-RU", nil, false, "ru-RU", "", LangRU},
		{"header en-US", nil, false, "en-US", "", LangEN},
		{"header zh-CN", nil, false, "zh-CN", "", LangZH},
		{"header garbage", nil, false, "123", "", LangZH},
		{"query ru", nil, false, "", "ru", LangRU},
		{"query en", nil, false, "", "en", LangEN},
		{"header beats query", nil, false, "ru", "en_US", LangRU},
		{"ctx key ru beats header", "ru_RU", true, "en_US", "en_US", LangRU},
		{"ctx key garbage normalizes", "en-us", true, "ru_RU", "", LangEN},
		{"empty ctx key ignored", "  ", true, "ru_RU", "", LangRU},
		{"non-string ctx key ignored", 42, true, "en_US", "", LangEN},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var c *gin.Context
			if tc.name != "nil context" {
				c = newCtx(tc.headerLang, tc.queryLang)
				if tc.hasKey {
					c.Set("samwaf_lang", tc.ctxKey)
				}
			}
			if got := ResolveRequestLang(c); got != tc.want {
				t.Fatalf("ResolveRequestLang = %q, want %q", got, tc.want)
			}
		})
	}
	if got := ResolveRequestLang(nil); got != LangZH {
		t.Fatalf("ResolveRequestLang(nil) = %q, want %q", got, LangZH)
	}
	// контекст без Request не паникует
	cNoReq, _ := gin.CreateTestContext(httptest.NewRecorder())
	if got := ResolveRequestLang(cNoReq); got != LangZH {
		t.Fatalf("ResolveRequestLang(no request) = %q, want %q", got, LangZH)
	}
}
