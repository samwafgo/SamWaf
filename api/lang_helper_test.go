package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestResolveRequestLangHelper(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name       string
		nilCtx     bool
		headerLang string
		queryLang  string
		ctxKey     string
		explicit   []string
		want       string
	}{
		{"explicit wins", false, "ru_RU", "", "", []string{"en_US"}, "en_US"},
		{"explicit normalized", false, "", "", "", []string{"ru-RU"}, "ru_RU"},
		{"empty explicit falls to header", false, "ru_RU", "", "", []string{"", " "}, "ru_RU"},
		{"header wins over query", false, "ru_RU", "en_US", "", nil, "ru_RU"},
		{"query when no header", false, "", "en", "", nil, "en_US"},
		{"ctx key wins over header", false, "en_US", "", "ru_RU", nil, "ru_RU"},
		{"default zh", false, "", "", "", nil, "zh_CN"},
		{"nil ctx with explicit", true, "", "", "", []string{"ru"}, "ru_RU"},
		{"nil ctx default zh", true, "", "", "", nil, "zh_CN"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var c *gin.Context
			if !tc.nilCtx {
				c, _ = gin.CreateTestContext(httptest.NewRecorder())
				req := httptest.NewRequest(http.MethodGet, "/t", nil)
				if tc.queryLang != "" {
					q := req.URL.Query()
					q.Set("lang", tc.queryLang)
					req.URL.RawQuery = q.Encode()
				}
				if tc.headerLang != "" {
					req.Header.Set("X-Lang", tc.headerLang)
				}
				c.Request = req
				if tc.ctxKey != "" {
					c.Set("samwaf_lang", tc.ctxKey)
				}
			}
			if got := resolveRequestLang(c, tc.explicit...); got != tc.want {
				t.Fatalf("resolveRequestLang = %q, want %q", got, tc.want)
			}
		})
	}
}
