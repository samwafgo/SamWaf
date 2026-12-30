package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestLangMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name       string
		target     string
		headerLang string
		want       string
	}{
		{"default zh", "/t", "", "zh_CN"},
		{"X-Lang ru-RU", "/t", "ru-RU", "ru_RU"},
		{"X-Lang en-US", "/t", "en-US", "en_US"},
		{"X-Lang zh-CN", "/t", "zh-CN", "zh_CN"},
		{"query lang=ru", "/t?lang=ru", "", "ru_RU"},
		{"query lang=en", "/t?lang=en", "", "en_US"},
		{"header beats query", "/t?lang=en_US", "ru_RU", "ru_RU"},
		{"garbage falls zh", "/t?lang=123", "", "zh_CN"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := gin.New()
			r.Use(LangMiddleware())
			reached := false
			var got string
			r.GET("/t", func(c *gin.Context) {
				reached = true
				got = c.GetString("samwaf_lang")
			})
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			if tc.headerLang != "" {
				req.Header.Set("X-Lang", tc.headerLang)
			}
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if !reached {
				t.Fatal("next handler not called")
			}
			if got != tc.want {
				t.Fatalf("samwaf_lang = %q, want %q", got, tc.want)
			}
		})
	}
}
