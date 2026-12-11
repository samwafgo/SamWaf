package middleware

import (
	"SamWaf/model/common/response"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func newAPIVersionRouter(reached *bool) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(APIVersion())
	r.POST("/api/v1/wafhost/anticcrule/threshold/recommend", func(c *gin.Context) {
		*reached = true
		response.OkWithData(gin.H{"ok": true}, c)
	})
	return r
}

func TestAPIVersionMiddlewarePassesUndeclaredRequest(t *testing.T) {
	reached := false
	r := newAPIVersionRouter(&reached)
	rec := httptest.NewRecorder()

	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/wafhost/anticcrule/threshold/recommend", nil))

	if !reached {
		t.Fatal("未携带版本头的请求被拦截，存量调用方会被打断")
	}
	if got := rec.Header().Get(response.ResponseHeaderAPIVersion); got != "" {
		t.Fatalf("未声明版本却回显了响应头: %q", got)
	}
}

func TestAPIVersionMiddlewareAcceptsDeclaredVersion(t *testing.T) {
	reached := false
	r := newAPIVersionRouter(&reached)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/wafhost/anticcrule/threshold/recommend", nil)
	req.Header.Set(response.HeaderAPIVersion, "2026-11-01")
	rec := httptest.NewRecorder()

	r.ServeHTTP(rec, req)

	if !reached {
		t.Fatal("合法版本头的请求被拦截")
	}
	if got := rec.Header().Get(response.ResponseHeaderAPIVersion); got != "2026-11-01" {
		t.Fatalf("响应头未回显生效版本: %q", got)
	}
}

// 版本头写错必须明确失败：静默按最新行为返回会让客户端以为自己拿到了旧形状。
func TestAPIVersionMiddlewareRejectsMalformedVersion(t *testing.T) {
	for _, raw := range []string{"2026-13-01", "latest", "2026/11/01"} {
		reached := false
		r := newAPIVersionRouter(&reached)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/wafhost/anticcrule/threshold/recommend", nil)
		req.Header.Set(response.HeaderAPIVersion, raw)
		rec := httptest.NewRecorder()

		r.ServeHTTP(rec, req)

		if reached {
			t.Fatalf("非法版本 %q 未被拦截", raw)
		}
		var body response.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("失败响应不是合法 JSON: %v", err)
		}
		if body.Code != response.ERROR {
			t.Fatalf("非法版本 %q 的失败码 = %d", raw, body.Code)
		}
		if !strings.Contains(body.Msg, "API 版本") {
			t.Fatalf("失败信息不可诊断: %q", body.Msg)
		}
	}
}

// 未来版本不能放行：服务端还没有那天的行为，放行等于让客户端拿到错误的形状。
func TestAPIVersionMiddlewareRejectsFutureVersion(t *testing.T) {
	reached := false
	r := newAPIVersionRouter(&reached)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/wafhost/anticcrule/threshold/recommend", nil)
	req.Header.Set(response.HeaderAPIVersion, "2099-01-01")
	rec := httptest.NewRecorder()

	r.ServeHTTP(rec, req)

	if reached {
		t.Fatal("未来版本未被拦截")
	}
}

// OpenAPI 请求的错误必须是明文 JSON：它们解不开管理端的加密报文。
func TestAPIVersionMiddlewareErrorIsPlainForOpenAPI(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("is_openapi", true)
		c.Next()
	}, APIVersion())
	r.POST("/api/v1/wafhost/anticcrule/threshold/recommend", func(c *gin.Context) {
		t.Fatal("非法版本不应到达处理器")
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/wafhost/anticcrule/threshold/recommend", nil)
	req.Header.Set(response.HeaderAPIVersion, "bad")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	var body response.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("OpenAPI 失败响应不是明文 JSON: %v，body=%s", err, rec.Body.String())
	}
	if body.Code != response.ERROR {
		t.Fatalf("失败码 = %d", body.Code)
	}
}
