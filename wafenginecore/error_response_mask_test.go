package wafenginecore

import (
	"SamWaf/common/queue"
	"SamWaf/global"
	"SamWaf/innerbean"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 499/后端错误诊断里的 requestInfo 会进 RES_BODY 和 zlog，敏感请求头必须先脱敏。
func TestErrorResponse_MasksSensitiveRequestHeaders(t *testing.T) {
	oldQueue := global.GQEQUE_LOG_DB
	global.GQEQUE_LOG_DB = queue.NewQueue()
	defer func() { global.GQEQUE_LOG_DB = oldQueue }()

	waf := &WafEngine{}
	waf.InitRouting()

	req := httptest.NewRequest(http.MethodPost, "http://example.test/api/push/apns-token?api_key=query-secret-123&page=2&access_token=query-token-456", nil)
	req.Header.Set("Authorization", "Bearer oc_client_secret_token_1234567890")
	req.Header.Set("Cookie", "oc_ui_session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig123456")
	req.Header.Set("X-Api-Key", "x-api-key-secret-987654321")
	req.Header.Set("User-Agent", "test-agent/1.0")
	weblog := &innerbean.WebLog{HOST: "example.test", URL: "/api/push/apns-token", METHOD: http.MethodPost}
	req = req.WithContext(context.WithValue(req.Context(), "waf_context", innerbean.WafHttpContextData{Weblog: weblog}))

	w := httptest.NewRecorder()
	waf.errorResponse()(w, req, context.Canceled)

	v, ok := global.GQEQUE_LOG_DB.Dequeue()
	if !ok {
		t.Fatal("错误日志未入队")
	}
	lg, ok := v.(*innerbean.WebLog)
	if !ok {
		t.Fatalf("入队对象类型不对: %T", v)
	}
	for _, secret := range []string{
		"oc_client_secret_token_1234567890",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig123456",
		"x-api-key-secret-987654321",
	} {
		if strings.Contains(lg.RES_BODY, secret) {
			t.Fatalf("RES_BODY 仍含明文凭证 %q: %q", secret, lg.RES_BODY)
		}
	}
	if !strings.Contains(lg.RES_BODY, "[MASKED]") {
		t.Fatalf("RES_BODY 逃逸脱敏标记: %q", lg.RES_BODY)
	}
	for _, secret := range []string{"query-secret-123", "query-token-456"} {
		if strings.Contains(lg.RES_BODY, secret) {
			t.Fatalf("RES_BODY URL 查询串仍含凭证 %q: %q", secret, lg.RES_BODY)
		}
	}
	for _, keep := range []string{"Method: POST", "/api/push/apns-token", "page=2", "test-agent/1.0"} {
		if !strings.Contains(lg.RES_BODY, keep) {
			t.Fatalf("RES_BODY 丢失排查信息 %q: %q", keep, lg.RES_BODY)
		}
	}
}
