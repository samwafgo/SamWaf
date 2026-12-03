package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func invokeJSONHandler(t *testing.T, handler gin.HandlerFunc, payload string) (int, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(payload))
	req.Header.Set("Content-Type", "application/json")
	c.Request = req
	handler(c)

	var resp struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response %q: %v", w.Body.String(), err)
	}
	return resp.Code, resp.Msg
}

func TestBackendAddrValidationRejectsDirtyInputs(t *testing.T) {
	hostAPI := &WafHostAPi{}
	lbAPI := &WafLoadBalanceApi{}
	pathAPI := &WafHostPathRuleApi{}

	cases := []struct {
		name    string
		handler gin.HandlerFunc
		body    string
	}{
		{
			name:    "host add remote_ip with http ipv6",
			handler: hostAPI.AddApi,
			body:    `{"host":"nas.xxxx.com","port":80,"remote_host":"http://nas.xxxx.com","remote_ip":"http://[240e::1]","remote_port":5000}`,
		},
		{
			name:    "host add remote_ip with ipv4 port",
			handler: hostAPI.AddApi,
			body:    `{"host":"nas.xxxx.com","port":80,"remote_host":"http://nas.xxxx.com","remote_ip":"192.168.1.10:8080","remote_port":8080}`,
		},
		{
			name:    "host edit remote_ip with bracketed ipv6 port",
			handler: hostAPI.ModifyHostApi,
			body:    `{"code":"c1","host":"nas.xxxx.com","port":80,"remote_host":"http://nas.xxxx.com","remote_ip":"[240e::1]:5000","remote_port":5000}`,
		},
		{
			name:    "host edit remote_host with port",
			handler: hostAPI.ModifyHostApi,
			body:    `{"code":"c1","host":"nas.xxxx.com","port":80,"remote_host":"http://[240e::1]:5000","remote_ip":"240e::1","remote_port":5000}`,
		},
		{
			name:    "loadbalance add remote_ip with http",
			handler: lbAPI.AddApi,
			body:    `{"host_code":"c1","remote_ip":"http://[240e::1]","remote_port":5000,"weight":1}`,
		},
		{
			name:    "loadbalance edit remote_ip with port",
			handler: lbAPI.ModifyApi,
			body:    `{"id":"lb1","host_code":"c1","remote_ip":"192.168.1.10:8080","remote_port":8080,"weight":1}`,
		},
		{
			name:    "path rule add remote_ip with scheme",
			handler: pathAPI.AddApi,
			body:    `{"host_code":"c1","path":"/api","target_type":1,"remote_host":"nas.xxxx.com","remote_ip":"https://[240e::1]","remote_port":5000}`,
		},
		{
			name:    "path rule edit remote_host with scheme",
			handler: pathAPI.ModifyApi,
			body:    `{"id":"pr1","host_code":"c1","path":"/api","target_type":1,"remote_host":"http://[240e::1]","remote_ip":"240e::1","remote_port":5000}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, msg := invokeJSONHandler(t, tc.handler, tc.body)
			if code == 0 {
				t.Fatalf("expected failure code, got code=0 msg=%q", msg)
			}
		})
	}
}
