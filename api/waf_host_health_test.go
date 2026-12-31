package api

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/request"
	"SamWaf/model/wafenginmodel"
	"SamWaf/service/waf_service"
	"SamWaf/wafenginecore"
	"SamWaf/wafhealth"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
)

func healthTestRequest(t *testing.T, server *httptest.Server) request.WafHostHealthTestReq {
	t.Helper()
	ip, rawPort, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(rawPort)
	cfg := model.HealthyConfig{IsEnableHealthy: 0, FailCount: 3, SuccessCount: 3, ResponseTime: 2, CheckMethod: "GET", CheckPath: "/health?source=test", ExpectedCodes: "200,"}
	raw, _ := json.Marshal(cfg)
	return request.WafHostHealthTestReq{Host: "demo.example", RemoteHost: "http://origin.example", RemoteIP: ip, RemotePort: port, HealthyJSON: string(raw), Limit: 5}
}

func callHealthTest(t *testing.T, req request.WafHostHealthTestReq) (int, waf_service.HealthTestResponse, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/test", func(c *gin.Context) { c.Set("is_openapi", true); new(WafHostAPi).TestHealthApi(c) })
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("POST", "/test", bytes.NewReader(body))
	httpReq.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(rec, httpReq)
	var res struct {
		Code int                            `json:"code"`
		Data waf_service.HealthTestResponse `json:"data"`
		Msg  string                         `json:"msg"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return res.Code, res.Data, res.Msg
}

func TestHealthTestValidation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer server.Close()
	base := healthTestRequest(t, server)
	tests := []struct {
		name   string
		change func(*request.WafHostHealthTestReq)
	}{
		{"bad json", func(r *request.WafHostHealthTestReq) { r.HealthyJSON = "{" }},
		{"wrong method", func(r *request.WafHostHealthTestReq) {
			r.HealthyJSON = strings.ReplaceAll(r.HealthyJSON, "GET", "POST")
		}},
		{"timeout zero", func(r *request.WafHostHealthTestReq) {
			r.HealthyJSON = strings.ReplaceAll(r.HealthyJSON, `"response_time":2`, `"response_time":0`)
		}},
		{"timeout large", func(r *request.WafHostHealthTestReq) {
			r.HealthyJSON = strings.ReplaceAll(r.HealthyJSON, `"response_time":2`, `"response_time":121`)
		}},
		{"counts", func(r *request.WafHostHealthTestReq) {
			r.HealthyJSON = strings.ReplaceAll(r.HealthyJSON, `"fail_count":3`, `"fail_count":11`)
		}},
		{"absolute path", func(r *request.WafHostHealthTestReq) {
			r.HealthyJSON = strings.ReplaceAll(r.HealthyJSON, "/health?source=test", "http://other.example/")
		}},
		{"relative host", func(r *request.WafHostHealthTestReq) {
			r.HealthyJSON = strings.ReplaceAll(r.HealthyJSON, "/health?source=test", "//other.example/")
		}},
		{"fragment", func(r *request.WafHostHealthTestReq) {
			r.HealthyJSON = strings.ReplaceAll(r.HealthyJSON, "/health?source=test", "/health#fragment")
		}},
		{"codes", func(r *request.WafHostHealthTestReq) {
			r.HealthyJSON = strings.ReplaceAll(r.HealthyJSON, "200,", "invalid,")
		}},
		{"codes range", func(r *request.WafHostHealthTestReq) {
			r.HealthyJSON = strings.ReplaceAll(r.HealthyJSON, "200,", "600,")
		}},
		{"invalid ip", func(r *request.WafHostHealthTestReq) { r.RemoteIP = "127.0.0.1:8080" }},
		{"port zero single", func(r *request.WafHostHealthTestReq) { r.RemotePort = 0 }},
		{"invalid port", func(r *request.WafHostHealthTestReq) { r.RemotePort = 65536 }},
		{"lb port negative", func(r *request.WafHostHealthTestReq) { r.IsEnableLoadBalance = 1; r.RemotePort = -1 }},
		{"lb port overflow", func(r *request.WafHostHealthTestReq) { r.IsEnableLoadBalance = 1; r.RemotePort = 65536 }},
		{"origin userinfo", func(r *request.WafHostHealthTestReq) { r.RemoteHost = "http://user:secret@origin.example" }},
		{"origin port", func(r *request.WafHostHealthTestReq) { r.RemoteHost = "http://origin.example:80" }},
		{"origin path", func(r *request.WafHostHealthTestReq) { r.RemoteHost = "http://origin.example/path" }},
		{"origin scheme", func(r *request.WafHostHealthTestReq) { r.RemoteHost = "ftp://origin.example" }},
		{"origin control", func(r *request.WafHostHealthTestReq) { r.RemoteHost = "http://origin.example\r\n" }},
		{"offset", func(r *request.WafHostHealthTestReq) { r.Offset = -1 }},
		{"batch", func(r *request.WafHostHealthTestReq) { r.Limit = 6 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := base
			test.change(&req)
			if _, err := validateHealthTest(&req); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
	base.Limit = 0
	if _, err := validateHealthTest(&base); err != nil || base.Limit != 5 {
		t.Fatalf("default batch: %v %d", err, base.Limit)
	}

	lbEmptyOrigin := base
	lbEmptyOrigin.IsEnableLoadBalance = 1
	lbEmptyOrigin.RemoteIP = ""
	lbEmptyOrigin.RemotePort = 0
	if _, err := validateHealthTest(&lbEmptyOrigin); err != nil {
		t.Fatalf("lb with empty single origin should pass: %v", err)
	}

	lbLegacyIP := base
	lbLegacyIP.IsEnableLoadBalance = 1
	lbLegacyIP.RemoteIP = "127.0.0.1:8080"
	lbLegacyIP.RemotePort = 0
	if _, err := validateHealthTest(&lbLegacyIP); err != nil {
		t.Fatalf("lb should ignore unused single remote_ip: %v", err)
	}

	domainOrigin := base
	domainOrigin.RemoteIP = "backend.internal"
	if _, err := validateHealthTest(&domainOrigin); err != nil {
		t.Fatalf("single origin domain remote_ip should pass: %v", err)
	}

	ipv6Origin := base
	ipv6Origin.RemoteIP = "[::1]"
	if _, err := validateHealthTest(&ipv6Origin); err != nil || ipv6Origin.RemoteIP != "::1" {
		t.Fatalf("single origin bracketed ipv6 should normalize: err=%v ip=%q", err, ipv6Origin.RemoteIP)
	}
}

func TestHealthTestLoadBalanceWithoutSingleOriginFields(t *testing.T) {
	var hits atomic.Int32
	b1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(200) }))
	defer b1.Close()
	b2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(200) }))
	defer b2.Close()

	setupNotifyTestEnv(t, &model.Hosts{}, &model.LoadBalance{})
	ip1, portStr1, err := net.SplitHostPort(b1.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port1, _ := strconv.Atoi(portStr1)
	_, portStr2, err := net.SplitHostPort(b2.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port2, _ := strconv.Atoi(portStr2)

	host := model.Hosts{
		BaseOrm:             baseorm.BaseOrm{Id: "lb-zero-origin-id", Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE},
		Code:                "lb-zero-origin",
		Host:                "lb.example",
		Remote_host:         "http://origin.example",
		IsEnableLoadBalance: 1,
	}
	if err := global.GWAF_LOCAL_DB.Create(&host).Error; err != nil {
		t.Fatal(err)
	}
	lbs := []model.LoadBalance{
		{BaseOrm: baseorm.BaseOrm{Id: "lb-node-1", Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE}, HostCode: host.Code, Remote_ip: ip1, Remote_port: port1},
		{BaseOrm: baseorm.BaseOrm{Id: "lb-node-2", Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE}, HostCode: host.Code, Remote_ip: "localhost", Remote_port: port2},
	}
	for i := range lbs {
		if err := global.GWAF_LOCAL_DB.Create(&lbs[i]).Error; err != nil {
			t.Fatal(err)
		}
	}

	req := healthTestRequest(t, b1)
	req.Code = host.Code
	req.IsEnableLoadBalance = 1
	req.RemoteIP = ""
	req.RemotePort = 0

	code, data, msg := callHealthTest(t, req)
	if code != 0 || data.Total != 2 || len(data.Results) != 2 || data.NextOffset != -1 {
		t.Fatalf("code=%d data=%+v msg=%s", code, data, msg)
	}
	for i, res := range data.Results {
		if res.Outcome != wafhealth.Passed || res.StatusCode != 200 {
			t.Fatalf("node %d unexpected result: %+v", i, res)
		}
	}
	if data.Results[0].BackPort != port1 || data.Results[1].BackPort != port2 || hits.Load() != 2 {
		t.Fatalf("unexpected ports/hits: results=%+v hits=%d", data.Results, hits.Load())
	}
}

func TestHealthTestUnsavedConfigurationNoSideEffects(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.RequestURI() != "/health?source=test" || !strings.HasPrefix(r.Host, "origin.example:") {
			t.Errorf("unexpected request %s %s", r.URL, r.Host)
		}
		w.WriteHeader(200)
	}))
	defer server.Close()
	setupNotifyTestEnv(t, &model.Hosts{}, &model.LoadBalance{})
	stored := model.Hosts{BaseOrm: baseorm.BaseOrm{Id: "saved-id", Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE}, Code: "saved", Host: "saved.example", Remote_host: "http://saved.example", Remote_port: 80, HealthyJSON: `{"check_path":"/saved"}`}
	if err := global.GWAF_LOCAL_DB.Create(&stored).Error; err != nil {
		t.Fatal(err)
	}
	status := wafenginecore.GetHostStatus()
	status.Mux.Lock()
	before, _ := json.Marshal(status.HealthyStatus)
	status.Mux.Unlock()
	req := healthTestRequest(t, server)
	req.Code = stored.Code
	for _, expected := range []string{"200,", "503,"} {
		req.HealthyJSON = strings.ReplaceAll(req.HealthyJSON, "200,", expected)
		code, data, msg := callHealthTest(t, req)
		if code != 0 || len(data.Results) != 1 {
			t.Fatalf("code=%d data=%+v msg=%s", code, data, msg)
		}
		want := wafhealth.Passed
		if expected == "503," {
			want = wafhealth.Failed
		}
		if data.Results[0].Outcome != want || data.Results[0].StatusCode != 200 || data.NextOffset != -1 {
			t.Fatalf("unexpected result %+v", data)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("hits %d", hits.Load())
	}
	var after model.Hosts
	if err := global.GWAF_LOCAL_DB.Where("code = ?", stored.Code).First(&after).Error; err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(stored, after) {
		t.Fatal("saved website changed")
	}
	status.Mux.Lock()
	afterStatus, _ := json.Marshal(status.HealthyStatus)
	status.Mux.Unlock()
	if !bytes.Equal(before, afterStatus) {
		t.Fatal("runtime health changed")
	}
	if msgs := drainChanMsg(); len(msgs) != 0 {
		t.Fatalf("unexpected notifications %d", len(msgs))
	}
}

func TestHealthTestLoadBalancePaginationAndOwnership(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(200) }))
	defer server.Close()
	setupNotifyTestEnv(t, &model.Hosts{}, &model.LoadBalance{})
	req := healthTestRequest(t, server)
	req.Code = "balanced"
	req.IsEnableLoadBalance = 1
	host := model.Hosts{BaseOrm: baseorm.BaseOrm{Id: "host-id", Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE}, Code: req.Code}
	if err := global.GWAF_LOCAL_DB.Create(&host).Error; err != nil {
		t.Fatal(err)
	}
	ports := []int{req.RemotePort}
	for i := 1; i < 7; i++ {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(200) }))
		t.Cleanup(backend.Close)
		_, portText, _ := net.SplitHostPort(backend.Listener.Addr().String())
		port, _ := strconv.Atoi(portText)
		ports = append(ports, port)
	}
	for i := 6; i >= 0; i-- {
		lb := model.LoadBalance{BaseOrm: baseorm.BaseOrm{Id: fmt.Sprintf("backend-%d", i), Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE}, HostCode: req.Code, Remote_ip: req.RemoteIP, Remote_port: ports[i]}
		if err := global.GWAF_LOCAL_DB.Create(&lb).Error; err != nil {
			t.Fatal(err)
		}
	}
	other := model.LoadBalance{BaseOrm: baseorm.BaseOrm{Id: "foreign", Tenant_ID: "different", USER_CODE: global.GWAF_USER_CODE}, HostCode: req.Code, Remote_ip: req.RemoteIP, Remote_port: req.RemotePort}
	if err := global.GWAF_LOCAL_DB.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	code, first, msg := callHealthTest(t, req)
	if code != 0 || first.Total != 7 || len(first.Results) != 5 || first.NextOffset != 5 {
		t.Fatalf("first=%+v code=%d msg=%s", first, code, msg)
	}
	req.Offset = first.NextOffset
	code, second, msg := callHealthTest(t, req)
	if code != 0 || second.Total != 7 || len(second.Results) != 2 || second.NextOffset != -1 || hits.Load() != 7 {
		t.Fatalf("second=%+v code=%d msg=%s hits=%d", second, code, msg, hits.Load())
	}
	for i, result := range append(first.Results, second.Results...) {
		if result.BackPort != ports[i] {
			t.Fatalf("unstable target order index=%d port=%d", i, result.BackPort)
		}
	}
	req.Code = "missing"
	req.Offset = 0
	if code, _, _ := callHealthTest(t, req); code == 0 {
		t.Fatal("missing website accepted")
	}
	req.Code = ""
	if code, _, _ := callHealthTest(t, req); code == 0 {
		t.Fatal("unsaved load balance accepted")
	}
	if hits.Load() != 7 {
		t.Fatal("invalid website was probed")
	}
}

func TestHealthTestRouteRegistered(t *testing.T) {
	router, err := os.ReadFile("../router/waf_host.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(router, []byte(`hostRouter.POST("/api/v1/wafhost/host/health/test", middleware.RequireRole(enums.ROLE_SECURITY_ADMIN), hostApi.TestHealthApi)`)) {
		t.Fatal("health test route missing")
	}
	server, err := os.ReadFile("../wafmangeweb/localserver.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(server, []byte("middleware.Auth()")) || !bytes.Contains(server, []byte("InitHostRouter(g)")) || !bytes.Contains(server, []byte("sharedGroup.Use(middleware.RoutePolicy())")) {
		t.Fatal("host routes must use authenticated group")
	}
}

func TestLoadBalanceNotifyCleansHealthStatus(t *testing.T) {
	setupNotifyTestEnv(t, &model.Hosts{}, &model.LoadBalance{})
	status := wafenginecore.GetHostStatus()
	status.Mux.Lock()
	previous := status.HealthyStatus
	status.HealthyStatus = map[string]*wafenginmodel.HostHealthy{
		"siteLB_0":     {IsHealthy: true, BackIP: "172.16.128.25", BackPort: 9001},
		"siteLB_1":     {IsHealthy: true, BackIP: "172.16.127.222", BackPort: 9001},
		"other_single": {IsHealthy: true, BackIP: "127.0.0.1", BackPort: 8080},
	}
	status.Mux.Unlock()
	t.Cleanup(func() {
		status.Mux.Lock()
		status.HealthyStatus = previous
		status.Mux.Unlock()
	})

	lbAPI := &WafLoadBalanceApi{}
	lbAPI.NotifyWaf("siteLB")
	drainChanMsg()

	if wafenginecore.GetBackendHealthy("siteLB", "0") != nil || wafenginecore.GetBackendHealthy("siteLB", "1") != nil {
		t.Fatal("load balance host health status should be cleaned on NotifyWaf")
	}
	if wafenginecore.GetBackendHealthy("other", "single") == nil {
		t.Fatal("unrelated host health status should not be affected")
	}
}

func TestHostListReturnsLoadBalances(t *testing.T) {
	setupNotifyTestEnv(t, &model.Hosts{}, &model.LoadBalance{}, &model.StatsSiteDay{}, &model.StatsIPDay{})
	oldStatsDB := global.GWAF_LOCAL_STATS_DB
	global.GWAF_LOCAL_STATS_DB = global.GWAF_LOCAL_DB
	t.Cleanup(func() { global.GWAF_LOCAL_STATS_DB = oldStatsDB })
	hosts := []model.Hosts{
		{
			BaseOrm:             baseorm.BaseOrm{Id: "h-lb", Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE},
			Code:                "code-lb",
			Host:                "lb.example",
			Port:                80,
			Remote_ip:           "172.16.2.1",
			Remote_port:         8082,
			IsEnableLoadBalance: 1,
		},
		{
			BaseOrm:             baseorm.BaseOrm{Id: "h-lb-empty", Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE},
			Code:                "code-lb-empty",
			Host:                "lb-empty.example",
			Port:                80,
			Remote_ip:           "172.16.2.2",
			Remote_port:         8083,
			IsEnableLoadBalance: 1,
		},
		{
			BaseOrm:             baseorm.BaseOrm{Id: "h-single", Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE},
			Code:                "code-single",
			Host:                "single.example",
			Port:                80,
			Remote_ip:           "172.16.2.3",
			Remote_port:         8084,
			IsEnableLoadBalance: 0,
		},
	}
	for i := range hosts {
		if err := global.GWAF_LOCAL_DB.Create(&hosts[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	lbs := []model.LoadBalance{
		{BaseOrm: baseorm.BaseOrm{Id: "lb-1", Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE}, HostCode: "code-lb", Remote_ip: "172.16.128.25", Remote_port: 9001, Weight: 5},
		{BaseOrm: baseorm.BaseOrm{Id: "lb-2", Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE}, HostCode: "code-lb", Remote_ip: "172.16.127.222", Remote_port: 9001, Weight: 5},
	}
	for i := range lbs {
		if err := global.GWAF_LOCAL_DB.Create(&lbs[i]).Error; err != nil {
			t.Fatal(err)
		}
	}

	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Set("is_openapi", true)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/wafhost/host/list", bytes.NewBufferString(`{"pageIndex":1,"pageSize":20}`))
	c.Request.Header.Set("Content-Type", "application/json")
	(&WafHostAPi{}).GetListApi(c)

	var env struct {
		Code int `json:"code"`
		Data struct {
			List []struct {
				Code         string          `json:"code"`
				LoadBalances json.RawMessage `json:"load_balances"`
			} `json:"list"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal response failed: %v body=%s", err, rec.Body.String())
	}
	if env.Code != 0 || len(env.Data.List) != 3 {
		t.Fatalf("unexpected list response: code=%d len=%d", env.Code, len(env.Data.List))
	}
	got := make(map[string]string, 3)
	for _, item := range env.Data.List {
		got[item.Code] = string(item.LoadBalances)
	}
	if got["code-single"] != "null" {
		t.Fatalf("non-LB host load_balances should be null, got %s", got["code-single"])
	}
	if got["code-lb-empty"] != "[]" {
		t.Fatalf("LB host with 0 nodes should return [], got %s", got["code-lb-empty"])
	}
	if !bytes.Contains([]byte(got["code-lb"]), []byte(`"172.16.128.25"`)) || !bytes.Contains([]byte(got["code-lb"]), []byte(`"172.16.127.222"`)) {
		t.Fatalf("LB host load_balances missing expected nodes: %s", got["code-lb"])
	}
}
