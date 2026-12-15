package wafenginecore

import (
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"SamWaf/wafproxy"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCountAndAppendLoopToken(t *testing.T) {
	h := http.Header{}
	tok := "aabbccddeeff001122334455"

	if got := countLoopToken(h, tok); got != 0 {
		t.Fatalf("empty header count = %d, want 0", got)
	}

	appendLoopToken(h, tok)
	if got := countLoopToken(h, tok); got != 1 {
		t.Fatalf("after 1 append count = %d, want 1", got)
	}

	// 模拟中间代理夹杂其他实例标识与多行头
	h.Add(loopDetectHeader, "other-instance-token, "+tok)
	if got := countLoopToken(h, tok); got != 2 {
		t.Fatalf("multi-value header count = %d, want 2", got)
	}

	appendLoopToken(h, tok)
	if got := countLoopToken(h, tok); got != 3 {
		t.Fatalf("after 3rd append count = %d, want 3", got)
	}
	if vals := h.Values(loopDetectHeader); len(vals) != 1 {
		t.Fatalf("appendLoopToken should normalize to single comma-separated header, got %v", vals)
	}
}

func TestJoinHeaderFiltersLoopToken(t *testing.T) {
	h := http.Header{}
	h.Set("Host", "xxxx.com")
	h.Set("X-Trace", "ok")
	h.Set(loopDetectHeader, "secret-loop-token-value")

	joined := joinHeader(h)
	if strings.Contains(joined, "secret-loop-token-value") || strings.Contains(strings.ToLower(joined), strings.ToLower(loopDetectHeader)) {
		t.Fatalf("joinHeader leaked loop detect header: %q", joined)
	}
	if !strings.Contains(joined, "X-Trace: ok") {
		t.Fatalf("joinHeader dropped normal header: %q", joined)
	}
}

// TestServeHTTP_SameClientAndRemoteIPAllowed 复现 Issue #1142：
// 服务A与服务B同机部署(同一IP)，通过 SLB -> SamWaf -> Nginx(同端口) 互调时，
// clientIP == Remote_ip 且 Remote_port 也在 SamWaf 监听列表里，必须正常放行而不误判为循环。
func TestServeHTTP_SameClientAndRemoteIPAllowed(t *testing.T) {
	var backendSeenLoopHeader string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendSeenLoopHeader = r.Header.Get(loopDetectHeader)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0,"msg":"ok"}`))
	}))
	defer backend.Close()

	u, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend url: %v", err)
	}
	backendHost, backendPortStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("split backend hostport: %v", err)
	}
	backendPort, _ := strconv.Atoi(backendPortStr)

	waf := newRouteTestEngineWithDB(t)
	// 模拟 SamWaf 本机也监听了与源站相同的端口
	waf.ServerOnline.Set(backendPort, innerbean.ServerRunTime{Port: backendPort, ServerType: "http"})

	site := model.Hosts{
		Code:             "same-ip-site",
		Host:             "xxxx.com",
		Port:             backendPort,
		Remote_host:      "http://" + backendHost,
		Remote_ip:        backendHost,
		Remote_port:      backendPort,
		UnrestrictedPort: 1,
		IPSourceMode:     "nic",
		GUARD_STATUS:     0,
	}
	waf.LoadHost(site)

	req := httptest.NewRequest(http.MethodGet, "http://xxxx.com/api/b", nil)
	// 客户端源 IP 与 Remote_ip 完全一致
	req.RemoteAddr = net.JoinHostPort(backendHost, "54321")
	rec := httptest.NewRecorder()
	waf.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %q, want 200", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != `{"code":0,"msg":"ok"}` {
		t.Fatalf("unexpected body = %q", rec.Body.String())
	}
	// 确认出站请求已打标，但响应头未泄露给客户端
	if backendSeenLoopHeader != waf.getLoopToken() {
		t.Fatalf("backend X-Samwaf-Loop = %q, want instance token", backendSeenLoopHeader)
	}
	if respLoop := rec.Header().Get(loopDetectHeader); respLoop != "" {
		t.Fatalf("response header leaked loop token: %q", respLoop)
	}
}

// TestServeHTTP_RealSelfLoopReturns508 验证真实单跳自环（SamWaf 回源指向自己）在阈值 3 处被拦截并返回 HTTP 508。
func TestServeHTTP_RealSelfLoopReturns508(t *testing.T) {
	waf := newRouteTestEngineWithDB(t)
	var hitCount int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hitCount, 1)
		waf.ServeHTTP(w, r)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	selfHost, selfPortStr, _ := net.SplitHostPort(u.Host)
	selfPort, _ := strconv.Atoi(selfPortStr)

	site := model.Hosts{
		Code:             "self-loop-site",
		Host:             "loop.xxxx.com",
		Port:             selfPort,
		Remote_host:      "http://" + selfHost,
		Remote_ip:        selfHost,
		Remote_port:      selfPort,
		UnrestrictedPort: 1,
		IPSourceMode:     "nic",
		GUARD_STATUS:     0,
	}
	waf.LoadHost(site)

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/ping", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Host = "loop.xxxx.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusLoopDetected {
		t.Fatalf("status = %d, want %d (508 Loop Detected)", resp.StatusCode, http.StatusLoopDetected)
	}
	// 第 1 次(0 token) -> 第 2 次(1 token) -> 第 3 次(2 token) -> 第 4 次(3 token，命中阈值 3 返回 508)
	if got := atomic.LoadInt32(&hitCount); got != int32(maxProxyLoopHops+1) {
		t.Fatalf("hitCount = %d, want %d", got, maxProxyLoopHops+1)
	}
	if resp.Header.Get(loopDetectHeader) != "" {
		t.Fatalf("508 response should not leak loop header")
	}
}

// TestServeHTTP_MultiHopLoopViaIntermediaryReturns508 验证经中间代理(如 SLB/Nginx)形成的多跳环路同样被 508 截断。
func TestServeHTTP_MultiHopLoopViaIntermediaryReturns508(t *testing.T) {
	waf := newRouteTestEngineWithDB(t)

	wafSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		waf.ServeHTTP(w, r)
	}))
	defer wafSrv.Close()

	wafURL, _ := url.Parse(wafSrv.URL)
	// 中间层模拟 SLB/Nginx：把收到的请求转发回 SamWaf，并透传请求头
	slbProxy := wafproxy.NewSingleHostReverseProxy(wafURL)
	slbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slbProxy.ServeHTTP(w, r)
	}))
	defer slbSrv.Close()

	slbURL, _ := url.Parse(slbSrv.URL)
	slbHost, slbPortStr, _ := net.SplitHostPort(slbURL.Host)
	slbPort, _ := strconv.Atoi(slbPortStr)

	site := model.Hosts{
		Code:             "multihop-loop-site",
		Host:             "multi.xxxx.com",
		Port:             slbPort,
		Remote_host:      "http://" + slbHost,
		Remote_ip:        slbHost,
		Remote_port:      slbPort,
		UnrestrictedPort: 1,
		IPSourceMode:     "nic",
		GUARD_STATUS:     0,
	}
	waf.LoadHost(site)

	req, err := http.NewRequest(http.MethodGet, wafSrv.URL+"/api", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Host = "multi.xxxx.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusLoopDetected {
		t.Fatalf("multi-hop loop status = %d, want 508", resp.StatusCode)
	}
}

// TestServeHTTP_SpoofedLoopHeaderDoesNotTrigger508 验证外部客户端伪造大量 X-Samwaf-Loop 头不会触发误拦（抗 DoS）。
func TestServeHTTP_SpoofedLoopHeaderDoesNotTrigger508(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer backend.Close()

	u, _ := url.Parse(backend.URL)
	backendHost, backendPortStr, _ := net.SplitHostPort(u.Host)
	backendPort, _ := strconv.Atoi(backendPortStr)

	waf := newRouteTestEngineWithDB(t)
	site := model.Hosts{
		Code:             "spoof-site",
		Host:             "spoof.xxxx.com",
		Port:             backendPort,
		Remote_host:      "http://" + backendHost,
		Remote_ip:        backendHost,
		Remote_port:      backendPort,
		UnrestrictedPort: 1,
		IPSourceMode:     "nic",
		GUARD_STATUS:     0,
	}
	waf.LoadHost(site)

	req := httptest.NewRequest(http.MethodGet, "http://spoof.xxxx.com/", nil)
	req.Header.Set(loopDetectHeader, "fake1,fake2,fake3,fake4,fake5")
	rec := httptest.NewRecorder()
	waf.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("spoofed header caused status = %d, want 200", rec.Code)
	}
}

// TestServeHTTP_LoopThresholdBoundary 验证本实例 token 出现 2 次放行、3 次拦截。
func TestServeHTTP_LoopThresholdBoundary(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	u, _ := url.Parse(backend.URL)
	backendHost, backendPortStr, _ := net.SplitHostPort(u.Host)
	backendPort, _ := strconv.Atoi(backendPortStr)

	waf := newRouteTestEngineWithDB(t)
	site := model.Hosts{
		Code:             "boundary-site",
		Host:             "boundary.xxxx.com",
		Port:             backendPort,
		Remote_host:      "http://" + backendHost,
		Remote_ip:        backendHost,
		Remote_port:      backendPort,
		UnrestrictedPort: 1,
		IPSourceMode:     "nic",
		GUARD_STATUS:     0,
	}
	waf.LoadHost(site)
	tok := waf.getLoopToken()

	// 2 次应放行
	req2 := httptest.NewRequest(http.MethodGet, "http://boundary.xxxx.com/", nil)
	req2.Header.Set(loopDetectHeader, tok+","+tok)
	rec2 := httptest.NewRecorder()
	waf.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("2 hops status = %d, want 200", rec2.Code)
	}

	// 3 次应返回 508，且响应体不泄露 token
	req3 := httptest.NewRequest(http.MethodGet, "http://boundary.xxxx.com/", nil)
	req3.Header.Set(loopDetectHeader, tok+","+tok+","+tok)
	rec3 := httptest.NewRecorder()
	waf.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusLoopDetected {
		t.Fatalf("3 hops status = %d, want 508", rec3.Code)
	}
	if strings.Contains(rec3.Body.String(), tok) {
		t.Fatalf("508 response body leaked token")
	}
}

// TestWrapProxyWithLoopGuard_PreservedAfterCustomHeaderDel 确保自定义头无法清空环路标记。
func TestWrapProxyWithLoopGuard_PreservedAfterCustomHeaderDel(t *testing.T) {
	var seen string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get(loopDetectHeader)
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	u, _ := url.Parse(backend.URL)
	waf := &WafEngine{ServerOnline: wafenginmodel.NewSafeServerMap()}
	proxy := wafproxy.NewSingleHostReverseProxyCustomHeader(u, map[string]string{
		loopDetectHeader: "", // 尝试删除
	}, map[string]string{})
	waf.wrapProxyWithLoopGuard(proxy)

	req := httptest.NewRequest(http.MethodGet, "http://xxxx.com/test", nil).WithContext(context.Background())
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)

	if seen != waf.getLoopToken() {
		t.Fatalf("outbound header = %q, want %q", seen, waf.getLoopToken())
	}
	_ = global.GWAF_RUNTIME_CURRENT_WEBPORT
}
