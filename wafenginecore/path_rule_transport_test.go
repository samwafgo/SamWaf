package wafenginecore

import (
	"SamWaf/common/zlog"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/wafenginmodel"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxyHTTPWithPathRule_ReusesTransportAndTCPConn(t *testing.T) {
	zlog.InitZLog(global.GWAF_LOG_DEBUG_ENABLE, "json")
	oldConnTimeout := global.GCONFIG_RECORD_CONNECT_TIME_OUT
	oldKeepAlive := global.GCONFIG_RECORD_KEEPALIVE_TIME_OUT
	global.GCONFIG_RECORD_CONNECT_TIME_OUT = 5
	global.GCONFIG_RECORD_KEEPALIVE_TIME_OUT = 30
	t.Cleanup(func() {
		global.GCONFIG_RECORD_CONNECT_TIME_OUT = oldConnTimeout
		global.GCONFIG_RECORD_KEEPALIVE_TIME_OUT = oldKeepAlive
	})

	var newConnCount atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConnCount.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	tcpAddr := srv.Listener.Addr().(*net.TCPAddr)
	hostTarget := &wafenginmodel.HostSafe{
		Host: model.Hosts{
			Code:            "hc-reuse",
			Host:            "site.xxxx.com",
			Port:            80,
			ResponseTimeOut: 10,
		},
	}
	waf := newSNITestEngine("site.xxxx.com:80", hostTarget)
	defer func() {
		for _, tr := range waf.TransportPool {
			if tr != nil {
				tr.CloseIdleConnections()
			}
		}
	}()
	rule := &model.HostPathRule{
		BaseOrm:      baseorm.BaseOrm{Id: "pr-reuse-1"},
		HostCode:     "hc-reuse",
		Path:         "/api",
		MatchType:    1,
		TargetType:   1,
		RemoteScheme: "http",
		RemoteHost:   "127.0.0.1",
		RemotePort:   tcpAddr.Port,
	}

	const totalReqs = 20
	for i := 0; i < totalReqs; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://site.xxxx.com/api/ping", nil)
		rec := httptest.NewRecorder()
		weblog := &innerbean.WebLog{REQ_UUID: fmt.Sprintf("req-%d", i)}
		ctx := context.WithValue(req.Context(), "waf_context", innerbean.WafHttpContextData{
			Weblog:   weblog,
			HostCode: hostTarget.Host.Code,
		})
		waf.ProxyHTTPWithPathRule(rec, req, "site.xxxx.com:80", rule, "127.0.0.1", ctx, weblog, hostTarget)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d failed: status=%d", i, rec.Code)
		}
	}

	if got := len(waf.TransportPool); got != 1 {
		t.Fatalf("expected 1 cached path rule Transport, got %d", got)
	}
	if got := newConnCount.Load(); got != 1 {
		t.Fatalf("expected keep-alive reuse with 1 TCP connection across %d requests, got %d", totalReqs, got)
	}

	for _, tr := range waf.TransportPool {
		if tr.IdleConnTimeout != 90*time.Second {
			t.Errorf("expected default IdleConnTimeout 90s, got %v", tr.IdleConnTimeout)
		}
		if tr.MaxIdleConns != 512 {
			t.Errorf("expected default MaxIdleConns 512, got %d", tr.MaxIdleConns)
		}
		if tr.MaxIdleConnsPerHost != 128 {
			t.Errorf("expected default MaxIdleConnsPerHost 128, got %d", tr.MaxIdleConnsPerHost)
		}
	}
}

func TestProxyHTTPWithPathRule_ThreeTierTransportConfig(t *testing.T) {
	waf := &WafEngine{TransportPool: map[string]*http.Transport{}}
	hostTarget := &wafenginmodel.HostSafe{
		Host: model.Hosts{
			Code:            "hc-tier",
			Host:            "tier.xxxx.com",
			Port:            80,
			ResponseTimeOut: 15,
			TransportJSON: `{
				"max_idle_conns": 200,
				"max_idle_conns_per_host": 50,
				"max_conns_per_host": 80,
				"idle_conn_timeout": 45,
				"tls_handshake_timeout": 12
			}`,
		},
	}
	// 规则仅覆盖 max_idle_conns 和 idle_conn_timeout，其余 0 继承站点，站点为 0 的项走系统默认
	rule := &model.HostPathRule{
		BaseOrm:         baseorm.BaseOrm{Id: "pr-tier-1"},
		HostCode:        "hc-tier",
		RemoteScheme:    "http",
		RemoteHost:      "127.0.0.1",
		RemotePort:      18080,
		ResponseTimeOut: 30,
		TransportJSON: `{
			"max_idle_conns": 64,
			"max_idle_conns_per_host": 0,
			"idle_conn_timeout": 20,
			"expect_continue_timeout": 3
		}`,
	}
	req := httptest.NewRequest(http.MethodGet, "http://tier.xxxx.com/api", nil)
	tr := waf.getOrCreatePathRuleTransportWithGRPC(req, "tier.xxxx.com:80", rule, hostTarget, "http", "")
	defer tr.CloseIdleConnections()

	if tr.MaxIdleConns != 64 {
		t.Errorf("rule override MaxIdleConns: want 64, got %d", tr.MaxIdleConns)
	}
	if tr.MaxIdleConnsPerHost != 50 {
		t.Errorf("inherit host MaxIdleConnsPerHost: want 50, got %d", tr.MaxIdleConnsPerHost)
	}
	if tr.MaxConnsPerHost != 80 {
		t.Errorf("inherit host MaxConnsPerHost: want 80, got %d", tr.MaxConnsPerHost)
	}
	if tr.IdleConnTimeout != 20*time.Second {
		t.Errorf("rule override IdleConnTimeout: want 20s, got %v", tr.IdleConnTimeout)
	}
	if tr.TLSHandshakeTimeout != 12*time.Second {
		t.Errorf("inherit host TLSHandshakeTimeout: want 12s, got %v", tr.TLSHandshakeTimeout)
	}
	if tr.ExpectContinueTimeout != 3*time.Second {
		t.Errorf("rule override ExpectContinueTimeout: want 3s, got %v", tr.ExpectContinueTimeout)
	}
	if tr.ResponseHeaderTimeout != 30*time.Second {
		t.Errorf("rule override ResponseHeaderTimeout: want 30s, got %v", tr.ResponseHeaderTimeout)
	}

	// 校验非法与合法 JSON
	if _, err := model.ValidatePathRuleTransportJSON(""); err != nil {
		t.Errorf("empty transport_json should be valid, got %v", err)
	}
	if _, err := model.ValidatePathRuleTransportJSON(`{"max_idle_conns": 10}`); err != nil {
		t.Errorf("valid transport_json should pass, got %v", err)
	}
	if _, err := model.ValidatePathRuleTransportJSON(`{bad json`); err == nil {
		t.Errorf("invalid json should fail validation")
	}
	if _, err := model.ValidatePathRuleTransportJSON(`{"idle_conn_timeout": -1}`); err == nil {
		t.Errorf("negative timeout should fail validation")
	}
}

func TestProxyHTTPWithPathRule_WildcardSubdomainsShareSingleTransport(t *testing.T) {
	waf := &WafEngine{TransportPool: map[string]*http.Transport{}}
	hostTarget := &wafenginmodel.HostSafe{
		Host: model.Hosts{
			Code: "hc-wild",
			Host: "*.xxxx.com",
			Port: 80,
		},
	}
	rule := &model.HostPathRule{
		BaseOrm:      baseorm.BaseOrm{Id: "pr-wild-1"},
		HostCode:     "hc-wild",
		RemoteScheme: "http",
		RemoteHost:   "127.0.0.1",
		RemotePort:   18080,
	}

	var first *http.Transport
	for i := 0; i < 50; i++ {
		subHost := fmt.Sprintf("sub-%d.xxxx.com:80", i)
		req := httptest.NewRequest(http.MethodGet, "http://"+subHost+"/api", nil)
		tr := waf.getOrCreatePathRuleTransportWithGRPC(req, subHost, rule, hostTarget, "http", "")
		if first == nil {
			first = tr
		} else if tr != first {
			t.Fatalf("expected wildcard subdomains to share single Transport")
		}
	}
	if len(waf.TransportPool) != 1 {
		t.Fatalf("expected TransportPool size 1 across 50 subdomains, got %d", len(waf.TransportPool))
	}
}

func TestPurgeTransportForHost_AndPathRulePrecision(t *testing.T) {
	waf := &WafEngine{TransportPool: map[string]*http.Transport{}}
	hostA := model.Hosts{
		Code:         "code-A",
		Host:         "a.xxxx.com",
		Port:         443,
		Ssl:          1,
		BindMoreHost: "alias-a.xxxx.com",
		Remote_ip:    "10.0.0.1",
		Remote_port:  80,
	}
	hostB := model.Hosts{
		Code:        "code-B",
		Host:        "b.xxxx.com",
		Port:        443,
		Ssl:         1,
		Remote_ip:   "10.0.0.2",
		Remote_port: 80,
	}
	hsA := &wafenginmodel.HostSafe{Host: hostA}
	hsB := &wafenginmodel.HostSafe{Host: hostB}
	ruleA := &model.HostPathRule{BaseOrm: baseorm.BaseOrm{Id: "r-a"}, HostCode: hostA.Code, RemoteHost: "10.0.0.10", RemotePort: 8080}
	ruleB := &model.HostPathRule{BaseOrm: baseorm.BaseOrm{Id: "r-b"}, HostCode: hostB.Code, RemoteHost: "10.0.0.20", RemotePort: 8080}

	kANormal := waf.generateTransportKey("a.xxxx.com:443", 0, model.LoadBalance{}, hsA, "http")
	kAGRPC := waf.generateTransportKeyWithGRPC("a.xxxx.com:443", 0, model.LoadBalance{}, hsA, "https", model.TransportGRPCBackendTLSH2)
	kAPath := waf.generatePathRuleTransportKey("a.xxxx.com:443", ruleA, hsA, "http", "")
	kBNormal := waf.generateTransportKey("b.xxxx.com:443", 0, model.LoadBalance{}, hsB, "http")
	kBGRPC := waf.generateTransportKeyWithGRPC("b.xxxx.com:443", 0, model.LoadBalance{}, hsB, "https", model.TransportGRPCBackendTLSH2)
	kBPath := waf.generatePathRuleTransportKey("b.xxxx.com:443", ruleB, hsB, "http", "")

	for _, k := range []string{kANormal, kAGRPC, kAPath, kBNormal, kBGRPC, kBPath} {
		waf.TransportPool[k] = &http.Transport{}
	}

	// 1. 仅清理 hostA 的路径规则 Transport
	waf.PurgePathRuleTransportForHost(hostA.Code)
	if _, exists := waf.TransportPool[kAPath]; exists {
		t.Errorf("hostA path rule key should be purged")
	}
	for _, keep := range []string{kANormal, kAGRPC, kBNormal, kBGRPC, kBPath} {
		if _, exists := waf.TransportPool[keep]; !exists {
			t.Errorf("key should not be purged by PurgePathRuleTransportForHost(code-A): %s", keep)
		}
	}

	// 重新放入 hostA 路径规则 key，测试整站清理
	waf.TransportPool[kAPath] = &http.Transport{}
	waf.purgeTransportForHost(hostA)
	for _, gone := range []string{kANormal, kAGRPC, kAPath} {
		if _, exists := waf.TransportPool[gone]; exists {
			t.Errorf("hostA key should be purged by purgeTransportForHost: %s", gone)
		}
	}
	for _, keep := range []string{kBNormal, kBGRPC, kBPath} {
		if _, exists := waf.TransportPool[keep]; !exists {
			t.Errorf("hostB key should remain intact after purging hostA: %s", keep)
		}
	}
}

func TestProxyHTTPWithPathRule_ConcurrentReuseAndPurgeRace(t *testing.T) {
	zlog.InitZLog(global.GWAF_LOG_DEBUG_ENABLE, "json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tcpAddr := srv.Listener.Addr().(*net.TCPAddr)
	hostTarget := &wafenginmodel.HostSafe{
		Host: model.Hosts{
			Code:            "hc-race",
			Host:            "race.xxxx.com",
			Port:            80,
			ResponseTimeOut: 5,
		},
	}
	waf := newSNITestEngine("race.xxxx.com:80", hostTarget)
	rule := &model.HostPathRule{
		BaseOrm:      baseorm.BaseOrm{Id: "pr-race-1"},
		HostCode:     "hc-race",
		Path:         "/r",
		MatchType:    1,
		TargetType:   1,
		RemoteScheme: "http",
		RemoteHost:   "127.0.0.1",
		RemotePort:   tcpAddr.Port,
	}

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if i == 2 && id%4 == 0 {
					waf.PurgePathRuleTransportForHost(hostTarget.Host.Code)
				}
				req := httptest.NewRequest(http.MethodGet, "http://race.xxxx.com/r/"+strconv.Itoa(id), nil)
				rec := httptest.NewRecorder()
				weblog := &innerbean.WebLog{REQ_UUID: fmt.Sprintf("race-%d-%d", id, i)}
				ctx := context.WithValue(req.Context(), "waf_context", innerbean.WafHttpContextData{
					Weblog:   weblog,
					HostCode: hostTarget.Host.Code,
				})
				waf.ProxyHTTPWithPathRule(rec, req, "race.xxxx.com:80", rule, "127.0.0.1", ctx, weblog, hostTarget)
				if rec.Code != http.StatusOK {
					t.Errorf("concurrent request failed: status=%d", rec.Code)
				}
			}
		}(g)
	}
	wg.Wait()
	waf.PurgePathRuleTransportForHost(hostTarget.Host.Code)
}
