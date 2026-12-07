package wafenginecore

import (
	"SamWaf/common/zlog"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func reserveClosedLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// TestCreateTransport_NoFallbackToAddrWhenRemoteIPFails 验证：显式配置了 Remote_ip 时，
// 拨号失败必须直接返回错误，绝不能静默回退去拨 addr（Remote_host），避免误连自身端口污染连接池。
func TestCreateTransport_NoFallbackToAddrWhenRemoteIPFails(t *testing.T) {
	zlog.InitZLog(global.GWAF_LOG_DEBUG_ENABLE, "json")
	oldTimeout := global.GCONFIG_RECORD_CONNECT_TIME_OUT
	global.GCONFIG_RECORD_CONNECT_TIME_OUT = 2
	t.Cleanup(func() { global.GCONFIG_RECORD_CONNECT_TIME_OUT = oldTimeout })

	var fallbackHits atomic.Int32
	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits.Add(1)
		http.Redirect(w, r, "https://www.xxxx.com/", http.StatusMovedPermanently)
	}))
	defer fallbackSrv.Close()

	closedPort := reserveClosedLocalPort(t)
	waf := &WafEngine{}

	t.Run("普通代理不回退addr", func(t *testing.T) {
		fallbackHits.Store(0)
		hostTarget := &wafenginmodel.HostSafe{Host: model.Hosts{
			Host:            "www.xxxx.com",
			Port:            443,
			Remote_host:     fallbackSrv.URL,
			Remote_ip:       "127.0.0.1",
			Remote_port:     closedPort,
			ResponseTimeOut: 3,
		}}
		req, err := http.NewRequest(http.MethodGet, fallbackSrv.URL+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		tr, _ := waf.createTransport(req, "www.xxxx.com:443", 0, model.LoadBalance{}, hostTarget, "http")
		defer tr.CloseIdleConnections()

		resp, err := tr.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("期望拨号不可达 Remote_ip 失败返回错误，实际成功 status=%d", resp.StatusCode)
		}
		if got := fallbackHits.Load(); got != 0 {
			t.Fatalf("显式配置 Remote_ip 时不得回退拨 addr，实际命中 fallbackSrv %d 次", got)
		}
	})

	t.Run("负载均衡代理不回退addr", func(t *testing.T) {
		fallbackHits.Store(0)
		hostTarget := &wafenginmodel.HostSafe{Host: model.Hosts{
			Host:                "www.xxxx.com",
			Port:                443,
			Remote_host:         fallbackSrv.URL,
			IsEnableLoadBalance: 1,
			ResponseTimeOut:     3,
		}}
		lb := model.LoadBalance{
			Remote_ip:   "127.0.0.1",
			Remote_port: closedPort,
		}
		req, err := http.NewRequest(http.MethodGet, fallbackSrv.URL+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		tr, _ := waf.createTransport(req, "www.xxxx.com:443", 1, lb, hostTarget, "http")
		defer tr.CloseIdleConnections()

		resp, err := tr.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("期望拨号不可达负载均衡 Remote_ip 失败返回错误，实际成功 status=%d", resp.StatusCode)
		}
		if got := fallbackHits.Load(); got != 0 {
			t.Fatalf("负载均衡配置 Remote_ip 时不得回退拨 addr，实际命中 fallbackSrv %d 次", got)
		}
	})

	t.Run("路径规则代理不回退addr", func(t *testing.T) {
		fallbackHits.Store(0)
		hostTarget := &wafenginmodel.HostSafe{Host: model.Hosts{
			Host:            "www.xxxx.com",
			Port:            443,
			ResponseTimeOut: 3,
		}}
		rule := &model.HostPathRule{
			RemoteScheme: "http",
			RemoteHost:   fallbackSrv.Listener.Addr().String(),
			RemoteIP:     "127.0.0.1",
			RemotePort:   closedPort,
		}
		req, err := http.NewRequest(http.MethodGet, fallbackSrv.URL+"/api", nil)
		if err != nil {
			t.Fatal(err)
		}
		tr := waf.createPathRuleTransport(req, rule, hostTarget)
		defer tr.CloseIdleConnections()

		resp, err := tr.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("期望路径规则拨号不可达 RemoteIP 失败返回错误，实际成功 status=%d", resp.StatusCode)
		}
		if got := fallbackHits.Load(); got != 0 {
			t.Fatalf("路径规则配置 RemoteIP 时不得回退拨 addr，实际命中 fallbackSrv %d 次", got)
		}
	})
}

// TestCreateTransport_UsesAddrWhenRemoteIPEmpty 验证：未配置 Remote_ip 时仍正常按 addr 拨号。
func TestCreateTransport_UsesAddrWhenRemoteIPEmpty(t *testing.T) {
	zlog.InitZLog(global.GWAF_LOG_DEBUG_ENABLE, "json")
	oldTimeout := global.GCONFIG_RECORD_CONNECT_TIME_OUT
	global.GCONFIG_RECORD_CONNECT_TIME_OUT = 2
	t.Cleanup(func() { global.GCONFIG_RECORD_CONNECT_TIME_OUT = oldTimeout })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	waf := &WafEngine{}
	hostTarget := &wafenginmodel.HostSafe{Host: model.Hosts{
		Host:            "www.xxxx.com",
		Port:            443,
		Remote_host:     srv.URL,
		Remote_ip:       "",
		ResponseTimeOut: 3,
	}}
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	tr, _ := waf.createTransport(req, "www.xxxx.com:443", 0, model.LoadBalance{}, hostTarget, "http")
	defer tr.CloseIdleConnections()

	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("空 Remote_ip 期望正常拨通 addr，实际报错: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("期望 200，实际 %d", resp.StatusCode)
	}
}

// TestPurgeTransportForHost_OnlyPurgesTargetHostWithSixPartKey 验证：6 段 TransportPool key 下，
// 重载单个站点只清理本站点（含绑定域名）的 Transport，不误删无关站点连接池。
func TestPurgeTransportForHost_OnlyPurgesTargetHostWithSixPartKey(t *testing.T) {
	waf := &WafEngine{
		TransportPool: map[string]*http.Transport{},
	}
	hostA := model.Hosts{
		Host:         "www.xxxx.com",
		Port:         443,
		Ssl:          1,
		BindMoreHost: "xxxx.com",
		Remote_ip:    "10.0.0.1",
		Remote_port:  80,
	}
	hostB := model.Hosts{
		Host:        "other.xxxx.com",
		Port:        443,
		Ssl:         1,
		Remote_ip:   "10.0.0.2",
		Remote_port: 80,
	}
	hsA := &wafenginmodel.HostSafe{Host: hostA}
	hsB := &wafenginmodel.HostSafe{Host: hostB}

	keyAMain := waf.generateTransportKey("www.xxxx.com:443", 0, model.LoadBalance{}, hsA, "http")
	keyAAlias := waf.generateTransportKey("xxxx.com:443", 0, model.LoadBalance{}, hsA, "http")
	keyB := waf.generateTransportKey("other.xxxx.com:443", 0, model.LoadBalance{}, hsB, "http")

	waf.TransportPool[keyAMain] = &http.Transport{}
	waf.TransportPool[keyAAlias] = &http.Transport{}
	waf.TransportPool[keyB] = &http.Transport{}

	waf.purgeTransportForHost(hostA)

	if _, exists := waf.TransportPool[keyAMain]; exists {
		t.Errorf("目标站点主域名 key 未被清理: %s", keyAMain)
	}
	if _, exists := waf.TransportPool[keyAAlias]; exists {
		t.Errorf("目标站点绑定域名 key 未被清理: %s", keyAAlias)
	}
	if _, exists := waf.TransportPool[keyB]; !exists {
		t.Errorf("无关站点 key 被误清理: %s", keyB)
	}
}
