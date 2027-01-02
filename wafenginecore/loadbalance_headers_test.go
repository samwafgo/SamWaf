package wafenginecore

import (
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
)

// 负载均衡的代理建好后会被所有访客复用，自定义请求头和 X-Forwarded-Proto 必须按每个请求计算，
// 不能一直沿用第一个访客的取值。

const (
	lbHeaderCode     = "lbheader"
	lbHeaderKey      = "lbheader.example.com:443"
	lbHeaderClientIP = `{"is_enable_custom_headers":1,"headers":[{"header_name":"X-Real-IP","header_value":"${client_ip}"}]}`
)

type lbHeaderSite struct {
	t      *testing.T
	waf    *WafEngine
	host   *wafenginmodel.HostSafe
	target *url.URL
	seen   sync.Map // 请求路径 -> 后端收到的请求头
}

func newLBHeaderSite(t *testing.T, customHeaders string) *lbHeaderSite {
	t.Helper()
	site := &lbHeaderSite{t: t}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		site.seen.Store(r.URL.Path, r.Header.Clone())
	}))
	t.Cleanup(backend.Close)
	site.target, _ = url.Parse(backend.URL)
	port, _ := strconv.Atoi(site.target.Port())
	site.waf, site.host = newLBTestEngine(t, lbHeaderCode, lbHeaderKey, site.target.Hostname(), port)
	site.host.Host.CustomHeadersJSON = customHeaders
	return site
}

func lbHeaderRequest(path, remoteAddr string, https bool) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "http://lbheader.example.com"+path, nil)
	req.RemoteAddr = remoteAddr
	if https {
		req.TLS = &tls.ConnectionState{}
	}
	return req
}

// send 把请求经负载均衡转发出去，返回后端收到的请求头。每个请求的路径必须不同。
func (s *lbHeaderSite) send(req *http.Request) http.Header {
	s.t.Helper()
	weblog := &innerbean.WebLog{HOST_CODE: lbHeaderCode}
	ctx := context.WithValue(req.Context(), "waf_context", innerbean.WafHttpContextData{HostCode: lbHeaderCode, Weblog: weblog})
	rec := httptest.NewRecorder()
	s.waf.ProxyHTTP(rec, req, lbHeaderKey, s.target, "", ctx, weblog, s.host)
	got, ok := s.seen.Load(req.URL.Path)
	if !ok {
		s.t.Errorf("请求 %s 没有到达后端: %d %s", req.URL.Path, rec.Code, rec.Body.String())
		return http.Header{}
	}
	return got.(http.Header)
}

func TestLoadBalanceCustomHeadersPerRequest(t *testing.T) {
	site := newLBHeaderSite(t, `{"is_enable_custom_headers":1,"headers":[
		{"header_name":"X-Real-IP","header_value":"${client_ip}"},
		{"header_name":"X-Forwarded-For","header_value":"${header:X-Forwarded-For}"},
		{"header_name":"X-Fixed","header_value":"fixed"}]}`)

	for i, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		xff := "203.0.113.9, " + ip
		req := lbHeaderRequest(fmt.Sprintf("/%d", i), ip+":50000", false)
		req.Header.Set("X-Forwarded-For", xff)
		got := site.send(req)
		if got.Get("X-Real-IP") != ip || got.Get("X-Forwarded-For") != xff || got.Get("X-Fixed") != "fixed" {
			t.Errorf("访客 %s 到后端的请求头 = %v", ip, got)
		}
	}
}

func TestLoadBalanceForwardedProtoPerRequest(t *testing.T) {
	for _, httpsFirst := range []bool{true, false} {
		site := newLBHeaderSite(t, "")
		for i := 0; i < 4; i++ {
			https := httpsFirst == (i%2 == 0)
			want := ""
			if https {
				want = "https"
			}
			got := site.send(lbHeaderRequest(fmt.Sprintf("/%d", i), "192.0.2.1:50000", https)).Get("X-Forwarded-Proto")
			if got != want {
				t.Errorf("httpsFirst=%v 第 %d 个请求 X-Forwarded-Proto = %q，期望 %q", httpsFirst, i+1, got, want)
			}
		}
	}
}

// 普通请求会复用由 gRPC 请求建好的代理，同样不能带上那个请求的取值
func TestLoadBalanceCustomHeadersAfterGRPC(t *testing.T) {
	site := newLBHeaderSite(t, lbHeaderClientIP)
	_, ok := site.waf.pickLoadBalanceGRPCProxy(httptest.NewRecorder(), lbHeaderRequest("/grpc", "192.0.2.1:50000", true),
		lbHeaderKey, site.target, "", &innerbean.WebLog{}, site.host, model.TransportGRPCBackendH2C)
	if !ok {
		t.Fatal("gRPC 请求没有选到后端")
	}
	got := site.send(lbHeaderRequest("/http", "192.0.2.2:50000", false))
	if got.Get("X-Real-IP") != "192.0.2.2" || got.Get("X-Forwarded-Proto") != "" {
		t.Errorf("到后端的请求头 = %v", got)
	}
}

func TestLoadBalanceCustomHeadersConcurrent(t *testing.T) {
	site := newLBHeaderSite(t, lbHeaderClientIP)
	var wg sync.WaitGroup
	for i := 1; i <= 50; i++ {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			if got := site.send(lbHeaderRequest("/"+ip, ip+":50000", false)).Get("X-Real-IP"); got != ip {
				t.Errorf("访客 %s 的 X-Real-IP = %q", ip, got)
			}
		}(fmt.Sprintf("192.0.2.%d", i))
	}
	wg.Wait()
}
