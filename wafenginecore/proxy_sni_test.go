package wafenginecore

import (
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"SamWaf/wafenginecore/loadbalance"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"
)

func generateSelfSignedCert(t *testing.T, dnsNames ...string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-origin"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func startSNICaptureServer(t *testing.T) (*httptest.Server, func() (sni, host string)) {
	t.Helper()
	cert := generateSelfSignedCert(t, "a.xxxx.com", "b.xxxx.com", "site.xxxx.com", "origin.xxxx.com")

	var mu sync.Mutex
	var lastSNI, lastHost string

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.TLS != nil {
			lastSNI = r.TLS.ServerName
		} else {
			lastSNI = ""
		}
		lastHost = r.Host
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			lastSNI = hello.ServerName
			mu.Unlock()
			return &cert, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv, func() (string, string) {
		mu.Lock()
		defer mu.Unlock()
		return lastSNI, lastHost
	}
}

func TestNormalizeAndValidateTransportSNI(t *testing.T) {
	if got := model.NormalizeSNIHostname("  Origin.XXXX.Com. "); got != "origin.xxxx.com" {
		t.Fatalf("NormalizeSNIHostname=%q, want origin.xxxx.com", got)
	}
	for _, bad := range []string{"", "127.0.0.1", "::1", "*.xxxx.com", "https://a.xxxx.com", "a.xxxx.com:443", "a.xxxx.com/path", "-bad.xxxx.com"} {
		if got := model.NormalizeSNIHostname(bad); got != "" {
			t.Fatalf("NormalizeSNIHostname(%q)=%q, want empty", bad, got)
		}
	}

	if err := model.ValidateTransportSNI("", "a.xxxx.com"); err != nil {
		t.Fatalf("empty transport_json should pass, got %v", err)
	}
	if err := model.ValidateTransportSNI(`{"sni_mode":"passthrough"}`, "*.xxxx.com"); err != nil {
		t.Fatalf("passthrough on wildcard should pass, got %v", err)
	}
	if err := model.ValidateTransportSNI(`{"sni_mode":"site_host"}`, "*.xxxx.com"); err == nil {
		t.Fatalf("site_host on wildcard should fail")
	}
	if err := model.ValidateTransportSNI(`{"sni_mode":"site_host"}`, "a.xxxx.com"); err != nil {
		t.Fatalf("site_host on domain should pass, got %v", err)
	}
	if err := model.ValidateTransportSNI(`{"sni_mode":"custom","sni_host":"127.0.0.1"}`, "a.xxxx.com"); err == nil {
		t.Fatalf("custom IP should fail")
	}
	if err := model.ValidateTransportSNI(`{"sni_mode":"custom","sni_host":"origin.xxxx.com"}`, "a.xxxx.com"); err != nil {
		t.Fatalf("custom valid domain should pass, got %v", err)
	}
	if err := model.ValidateTransportSNI(`{"sni_mode":"unknown"}`, "a.xxxx.com"); err == nil {
		t.Fatalf("unknown mode should fail")
	}
}

func newSNITestEngine(hostKey string, hostTarget *wafenginmodel.HostSafe) *WafEngine {
	waf := &WafEngine{}
	waf.InitRouting()
	waf.SensitiveDirectionMap = map[string]bool{}
	waf.TransportPool = map[string]*http.Transport{}
	nt := waf.rt()
	nt.HostCode[hostTarget.Host.Code] = hostKey
	nt.HostCode[global.GWAF_GLOBAL_HOST_CODE] = global.GWAF_GLOBAL_HOST_NAME
	nt.HostTarget[global.GWAF_GLOBAL_HOST_NAME] = &wafenginmodel.HostSafe{}
	nt.HostTarget[hostKey] = hostTarget
	return waf
}

func TestProxyHTTP_UpstreamSNIModes(t *testing.T) {
	origin, readCaptured := startSNICaptureServer(t)
	remoteURL, err := url.Parse(origin.URL) // https://127.0.0.1:<port>
	if err != nil {
		t.Fatalf("parse origin url: %v", err)
	}
	port, _ := strconv.Atoi(remoteURL.Port())

	cases := []struct {
		name               string
		siteHost           string
		transportJSON      string
		reqHost            string
		reqTLSSNI          string
		wantSNI            string
		wantHTTPHeaderHost string
	}{
		{
			name:               "auto_ip_sends_empty_sni",
			siteHost:           "site.xxxx.com",
			transportJSON:      `{"sni_mode":"auto"}`,
			reqHost:            "a.xxxx.com",
			reqTLSSNI:          "a.xxxx.com",
			wantSNI:            "",
			wantHTTPHeaderHost: "a.xxxx.com",
		},
		{
			name:               "passthrough_tls_sni_on_ip_origin_without_remote_ip",
			siteHost:           "*.xxxx.com",
			transportJSON:      `{"sni_mode":"passthrough"}`,
			reqHost:            "a.xxxx.com:443",
			reqTLSSNI:          "a.xxxx.com",
			wantSNI:            "a.xxxx.com",
			wantHTTPHeaderHost: "a.xxxx.com:443",
		},
		{
			name:               "passthrough_http_in_falls_back_to_request_host",
			siteHost:           "*.xxxx.com",
			transportJSON:      `{"sni_mode":"passthrough"}`,
			reqHost:            "b.xxxx.com:8080",
			reqTLSSNI:          "",
			wantSNI:            "b.xxxx.com",
			wantHTTPHeaderHost: "b.xxxx.com:8080",
		},
		{
			name:               "site_host_sends_site_domain",
			siteHost:           "site.xxxx.com",
			transportJSON:      `{"sni_mode":"site_host"}`,
			reqHost:            "a.xxxx.com",
			reqTLSSNI:          "a.xxxx.com",
			wantSNI:            "site.xxxx.com",
			wantHTTPHeaderHost: "a.xxxx.com",
		},
		{
			name:               "custom_sni_keeps_visitor_http_host",
			siteHost:           "site.xxxx.com",
			transportJSON:      `{"sni_mode":"custom","sni_host":"origin.xxxx.com"}`,
			reqHost:            "a.xxxx.com",
			reqTLSSNI:          "a.xxxx.com",
			wantSNI:            "origin.xxxx.com",
			wantHTTPHeaderHost: "a.xxxx.com",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hostTarget := &wafenginmodel.HostSafe{
				Host: model.Hosts{
					Code:               "code-" + tc.name,
					Host:               tc.siteHost,
					Remote_host:        "https://127.0.0.1",
					Remote_port:        port,
					Remote_ip:          "", // 刻意留空，验证未填 Remote_ip 时仍拨号真实后端 IP
					InsecureSkipVerify: 1,
					TransportJSON:      tc.transportJSON,
				},
				TargetHost: origin.URL,
			}
			waf := newSNITestEngine(tc.siteHost+":443", hostTarget)

			req := httptest.NewRequest(http.MethodGet, "https://"+tc.reqHost+"/ping", nil)
			req.Host = tc.reqHost
			if tc.reqTLSSNI != "" {
				req.TLS = &tls.ConnectionState{ServerName: tc.reqTLSSNI}
			}
			weblog := &innerbean.WebLog{}
			ctx := context.WithValue(req.Context(), "waf_context", innerbean.WafHttpContextData{HostCode: hostTarget.Host.Code, Weblog: weblog})
			rec := httptest.NewRecorder()

			waf.ProxyHTTP(rec, req, tc.siteHost+":443", remoteURL, "127.0.0.1", ctx, weblog, hostTarget)
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d, body=%q", rec.Code, rec.Body.String())
			}
			gotSNI, gotHost := readCaptured()
			if gotSNI != tc.wantSNI {
				t.Fatalf("captured SNI=%q, want %q", gotSNI, tc.wantSNI)
			}
			if gotHost != tc.wantHTTPHeaderHost {
				t.Fatalf("captured HTTP Host=%q, want %q", gotHost, tc.wantHTTPHeaderHost)
			}
		})
	}
}

func TestProxyHTTP_PassthroughIsolatesSNIConnectionsOnSharedTransport(t *testing.T) {
	origin, readCaptured := startSNICaptureServer(t)
	remoteURL, _ := url.Parse(origin.URL)
	port, _ := strconv.Atoi(remoteURL.Port())

	hostTarget := &wafenginmodel.HostSafe{
		Host: model.Hosts{
			Code:               "wildcard-shared",
			Host:               "*.xxxx.com",
			Remote_host:        "https://127.0.0.1",
			Remote_port:        port,
			Remote_ip:          "127.0.0.1",
			InsecureSkipVerify: 1,
			TransportJSON:      `{"sni_mode":"passthrough"}`,
		},
		TargetHost: origin.URL,
	}
	waf := newSNITestEngine("*.xxxx.com:443", hostTarget)

	for _, domain := range []string{"a.xxxx.com", "b.xxxx.com", "a.xxxx.com"} {
		req := httptest.NewRequest(http.MethodGet, "https://"+domain+"/check", nil)
		req.Host = domain
		req.TLS = &tls.ConnectionState{ServerName: domain}
		weblog := &innerbean.WebLog{}
		ctx := context.WithValue(req.Context(), "waf_context", innerbean.WafHttpContextData{HostCode: hostTarget.Host.Code, Weblog: weblog})
		rec := httptest.NewRecorder()

		waf.ProxyHTTP(rec, req, "*.xxxx.com:443", remoteURL, "127.0.0.1", ctx, weblog, hostTarget)
		if rec.Code != http.StatusOK {
			t.Fatalf("domain=%s status=%d", domain, rec.Code)
		}
		gotSNI, _ := readCaptured()
		if gotSNI != domain {
			t.Fatalf("domain=%s got SNI=%q, want %q", domain, gotSNI, domain)
		}
	}
	if len(waf.TransportPool) != 1 {
		t.Fatalf("expected single shared Transport in pool, got %d", len(waf.TransportPool))
	}
}

func TestProxyHTTPWithPathRule_InheritsHostSNI(t *testing.T) {
	origin, readCaptured := startSNICaptureServer(t)
	remoteURL, _ := url.Parse(origin.URL)
	port, _ := strconv.Atoi(remoteURL.Port())

	hostTarget := &wafenginmodel.HostSafe{
		Host: model.Hosts{
			Code:               "path-rule-sni",
			Host:               "site.xxxx.com",
			InsecureSkipVerify: 1,
			TransportJSON:      `{"sni_mode":"custom","sni_host":"origin.xxxx.com"}`,
		},
	}
	waf := newSNITestEngine("site.xxxx.com:443", hostTarget)
	rule := &model.HostPathRule{
		RuleName:     "api",
		Path:         "/api",
		RemoteScheme: "https",
		RemoteHost:   "127.0.0.1",
		RemotePort:   port,
	}

	req := httptest.NewRequest(http.MethodGet, "https://a.xxxx.com/api/v1", nil)
	req.Host = "a.xxxx.com"
	req.TLS = &tls.ConnectionState{ServerName: "a.xxxx.com"}
	weblog := &innerbean.WebLog{}
	ctx := context.WithValue(req.Context(), "waf_context", innerbean.WafHttpContextData{HostCode: hostTarget.Host.Code, Weblog: weblog})
	rec := httptest.NewRecorder()

	waf.ProxyHTTPWithPathRule(rec, req, "site.xxxx.com:443", rule, "127.0.0.1", ctx, weblog, hostTarget)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, body=%q", rec.Code, rec.Body.String())
	}
	gotSNI, _ := readCaptured()
	if gotSNI != "origin.xxxx.com" {
		t.Fatalf("path rule SNI=%q, want origin.xxxx.com", gotSNI)
	}
}

func TestDiagnosticPlan_UsesResolvedUpstreamSNI(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://shop.xxxx.com/health", nil)
	req.Host = "shop.xxxx.com"
	req.TLS = &tls.ConnectionState{ServerName: "shop.xxxx.com"}
	target, _ := url.Parse("https://127.0.0.1:443")

	hostPassthrough := &wafenginmodel.HostSafe{
		Host: model.Hosts{
			Host:          "*.xxxx.com",
			TransportJSON: `{"sni_mode":"passthrough"}`,
		},
	}
	plan := finishDiagnosticPlan(wafenginmodel.WebsiteDiagnosticOriginPlan{}, req, target, map[string]string{}, hostPassthrough)
	if plan.ServerName != "shop.xxxx.com" {
		t.Fatalf("passthrough diagnostic ServerName=%q, want shop.xxxx.com", plan.ServerName)
	}

	hostAutoIP := &wafenginmodel.HostSafe{
		Host: model.Hosts{
			Host:          "site.xxxx.com",
			TransportJSON: `{"sni_mode":"auto"}`,
		},
	}
	planAuto := finishDiagnosticPlan(wafenginmodel.WebsiteDiagnosticOriginPlan{}, req, target, map[string]string{}, hostAutoIP)
	if planAuto.ServerName != "" {
		t.Fatalf("auto+IP diagnostic ServerName=%q, want empty", planAuto.ServerName)
	}
}

func TestProxyHTTP_LoadBalancePassthroughSNI(t *testing.T) {
	origin, readCaptured := startSNICaptureServer(t)
	remoteURL, _ := url.Parse(origin.URL)
	port, _ := strconv.Atoi(remoteURL.Port())

	hostTarget := &wafenginmodel.HostSafe{
		Host: model.Hosts{
			Code:                "lb-sni",
			Host:                "*.xxxx.com",
			Remote_host:         "https://127.0.0.1",
			Remote_port:         port,
			IsEnableLoadBalance: 1,
			LoadBalanceStage:    1,
			InsecureSkipVerify:  1,
			TransportJSON:       `{"sni_mode":"passthrough"}`,
		},
		TargetHost: origin.URL,
		LoadBalanceLists: []model.LoadBalance{
			{Remote_ip: "127.0.0.1", Remote_port: port, Weight: 1},
		},
		LoadBalanceRuntime: &wafenginmodel.LoadBalanceRuntime{
			WeightRoundRobinBalance: loadbalance.NewWeightRoundRobinBalance("lb-sni"),
			IpHashBalance:           loadbalance.NewConsistentHashBalance(nil, "lb-sni"),
		},
	}
	waf := newSNITestEngine("*.xxxx.com:443", hostTarget)

	for _, domain := range []string{"a.xxxx.com", "b.xxxx.com"} {
		req := httptest.NewRequest(http.MethodGet, "https://"+domain+"/lb", nil)
		req.Host = domain
		req.TLS = &tls.ConnectionState{ServerName: domain}
		weblog := &innerbean.WebLog{}
		ctx := context.WithValue(req.Context(), "waf_context", innerbean.WafHttpContextData{HostCode: hostTarget.Host.Code, Weblog: weblog})
		rec := httptest.NewRecorder()

		waf.ProxyHTTP(rec, req, "*.xxxx.com:443", remoteURL, "127.0.0.1", ctx, weblog, hostTarget)
		if rec.Code != http.StatusOK {
			t.Fatalf("lb domain=%s status=%d", domain, rec.Code)
		}
		gotSNI, _ := readCaptured()
		if gotSNI != domain {
			t.Fatalf("lb domain=%s got SNI=%q, want %q", domain, gotSNI, domain)
		}
	}
}
