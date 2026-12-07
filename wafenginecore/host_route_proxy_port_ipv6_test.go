package wafenginecore

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	sqlite "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func newRouteTestEngineWithDB(t *testing.T) *WafEngine {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "route_core.db")),
		&gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(
		&model.Hosts{}, &model.Rules{}, &model.AntiCC{}, &model.AntiCCRule{},
		&model.IPAllowList{}, &model.URLAllowList{}, &model.IPBlockList{}, &model.URLBlockList{},
		&model.LDPUrl{}, &model.LoadBalance{}, &model.HttpAuthBase{}, &model.BlockingPage{},
		&model.CacheRule{}, &model.TamperRule{}, &model.HostPathRule{},
	); err != nil {
		t.Fatal(err)
	}
	oldDB := global.GWAF_LOCAL_DB
	global.GWAF_LOCAL_DB = db
	t.Cleanup(func() { global.GWAF_LOCAL_DB = oldDB })
	return newTestWafEngine()
}

func TestHostPortKeyAndSplitHelpers(t *testing.T) {
	if got := normalizeRouteHost(" [240e:db8::1] "); got != "240e:db8::1" {
		t.Fatalf("normalizeRouteHost = %q", got)
	}
	if got := formatHostPortKey("240e:db8::1", "8080"); got != "[240e:db8::1]:8080" {
		t.Fatalf("formatHostPortKey bare ipv6 = %q", got)
	}
	if got := formatHostPortKey("[240e:db8::1]", "8080"); got != "[240e:db8::1]:8080" {
		t.Fatalf("formatHostPortKey bracket ipv6 = %q", got)
	}
	if got := formatHostPortKey("192.0.2.10", "8080"); got != "192.0.2.10:8080" {
		t.Fatalf("formatHostPortKey ipv4 = %q", got)
	}
	if got := formatHostPortKey("nas.xxxx.com", "8080"); got != "nas.xxxx.com:8080" {
		t.Fatalf("formatHostPortKey domain = %q", got)
	}

	splitCases := []struct {
		authority string
		secure    bool
		wantHost  string
		wantPort  string
	}{
		{"nas.xxxx.com", false, "nas.xxxx.com", "80"},
		{"nas.xxxx.com", true, "nas.xxxx.com", "443"},
		{"nas.xxxx.com:16666", true, "nas.xxxx.com", "16666"},
		{"192.0.2.10:8080", false, "192.0.2.10", "8080"},
		{"192.0.2.10", false, "192.0.2.10", "80"},
		{"[240e:db8::1]:8080", false, "240e:db8::1", "8080"},
		{"[240e:db8::1]", false, "240e:db8::1", "80"},
		{"[240e:db8::1]", true, "240e:db8::1", "443"},
		{"240e:db8::1", true, "240e:db8::1", "443"},
	}
	for _, tc := range splitCases {
		h, p := splitAuthorityHostPort(tc.authority, tc.secure)
		if h != tc.wantHost || p != tc.wantPort {
			t.Errorf("splitAuthorityHostPort(%q, %v) = (%q, %q), want (%q, %q)",
				tc.authority, tc.secure, h, p, tc.wantHost, tc.wantPort)
		}
	}

	if got := maskRouteSubdomain("240e:db8::1", "8080"); got != "" {
		t.Errorf("ipv6 should not be masked, got %q", got)
	}
	if got := maskRouteSubdomain("192.0.2.10", "8080"); got != "" {
		t.Errorf("ipv4 should not be masked, got %q", got)
	}
	if got := maskRouteSubdomain("sub.wild.xxxx.com", "8080"); got != "*.wild.xxxx.com:8080" {
		t.Errorf("maskRouteSubdomain domain = %q", got)
	}
}

func TestLoadAndRemoveHostIPv6Routing(t *testing.T) {
	waf := newRouteTestEngineWithDB(t)

	hBare := model.Hosts{
		Code:             "ipv6-bare",
		Host:             "240e:db8::1",
		Port:             8080,
		BindMorePort:     "8081",
		BindMoreHost:     "[240e:db8::2]\nalias.xxxx.com",
		UnrestrictedPort: 1,
		Remote_host:      "http://127.0.0.1",
		Remote_ip:        "127.0.0.1",
		Remote_port:      18080,
	}
	waf.LoadHost(hBare)

	rt := waf.rt()
	if rt.HostCode["ipv6-bare"] != "[240e:db8::1]:8080" {
		t.Fatalf("HostCode = %q, want [240e:db8::1]:8080", rt.HostCode["ipv6-bare"])
	}
	for _, k := range []string{"[240e:db8::1]:8080", "[240e:db8::1]:8081"} {
		if rt.HostTarget[k] == nil {
			t.Fatalf("missing HostTarget[%q]", k)
		}
	}
	for _, k := range []string{"[240e:db8::2]:8080", "[240e:db8::2]:8081", "alias.xxxx.com:8080", "alias.xxxx.com:8081"} {
		if rt.HostTargetMoreDomain[k] != "ipv6-bare" {
			t.Fatalf("missing HostTargetMoreDomain[%q], got %q", k, rt.HostTargetMoreDomain[k])
		}
	}
	for _, k := range []string{"240e:db8::1", "240e:db8::2", "alias.xxxx.com"} {
		if rt.HostTargetNoPort[k] != "[240e:db8::1]:8080" {
			t.Fatalf("HostTargetNoPort[%q] = %q", k, rt.HostTargetNoPort[k])
		}
	}

	waf.RemoveHost(hBare)
	rtAfter := waf.rt()
	if rtAfter.HostCode["ipv6-bare"] != "" {
		t.Fatalf("HostCode not cleaned")
	}
	if rtAfter.HostTarget["[240e:db8::1]:8080"] != nil || rtAfter.HostTarget["[240e:db8::1]:8081"] != nil {
		t.Fatalf("HostTarget not cleaned")
	}
	if rtAfter.HostTargetNoPort["240e:db8::1"] != "" || rtAfter.HostTargetNoPort["240e:db8::2"] != "" {
		t.Fatalf("HostTargetNoPort not cleaned")
	}
}

func TestResolveRequestHostMatrixIPv4IPv6DomainPort(t *testing.T) {
	waf := newRouteTestEngineWithDB(t)

	// 1) 同域名双端口隔离（8080 与 8443）
	waf.LoadHost(model.Hosts{
		Code:         "domain-8080",
		Host:         "nas.xxxx.com",
		Port:         8080,
		BindMoreHost: "alias.xxxx.com",
		Remote_host:  "http://127.0.0.1",
		Remote_port:  18080,
	})
	waf.LoadHost(model.Hosts{
		Code:        "domain-8443",
		Host:        "nas.xxxx.com",
		Port:        8443,
		Ssl:         1,
		Remote_host: "http://127.0.0.1",
		Remote_port: 18443,
	})
	// 2) 泛域名站
	waf.LoadHost(model.Hosts{
		Code:        "wild-8080",
		Host:        "*.wild.xxxx.com",
		Port:        8080,
		Remote_host: "http://127.0.0.1",
		Remote_port: 18081,
	})
	// 3) IPv4 站（80 与 8080）
	waf.LoadHost(model.Hosts{
		Code:        "ipv4-8080",
		Host:        "192.0.2.10",
		Port:        8080,
		Remote_host: "http://127.0.0.1",
		Remote_port: 18082,
	})
	// 4) 裸 IPv6 站（8080 与 80）
	waf.LoadHost(model.Hosts{
		Code:        "ipv6-8080",
		Host:        "240e:db8::1",
		Port:        8080,
		Remote_host: "http://127.0.0.1",
		Remote_port: 18083,
	})
	waf.LoadHost(model.Hosts{
		Code:        "ipv6-80",
		Host:        "240e:db8::2",
		Port:        80,
		Remote_host: "http://127.0.0.1",
		Remote_port: 18084,
	})
	// 5) 独立端口的通配 * 站（9000）
	waf.LoadHost(model.Hosts{
		Code:        "star-9000",
		Host:        "*",
		Port:        9000,
		Remote_host: "http://127.0.0.1",
		Remote_port: 19000,
	})
	// 6) 开启 AutoJumpHTTPS 的 443 站点 + 别名（测试隐式 80 强跳）
	waf.LoadHost(model.Hosts{
		Code:          "ssl-jump",
		Host:          "secure.xxxx.com",
		Port:          443,
		Ssl:           1,
		AutoJumpHTTPS: 1,
		BindMoreHost:  "jumpalias.xxxx.com",
		Remote_host:   "http://127.0.0.1",
		Remote_port:   18444,
	})

	rt := waf.rt()
	cases := []struct {
		name       string
		authority  string
		listenPort string
		secure     bool
		wantCode   string
		wantKind   string
	}{
		// 直连基线
		{"domain direct 8080", "nas.xxxx.com:8080", "8080", false, "domain-8080", "exact"},
		{"domain direct 8443", "nas.xxxx.com:8443", "8443", true, "domain-8443", "exact"},
		{"ipv4 direct 8080", "192.0.2.10:8080", "8080", false, "ipv4-8080", "exact"},
		{"ipv6 direct 8080", "[240e:db8::1]:8080", "8080", false, "ipv6-8080", "exact"},
		{"ipv6 direct default 80 no port", "[240e:db8::2]", "80", false, "ipv6-80", "exact"},
		{"ipv6 direct star 9000", "[240e:db8::99]:9000", "9000", false, "star-9000", "catch_all"},

		// 前置反代（Lucky 场景：非标/STUN 端口 + HTTPS 终结转 HTTP）
		{"proxy domain non-standard port -> 8080", "nas.xxxx.com:16666", "8080", false, "domain-8080", "listen_port_exact"},
		{"proxy domain non-standard port -> 8443", "nas.xxxx.com:16666", "8443", true, "domain-8443", "listen_port_exact"},
		{"proxy domain https terminated to http 8080", "nas.xxxx.com", "8080", false, "domain-8080", "listen_port_exact"},
		{"proxy domain uppercase -> 8080", "NAS.XXXX.COM:16666", "8080", false, "domain-8080", "listen_port_exact"},
		{"proxy wildcard -> 8080", "a.wild.xxxx.com:16666", "8080", false, "wild-8080", "listen_port_wildcard"},
		{"proxy alias -> 8080", "alias.xxxx.com:16666", "8080", false, "domain-8080", "listen_port_alias"},
		{"proxy ipv4 non-standard port -> 8080", "192.0.2.10:16666", "8080", false, "ipv4-8080", "listen_port_exact"},
		{"proxy ipv6 non-standard port -> 8080", "[240e:db8::1]:16666", "8080", false, "ipv6-8080", "listen_port_exact"},
		{"proxy ipv6 star non-standard port -> 9000", "[240e:db8::99]:16666", "9000", false, "star-9000", "listen_port_catch_all"},
		{"proxy domain star non-standard port -> 9000", "any.xxxx.com:16666", "9000", false, "star-9000", "listen_port_catch_all"},
		{"proxy auto jump alias non-standard port -> 80", "jumpalias.xxxx.com:18080", "80", false, "ssl-jump", "listen_port_alias"},

		// 多端口隔离与未匹配校验（绝不跨端口串站）
		{"port isolation unknown port 7070", "nas.xxxx.com:16666", "7070", false, "", "unmatched"},
		{"unknown domain on 8080 stays unmatched", "unknown.xxxx.com:16666", "8080", false, "", "unmatched"},
		{"unknown ipv6 on 8080 stays unmatched", "[240e:db8::99]:16666", "8080", false, "", "unmatched"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveRequestHostWithListenPort(rt, tc.authority, tc.listenPort, tc.secure, true)
			if got.Code != tc.wantCode || got.Kind != tc.wantKind || got.Found != (tc.wantCode != "") {
				t.Fatalf("got = %+v, want code=%q kind=%q", got, tc.wantCode, tc.wantKind)
			}
			quiet := resolveRequestHostWithListenPort(rt, tc.authority, tc.listenPort, tc.secure, false)
			if quiet.Code != got.Code || quiet.Kind != got.Kind || quiet.Found != got.Found {
				t.Fatalf("traced/untraced mismatch: %+v vs %+v", got, quiet)
			}
		})
	}
}

func TestListenPortFromRequestAndHTTP3Context(t *testing.T) {
	reqV4 := httptest.NewRequest(http.MethodGet, "http://nas.xxxx.com:16666/", nil)
	reqV4 = reqV4.WithContext(context.WithValue(reqV4.Context(), http.LocalAddrContextKey, &net.TCPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 8080,
	}))
	if got := listenPortFromRequest(reqV4); got != "8080" {
		t.Fatalf("ipv4 local addr port = %q, want 8080", got)
	}

	reqV6 := httptest.NewRequest(http.MethodGet, "http://[240e:db8::1]:16666/", nil)
	reqV6 = reqV6.WithContext(context.WithValue(reqV6.Context(), http.LocalAddrContextKey, &net.TCPAddr{
		IP:   net.ParseIP("240e:db8::1"),
		Port: 8443,
	}))
	if got := listenPortFromRequest(reqV6); got != "8443" {
		t.Fatalf("ipv6 local addr port = %q, want 8443", got)
	}

	reqH3 := httptest.NewRequest(http.MethodGet, "https://nas.xxxx.com:16666/", nil)
	reqH3 = reqH3.WithContext(withListenPort(reqH3.Context(), "9443"))
	if got := listenPortFromRequest(reqH3); got != "9443" {
		t.Fatalf("http3 context listen port = %q, want 9443", got)
	}
}

func TestAlignedDiagnosticHostSSLAndAccessRedirectIPv6(t *testing.T) {
	waf := newRouteTestEngineWithDB(t)
	waf.LoadHost(model.Hosts{
		Code:         "diag-8080",
		Host:         "nas.xxxx.com",
		Port:         8080,
		DisableHTTP2: 1,
		Remote_host:  "http://127.0.0.1",
		Remote_ip:    "127.0.0.1",
		Remote_port:  18080,
	})
	waf.LoadHost(model.Hosts{
		Code:         "ipv6-h2",
		Host:         "240e:db8::1",
		Port:         8443,
		Ssl:          1,
		DisableHTTP2: 1,
		Remote_host:  "http://127.0.0.1",
		Remote_ip:    "127.0.0.1",
		Remote_port:  18443,
	})
	waf.LoadHost(model.Hosts{
		Code:        "ipv6-443",
		Host:        "240e:db8::3",
		Port:        443,
		Ssl:         1,
		Remote_host: "http://127.0.0.1",
		Remote_port: 18445,
	})
	waf.LoadHost(model.Hosts{
		Code:        "star-only",
		Host:        "*",
		Port:        9000,
		Remote_host: "http://127.0.0.1",
		Remote_port: 19000,
	})

	// 1) DiagnosticSnapshot：模拟前置反代非标端口访问时，Steps 应记录 fallback_listen_port 轨迹
	snap, err := waf.DiagnosticSnapshot("diag-8080", "http://nas.xxxx.com:16666/test", http.MethodGet, nil)
	if err != nil {
		t.Fatalf("DiagnosticSnapshot error: %v", err)
	}
	if !snap.Loaded {
		t.Fatal("expected snapshot loaded")
	}
	foundHint := false
	for _, s := range snap.Steps {
		if strings.Contains(s, "fallback_listen_port=8080->listen_port_exact=diag-8080") {
			foundHint = true
			break
		}
	}
	if !foundHint {
		t.Fatalf("expected fallback_listen_port hint in steps, got %v", snap.Steps)
	}

	// 2) hostssl：IPv6 与大写域名 SNI 判 DisableHTTP2
	if !waf.isHTTP2DisabledForServerName("240e:db8::1", "8443") {
		t.Fatal("expected DisableHTTP2=true for bare ipv6 SNI")
	}
	if !waf.isHTTP2DisabledForServerName("[240e:db8::1]", "8443") {
		t.Fatal("expected DisableHTTP2=true for bracket ipv6 SNI")
	}
	if !waf.isHTTP2DisabledForServerName("NAS.XXXX.COM", "8080") {
		t.Fatal("expected DisableHTTP2=true for uppercase domain SNI")
	}

	// 3) access_redirect：支持 IPv6 具名站（带/不带端口），且严格继续拒绝 * 通配站
	if !waf.isManagedHost("[240e:db8::1]:8443") {
		t.Fatal("expected [240e:db8::1]:8443 to be managed")
	}
	if !waf.isManagedHost("[240e:db8::3]") {
		t.Fatal("expected [240e:db8::3] (default 443) to be managed")
	}
	if code, ok := waf.lookupHostCode("[240e:db8::1]:8443"); !ok || code != "ipv6-h2" {
		t.Fatalf("lookupHostCode ipv6 = (%q, %v), want (ipv6-h2, true)", code, ok)
	}
	if waf.isManagedHost("evil.xxxx.com:9000") {
		t.Fatal("security violation: catch-all * site must NOT be treated as managed host")
	}
	if waf.isManagedHost("[240e:db8::99]:9000") {
		t.Fatal("security violation: catch-all * site must NOT accept arbitrary IPv6 as managed host")
	}
}

func TestUnmatchedResponseDoesNotLeakListenPort(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://unknown.xxxx.com:16666/", nil)
	req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, &net.TCPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 18888,
	}))
	rec := httptest.NewRecorder()
	body := writeUnmatchedHostResponse(rec, req, &wafenginmodel.HostSafe{})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if strings.Contains(string(body), "18888") {
		t.Fatalf("403 response body must not leak internal listen port: %s", string(body))
	}
}
