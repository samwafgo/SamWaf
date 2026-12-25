package wafenginecore

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"SamWaf/cache"
	"SamWaf/common/queue"
	"SamWaf/common/zlog"
	"SamWaf/enums"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"SamWaf/service/waf_service"
	"SamWaf/utils"
	"SamWaf/wafdb/dialect"
	"SamWaf/wafenginecore/accessgate"
	"SamWaf/wafenginecore/wafwebcache"

	sqlitedriver "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// setupCacheTestEngine builds a minimal WafEngine with one routed host and a global host.
// It installs sqlite log/core DBs, fresh caches and queues, and restores globals via t.Cleanup.
func setupCacheTestEngine(t *testing.T, hostCode, hostName string, mutate func(*wafenginmodel.HostSafe)) (*WafEngine, *wafenginmodel.HostSafe) {
	t.Helper()
	zlog.InitZLog(false, "console")

	oldCache := global.GCACHE_WAFCACHE
	oldLogQ, oldMsgQ := global.GQEQUE_LOG_DB, global.GQEQUE_MESSAGE_DB
	oldLogDB, oldCoreDB := global.GWAF_LOCAL_LOG_DB, global.GWAF_LOCAL_DB
	global.GCACHE_WAFCACHE = cache.InitWafCache()
	global.GQEQUE_LOG_DB = queue.NewQueue()
	global.GQEQUE_MESSAGE_DB = queue.NewQueue()
	t.Cleanup(func() {
		global.GCACHE_WAFCACHE = oldCache
		global.GQEQUE_LOG_DB, global.GQEQUE_MESSAGE_DB = oldLogQ, oldMsgQ
		global.GWAF_LOCAL_LOG_DB, global.GWAF_LOCAL_DB = oldLogDB, oldCoreDB
	})

	dialect.Register(&dialect.SQLiteDialect{})
	dir := t.TempDir()
	open := func(name string) *gorm.DB {
		dsn := filepath.Join(dir, name) + "?_db_key=" + url.QueryEscape("cachetest")
		db, err := gorm.Open(sqlitedriver.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
		if err != nil {
			t.Fatalf("sqlite open %s: %v", name, err)
		}
		t.Cleanup(func() {
			if s, e := db.DB(); e == nil {
				_ = s.Close()
			}
		})
		return db
	}
	logDB := open("log.db")
	if err := logDB.AutoMigrate(&model.SecurityAuditLog{}); err != nil {
		t.Fatalf("migrate audit table: %v", err)
	}
	global.GWAF_LOCAL_LOG_DB = logDB
	global.GWAF_LOCAL_DB = open("core.db")

	waf := &WafEngine{}
	waf.InitRouting()
	waf.ServerOnline = wafenginmodel.NewSafeServerMap()

	site := &wafenginmodel.HostSafe{
		Host: model.Hosts{
			Code:         hostCode,
			Host:         hostName,
			Port:         80,
			IPSourceMode: "nic",
			CacheJSON:    `{"is_enable_cache":1,"cache_location":"memory"}`,
		},
		TargetHost: "http://127.0.0.1:1",
		CacheRule: []model.CacheRule{{
			RuleName:      "cache-html",
			RuleType:      1,
			RuleContent:   ".html",
			ParamType:     1,
			CacheTime:     3600,
			Priority:      10,
			RequestMethod: "GET",
		}},
		BlockingPage:       map[string]model.BlockingPage{},
		RuleData:           []model.Rules{},
		IPBlockLists:       []model.IPBlockList{},
		LoadBalanceRuntime: &wafenginmodel.LoadBalanceRuntime{},
	}
	if mutate != nil {
		mutate(site)
	}

	globalHost := &wafenginmodel.HostSafe{
		Host:               model.Hosts{Code: global.GWAF_GLOBAL_HOST_CODE},
		BlockingPage:       map[string]model.BlockingPage{},
		RuleData:           []model.Rules{},
		IPBlockLists:       []model.IPBlockList{},
		LoadBalanceRuntime: &wafenginmodel.LoadBalanceRuntime{},
	}
	waf.withWriteTable(func(nt *routingTable) {
		nt.HostTarget[hostName+":80"] = site
		nt.HostCode[hostCode] = hostName + ":80"
		nt.HostTarget[global.GWAF_GLOBAL_HOST_NAME] = globalHost
		nt.HostTarget["global:80"] = globalHost
		nt.HostCode[global.GWAF_GLOBAL_HOST_CODE] = global.GWAF_GLOBAL_HOST_NAME
	})

	return waf, site
}

// TestCacheServeHTTPRequiresHttpAuthBeforeCache verifies that a protected site does not
// serve a cached response before HttpAuth has authenticated the request.
func TestCacheServeHTTPRequiresHttpAuthBeforeCache(t *testing.T) {
	waf, site := setupCacheTestEngine(t, "cache-auth-code", "cache-auth.test", func(site *wafenginmodel.HostSafe) {
		site.Host.IsEnableHttpAuthBase = 1
		site.Host.HttpAuthJSON = `{"path_scope":"all"}`
		site.HttpAuthBases = []model.HttpAuthBase{{UserName: "u", Password: "p"}}
	})

	const uri = "http://cache-auth.test/private.html"
	const body = "cached-private"
	cacheCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
	hdr := http.Header{}
	hdr.Set("Content-Type", "text/html")
	hdr.Set("Content-Length", fmt.Sprintf("%d", len(body)))
	resp := &http.Response{
		Status:        "200 OK",
		StatusCode:    200,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       httptest.NewRequest("GET", uri, nil),
	}
	wafwebcache.StoreWebDataCache(resp, site, cacheCfg, &innerbean.WebLog{})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", uri, nil)
	waf.ServeHTTP(rec, req)

	if rec.Code == http.StatusOK || rec.Header().Get("X-Cache") == "HIT" {
		t.Fatalf("unauthenticated request got cached response: status=%d X-Cache=%q body=%q, want 401 (HttpAuth must run before cache)",
			rec.Code, rec.Header().Get("X-Cache"), rec.Body.String())
	}
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (body=%q)", rec.Code, rec.Body.String())
	}
}

// TestCacheServeHTTPAuthPassStillProxies verifies that a validly authenticated request
// passes the auth gate, is not served a stale cached response, and reaches the origin.
func TestCacheServeHTTPAuthPassStillProxies(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "origin-body")
	}))
	t.Cleanup(backend.Close)

	waf, site := setupCacheTestEngine(t, "cache-auth-pass-code", "cache-auth-pass.test", func(site *wafenginmodel.HostSafe) {
		site.Host.IsEnableHttpAuthBase = 1
		site.Host.HttpAuthJSON = `{"path_scope":"all"}`
		site.HttpAuthBases = []model.HttpAuthBase{{UserName: "u", Password: "p"}}
		site.TargetHost = backend.URL
	})

	const uri = "http://cache-auth-pass.test/sec-auth.html"
	cacheCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
	const cachedBody = "cached-private"
	hdr := http.Header{}
	hdr.Set("Content-Type", "text/html")
	hdr.Set("Content-Length", fmt.Sprintf("%d", len(cachedBody)))
	storeResp := &http.Response{
		Status:        "200 OK",
		StatusCode:    200,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		Body:          io.NopCloser(strings.NewReader(cachedBody)),
		ContentLength: int64(len(cachedBody)),
		Request:       httptest.NewRequest("GET", uri, nil),
	}
	wafwebcache.StoreWebDataCache(storeResp, site, cacheCfg, &innerbean.WebLog{})
	if pre := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), site, cacheCfg, &innerbean.WebLog{}); pre == nil {
		t.Fatalf("setup: cache prefill failed")
	} else {
		pre.Body.Close()
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", uri, nil)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("u:p")))
	waf.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	if got := rec.Body.String(); got != "origin-body" {
		t.Errorf("body = %q, want origin-body", got)
	}
	if got := rec.Header().Get("X-Cache"); got == "HIT" {
		t.Errorf("X-Cache = HIT, want cache bypassed for authenticated request")
	}
}

// TestCacheServeHTTPAuthRunsWithoutCache verifies that the Basic auth gate still runs
// when web caching is disabled for the host.
func TestCacheServeHTTPAuthRunsWithoutCache(t *testing.T) {
	waf, _ := setupCacheTestEngine(t, "cache-auth-nocache-code", "cache-auth-nocache.test", func(site *wafenginmodel.HostSafe) {
		site.Host.IsEnableHttpAuthBase = 1
		site.Host.HttpAuthJSON = `{"path_scope":"all"}`
		site.Host.CacheJSON = `{"is_enable_cache":0}`
		site.HttpAuthBases = []model.HttpAuthBase{{UserName: "u", Password: "p"}}
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://cache-auth-nocache.test/plain.txt", nil)
	waf.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (body=%q)", rec.Code, rec.Body.String())
	}
}

// TestCacheServeHTTPAuthBeforeStaticSite verifies that static site content is not served
// before the Basic auth gate has accepted the request.
func TestCacheServeHTTPAuthBeforeStaticSite(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("static-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	staticCfg := InitDefaultStaticSiteConfig()
	staticCfg.IsEnableStaticSite = 1
	staticCfg.StaticSitePath = dir
	staticCfg.StaticSitePrefix = "/"
	rawStatic, err := json.Marshal(staticCfg)
	if err != nil {
		t.Fatalf("marshal static config: %v", err)
	}

	waf, _ := setupCacheTestEngine(t, "cache-auth-static-code", "cache-auth-static.test", func(site *wafenginmodel.HostSafe) {
		site.Host.IsEnableHttpAuthBase = 1
		site.Host.HttpAuthJSON = `{"path_scope":"all"}`
		site.Host.StaticSiteJSON = string(rawStatic)
		site.Host.CacheJSON = `{"is_enable_cache":0}`
		site.HttpAuthBases = []model.HttpAuthBase{{UserName: "u", Password: "p"}}
	})

	for _, path := range []string{"/", "/index.html"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "http://cache-auth-static.test"+path, nil)
		waf.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d, want 401 (body=%q)", path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "static-secret") {
			t.Fatalf("%s: body leaked static content: %q", path, rec.Body.String())
		}
	}
}

// TestAccessGateMarksAuthenticatedSession 验证 DoAccessGate 在合法 Access 令牌放行时
// 必须给请求打上已认证标记（PassIdentityHeader=false 时这是下游缓存唯一能看到的凭据），
// 同时剥掉 Access Cookie、重算 weblog 快照，并且带标记的请求既不读缓存也不写缓存。
// 令牌走正向缓存快路径，全程不需要数据库。
func TestAccessGateMarksAuthenticatedSession(t *testing.T) {
	oldCfg := accessgate.Get()
	oldCache := global.GCACHE_WAFCACHE
	t.Cleanup(func() {
		accessgate.SetConfig(oldCfg)
		global.GCACHE_WAFCACHE = oldCache
	})

	const (
		hostCode     = "access-gate-cache-code"
		hostName     = "app.example.test"
		cookiePrefix = "samwaf_ac"
		token        = "access-token-plain"
		path         = "/cache.html"
		storePath    = "/cache-auth-store.html"
		clientIP     = "127.0.0.1"
		sessionCode  = "s1"
		accountName  = "alice"
	)
	nhost := accessgate.NormalizeHost(hostName, false)
	cookieName := accessgate.TokenCookieName(cookiePrefix, nhost)
	uri := "http://" + hostName + path
	storeURI := "http://" + hostName + storePath

	makeResp := func(uri, body string) *http.Response {
		hdr := http.Header{}
		hdr.Set("Content-Type", "text/html")
		hdr.Set("Content-Length", fmt.Sprintf("%d", len(body)))
		return &http.Response{
			Status:        "200 OK",
			StatusCode:    200,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        hdr,
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       httptest.NewRequest("GET", uri, nil),
		}
	}
	newHost := func() *wafenginmodel.HostSafe {
		return &wafenginmodel.HostSafe{
			Host: model.Hosts{Code: hostCode, Host: hostName, Port: 80, AccessJSON: `{"mode":1}`},
			CacheRule: []model.CacheRule{{
				RuleName:      "cache-html",
				RuleType:      1,
				RuleContent:   ".html",
				ParamType:     1,
				CacheTime:     3600,
				Priority:      10,
				RequestMethod: "GET",
			}},
		}
	}

	for _, tc := range []struct {
		name         string
		passIdentity bool
	}{
		{"pass-identity-off", false},
		{"pass-identity-on", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			global.GCACHE_WAFCACHE = cache.InitWafCache()
			accessgate.SetConfig(&accessgate.Config{
				GlobalEnable:       true,
				CenterOrigin:       "https://sso.example.com",
				CenterHost:         "sso.example.com",
				PathPrefix:         "/samwaf_access",
				CookiePrefix:       cookiePrefix,
				CookieSSOName:      "samwaf_ac_sso",
				CachePositiveTTL:   time.Minute,
				PassIdentityHeader: tc.passIdentity,
				UnauthAction:       model.AccessUnauth401,
			})

			hostTarget := newHost()
			req := httptest.NewRequest("GET", uri, nil)
			req.Header.Set("Cookie", cookieName+"="+token)
			weblog := &innerbean.WebLog{
				HEADER:  "Cookie: " + cookieName + "=" + token + "\r\n",
				COOKIES: `[{"Name":"` + cookieName + `","Value":"` + token + `"}]`,
			}
			global.GCACHE_WAFCACHE.SetWithTTl(enums.CACHE_ACCESS_TOKEN+waf_service.HashAccessCode(token),
				waf_service.AccessState{
					SessionCode: sessionCode,
					AccountName: accountName,
					ExpireUnix:  time.Now().Add(time.Hour).Unix(),
					Host:        nhost,
					HostCode:    hostCode,
					ClientIP:    clientIP,
					Fingerprint: utils.GenerateFingerprint(req),
				}, time.Minute)

			waf := &WafEngine{}
			rec := httptest.NewRecorder()
			if act := waf.DoAccessGate(rec, req, hostTarget, weblog, clientIP); act != accessPass {
				t.Fatalf("DoAccessGate action = %v, want accessPass", act)
			}
			if !accessgate.IsAccessAuthenticated(req) {
				t.Fatal("DoAccessGate passed a valid Access session but did not mark the request authenticated")
			}
			if got := req.Header.Get("Cookie"); got != "" {
				t.Fatalf("Access Cookie not stripped from request: %q", got)
			}
			if strings.Contains(weblog.HEADER, token) || strings.Contains(weblog.HEADER, cookieName) {
				t.Fatalf("weblog.HEADER still carries Access cookie: %q", weblog.HEADER)
			}
			if strings.Contains(weblog.COOKIES, token) || strings.Contains(weblog.COOKIES, cookieName) {
				t.Fatalf("weblog.COOKIES still carries Access cookie: %q", weblog.COOKIES)
			}
			userHdr := req.Header.Get("X-SamWaf-Access-User")
			sessHdr := req.Header.Get("X-SamWaf-Access-Session")
			if tc.passIdentity {
				if userHdr != accountName || sessHdr != sessionCode {
					t.Fatalf("identity headers = user:%q session:%q, want %q/%q", userHdr, sessHdr, accountName, sessionCode)
				}
			} else if userHdr != "" || sessHdr != "" {
				t.Fatalf("identity headers set while PassIdentityHeader=false: user:%q session:%q", userHdr, sessHdr)
			}

			// 缓存联动：先正常预热，确认干净请求能命中；
			// 已认证请求即便带着 marker 也必须绕过缓存，且其响应不得写进缓存。
			cacheCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
			wafwebcache.StoreWebDataCache(makeResp(uri, "cached-private"), hostTarget, cacheCfg, &innerbean.WebLog{})
			if pre := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), hostTarget, cacheCfg, &innerbean.WebLog{}); pre == nil {
				t.Fatal("setup: cache prefill failed")
			} else {
				pre.Body.Close()
			}
			if got := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), req, hostTarget, cacheCfg, weblog); got != nil {
				got.Body.Close()
				t.Fatalf("authenticated request loaded cached response status=%d, want nil", got.StatusCode)
			}

			storeReq := httptest.NewRequest("GET", storeURI, nil)
			storeReq.Header.Set("Cookie", cookieName+"="+token)
			storeWeblog := &innerbean.WebLog{}
			if act := waf.DoAccessGate(httptest.NewRecorder(), storeReq, hostTarget, storeWeblog, clientIP); act != accessPass {
				t.Fatalf("DoAccessGate (store request) action = %v, want accessPass", act)
			}
			storeResp := makeResp(storeURI, "private-store")
			storeResp.Request = storeReq
			wafwebcache.StoreWebDataCache(storeResp, hostTarget, cacheCfg, storeWeblog)
			if got := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", storeURI, nil), hostTarget, cacheCfg, &innerbean.WebLog{}); got != nil {
				got.Body.Close()
				t.Fatalf("authenticated response was written to cache (status=%d), want nil", got.StatusCode)
			}
		})
	}
}
