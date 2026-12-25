package wafenginecore

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"SamWaf/wafenginecore/wafwebcache"
)

func TestCacheServeHTTPPostBodyKeyIsolation(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			oldRecord := global.GCONFIG_RECORD_ALL_SRC_BYTE_INFO
			oldDesens := global.GCONFIG_RECORD_LOG_DESENSITIZE
			global.GCONFIG_RECORD_ALL_SRC_BYTE_INFO = 0
			global.GCONFIG_RECORD_LOG_DESENSITIZE = 0
			t.Cleanup(func() {
				global.GCONFIG_RECORD_ALL_SRC_BYTE_INFO = oldRecord
				global.GCONFIG_RECORD_LOG_DESENSITIZE = oldDesens
			})

			var hits atomic.Int32
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				body, _ := io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "origin-reply:"+string(body))
			}))
			t.Cleanup(backend.Close)

			hostCode := "cache-post-" + strings.ToLower(method)
			hostName := hostCode + ".test"
			waf, _ := setupCacheTestEngine(t, hostCode, hostName, func(site *wafenginmodel.HostSafe) {
				site.Host.IsEnableResponseBuffering = 1
				site.Host.CacheJSON = `{"is_enable_cache":1,"cache_location":"memory"}`
				site.TargetHost = backend.URL
				site.CacheRule = []model.CacheRule{{
					RuleName:      "post-action",
					RuleType:      3,
					RuleContent:   "/api/action",
					ParamType:     1,
					CacheTime:     30,
					Priority:      10,
					RequestMethod: method,
				}}
			})

			const uriPath = "/api/action"
			send := func(body string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(method, uriPath, strings.NewReader(body))
				req.Host = hostName
				req.Header.Set("Content-Type", "text/plain")
				rec := httptest.NewRecorder()
				waf.ServeHTTP(rec, req)
				return rec
			}

			const bodyA1 = "user-secret-body-111"
			const bodyA2 = "user-secret-body-222"

			recA1 := send(bodyA1)
			if recA1.Code != http.StatusOK {
				t.Fatalf("%s A1: status = %d, want 200 (body=%q)", method, recA1.Code, recA1.Body.String())
			}
			if got := recA1.Header().Get("X-Cache"); got == "HIT" {
				t.Fatalf("%s A1: unexpected X-Cache HIT on first request", method)
			}
			if got := recA1.Body.String(); got != "origin-reply:"+bodyA1 {
				t.Fatalf("%s A1: body = %q, want %q", method, got, "origin-reply:"+bodyA1)
			}
			if got := hits.Load(); got != 1 {
				t.Fatalf("%s A1: backend hits = %d, want 1", method, got)
			}

			recEmpty := send("")
			if got := recEmpty.Header().Get("X-Cache"); got == "HIT" {
				t.Fatalf("%s empty body got X-Cache HIT body=%q, want backend reply (leak from non-empty body cache)", method, recEmpty.Body.String())
			}
			if got := recEmpty.Body.String(); got != "origin-reply:" {
				t.Fatalf("%s empty body: body = %q, want %q", method, got, "origin-reply:")
			}
			if got := hits.Load(); got != 2 {
				t.Fatalf("%s empty body: backend hits = %d, want 2", method, got)
			}

			recA1Again := send(bodyA1)
			if got := recA1Again.Header().Get("X-Cache"); got != "HIT" {
				t.Fatalf("%s repeat A1: X-Cache = %q, want HIT (body=%q hits=%d)", method, got, recA1Again.Body.String(), hits.Load())
			}
			if got := recA1Again.Body.String(); got != "origin-reply:"+bodyA1 {
				t.Fatalf("%s repeat A1: body = %q, want %q", method, got, "origin-reply:"+bodyA1)
			}
			if got := hits.Load(); got != 2 {
				t.Fatalf("%s repeat A1: backend hits = %d, want 2 (HIT must not reach backend)", method, got)
			}

			recA2 := send(bodyA2)
			if got := recA2.Header().Get("X-Cache"); got == "HIT" {
				t.Fatalf("%s A2: got X-Cache HIT body=%q, want backend reply", method, recA2.Body.String())
			}
			if got := recA2.Body.String(); got != "origin-reply:"+bodyA2 {
				t.Fatalf("%s A2: body = %q, want %q", method, got, "origin-reply:"+bodyA2)
			}
			if got := hits.Load(); got != 3 {
				t.Fatalf("%s A2: backend hits = %d, want 3", method, got)
			}
		})
	}
}

func TestCacheServeHTTPGRPCPassthroughSkipsCache(t *testing.T) {
	oldDesens := global.GCONFIG_RECORD_LOG_DESENSITIZE
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 0
	t.Cleanup(func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = oldDesens })

	const uriPath = "/grpc-action"
	hostCode := "cache-grpc-passthrough"
	hostName := hostCode + ".test"
	waf, site := setupCacheTestEngine(t, hostCode, hostName, func(site *wafenginmodel.HostSafe) {
		site.Host.IsEnableResponseBuffering = 1
		site.Host.CacheJSON = `{"is_enable_cache":1,"cache_location":"memory"}`
		site.Host.TransportJSON = `{"enable_grpc":1,"grpc_backend_mode":"h2c"}`
		site.CacheRule = []model.CacheRule{{
			RuleName:      "post-grpc",
			RuleType:      3,
			RuleContent:   uriPath,
			ParamType:     1,
			CacheTime:     30,
			Priority:      10,
			RequestMethod: "POST",
		}}
	})

	cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
	resp := cacheBodyResponse(httptest.NewRequest("POST", uriPath, nil), "cached-empty")
	wafwebcache.StoreWebDataCache(resp, site, cfg, &innerbean.WebLog{})
	if pre := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("POST", uriPath, nil), site, cfg, &innerbean.WebLog{}); pre == nil {
		t.Fatal("setup: empty POST cache prefill failed")
	} else {
		pre.Body.Close()
	}

	req := httptest.NewRequest("POST", uriPath, strings.NewReader("grpc-body"))
	req.Host = hostName
	req.Proto = "HTTP/2.0"
	req.ProtoMajor = 2
	req.ProtoMinor = 0
	req.Header.Set("Content-Type", "application/grpc")
	rec := httptest.NewRecorder()
	waf.ServeHTTP(rec, req)

	if got := rec.Header().Get("X-Cache"); got == "HIT" {
		t.Fatalf("gRPC passthrough request got X-Cache HIT body=%q (cached empty POST response)", rec.Body.String())
	}
	if got := rec.Body.String(); got == "cached-empty" {
		t.Fatalf("gRPC passthrough request got cached empty POST body %q", got)
	}
}
