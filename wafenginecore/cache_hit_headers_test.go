package wafenginecore

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/wafenginecore/wafwebcache"
)

// TestCacheHitSanitizesResponseHeaders verifies that a cache HIT does not duplicate the
// worker middleware header, does not leak cached X-Cache/Connection headers, and keeps
// multi-value headers from the cached response.
func TestCacheHitSanitizesResponseHeaders(t *testing.T) {
	waf, site := setupCacheTestEngine(t, "cache-hit-headers-code", "cache-hit-headers.test", nil)

	oldDebug, oldTag := global.GWAF_DEBUG_WORKER_HEADER, global.GWAF_WORKER_TAG
	global.GWAF_DEBUG_WORKER_HEADER = true
	global.GWAF_WORKER_TAG = "cache-test-worker"
	t.Cleanup(func() {
		global.GWAF_DEBUG_WORKER_HEADER = oldDebug
		global.GWAF_WORKER_TAG = oldTag
	})

	const (
		uri  = "http://cache-hit-headers.test/cached.html"
		body = "cached-body"
	)
	cacheCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
	hdr := http.Header{}
	hdr.Set("X-SamWaf-Worker", "cached")
	hdr.Set("X-Cache", "STALE")
	hdr.Set("Connection", "keep-alive")
	hdr.Add("Connection", "X-Hop")
	hdr.Set("X-Hop", "secret")
	hdr.Set("Proxy-Connection", "keep-alive")
	hdr.Set("Proxy-Authenticate", "Basic")
	hdr.Add("X-Trace", "a")
	hdr.Add("X-Trace", "b")
	hdr.Set("Content-Type", "text/plain")
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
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

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Values("X-SamWaf-Worker"); len(got) != 1 || got[0] != "cache-test-worker" {
		t.Errorf("X-SamWaf-Worker = %v, want [cache-test-worker]", got)
	}
	if got := rec.Header().Values("X-Cache"); len(got) != 1 || got[0] != "HIT" {
		t.Errorf("X-Cache = %v, want [HIT]", got)
	}
	for _, name := range []string{"X-Hop", "Proxy-Connection", "Proxy-Authenticate", "Connection"} {
		if got := rec.Header().Values(name); len(got) != 0 {
			t.Errorf("%s = %v, want absent (hop-by-hop header must not be served from cache)", name, got)
		}
	}
	if got := rec.Header().Values("X-Trace"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("X-Trace = %v, want [a b]", got)
	}
	if got := rec.Body.String(); got != body {
		t.Errorf("body = %q, want %q", got, body)
	}
}
