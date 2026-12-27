package wafwebcache

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"testing"

	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
)

func TestCacheRejectsAnyNonEmptyVary(t *testing.T) {
	secSetupEnv(t)

	cases := []struct {
		name        string
		vary        string
		shouldStore bool
	}{
		{"api-key", "X-Api-Key", false},
		{"accept-encoding", "Accept-Encoding", true},
		{"multi-value", "Accept-Encoding, Origin", false},
		{"empty", "   ", true},
		{"absent", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hostCode := "sec-vary-policy-" + tc.name
			uri := "/sec-vary-policy-" + tc.name + ".html"
			dir := t.TempDir()
			site := secHostSafe(hostCode)
			cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: dir}

			hdr := http.Header{}
			hdr.Set("Content-Type", "text/html")
			if tc.name != "absent" {
				hdr.Set("Vary", tc.vary)
			}
			StoreWebDataCache(secResponse("GET", uri, 200, "cached-body", hdr), site, cfg, &innerbean.WebLog{})

			key := secCacheKey(uri)
			mem := loadFormMemory(hostCode, key)
			file := loadFormFile(hostCode, key, dir)
			files := secCacheFiles(t, dir)
			if tc.shouldStore {
				if mem == nil || file == nil || len(files) == 0 {
					t.Errorf("Vary %q: expected stored in memory+file, mem=%v file=%v files=%d", tc.vary, mem != nil, file != nil, len(files))
				}
				got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), site, cfg, &innerbean.WebLog{})
				if got == nil {
					t.Errorf("Vary %q: Load returned nil, want cached 200", tc.vary)
				} else {
					if got.StatusCode != http.StatusOK {
						t.Errorf("Vary %q: Load status = %d, want 200", tc.vary, got.StatusCode)
					}
					got.Body.Close()
				}
			} else {
				if mem != nil {
					t.Errorf("Vary %q: stored in memory, want rejected", tc.vary)
				}
				if file != nil {
					t.Errorf("Vary %q: stored in file, want rejected", tc.vary)
				}
				if len(files) != 0 {
					t.Errorf("Vary %q: wrote cache files %v, want none", tc.vary, files)
				}
			}
		})
	}
}

func TestCacheLoadRejectsNonEmptyVaryEntries(t *testing.T) {
	secSetupEnv(t)

	cases := []struct {
		name string
		vary string
	}{
		{"api-key", "X-Api-Key"},
		{"accept-encoding-and-origin", "Accept-Encoding, Origin"},
		{"star", "*"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			secSetupEnv(t)
			uri := "/sec-vary-load-" + tc.name + ".html"
			key := secCacheKey(uri)
			data, err := httputil.DumpResponse(secResponse("GET", uri, 200, "cached-body", http.Header{"Vary": {tc.vary}}), true)
			if err != nil {
				t.Fatalf("DumpResponse: %v", err)
			}

			memHost := "sec-vary-load-mem-" + tc.name
			memSite := secHostSafe(memHost)
			memCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
			storeMemory(memHost, key, data, 3600, 0)
			if got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), memSite, memCfg, &innerbean.WebLog{}); got != nil {
				got.Body.Close()
				t.Errorf("Load(memory) Vary %q returned status %d, want nil", tc.vary, got.StatusCode)
			}

			fileHost := "sec-vary-load-file-" + tc.name
			fileDir := t.TempDir()
			fileSite := secHostSafe(fileHost)
			fileCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "file", CacheDir: fileDir}
			storeFile(fileHost, key, data, fileDir, 3600, 0)
			if got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), fileSite, fileCfg, &innerbean.WebLog{}); got != nil {
				got.Body.Close()
				t.Errorf("Load(file) Vary %q returned status %d, want nil", tc.vary, got.StatusCode)
			}
		})
	}
}

func TestCacheOnlyStoresOKStatus(t *testing.T) {
	secSetupEnv(t)

	cases := []struct {
		name     string
		status   int
		headers  http.Header
		accepted bool
	}{
		{"partial-206", http.StatusPartialContent, http.Header{"Content-Range": {"bytes 0-0/100"}}, false},
		{"content-range-200", http.StatusOK, http.Header{"Content-Range": {"bytes 0-9/100"}}, false},
		{"created-201", http.StatusCreated, nil, false},
		{"no-content-204", http.StatusNoContent, nil, false},
		{"ok-200", http.StatusOK, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hostCode := "sec-status-" + tc.name
			uri := "/sec-status-" + tc.name + ".html"
			dir := t.TempDir()
			site := secHostSafe(hostCode)
			cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: dir}
			StoreWebDataCache(secResponse("GET", uri, tc.status, "cached-body", tc.headers), site, cfg, &innerbean.WebLog{})

			key := secCacheKey(uri)
			mem := loadFormMemory(hostCode, key)
			file := loadFormFile(hostCode, key, dir)
			files := secCacheFiles(t, dir)
			if tc.accepted {
				if mem == nil || file == nil || len(files) == 0 {
					t.Errorf("status %d: expected stored in memory+file", tc.status)
				}
			} else {
				if mem != nil {
					t.Errorf("status %d: stored in memory, want rejected", tc.status)
				}
				if file != nil {
					t.Errorf("status %d: stored in file, want rejected", tc.status)
				}
				if len(files) != 0 {
					t.Errorf("status %d: wrote cache files %v, want none", tc.status, files)
				}
			}
		})
	}
}

func TestCacheLoadRejectsNonOKCachedStatus(t *testing.T) {
	secSetupEnv(t)

	cases := []struct {
		name    string
		status  int
		headers http.Header
	}{
		{"partial-206", http.StatusPartialContent, http.Header{"Content-Range": {"bytes 0-0/100"}}},
		{"content-range-200", http.StatusOK, http.Header{"Content-Range": {"bytes 0-9/100"}}},
		{"created-201", http.StatusCreated, nil},
		{"no-content-204", http.StatusNoContent, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			secSetupEnv(t)
			uri := "/sec-load-status-" + tc.name + ".html"
			key := secCacheKey(uri)
			data, err := httputil.DumpResponse(secResponse("GET", uri, tc.status, "cached-body", tc.headers), true)
			if err != nil {
				t.Fatalf("DumpResponse: %v", err)
			}

			memHost := "sec-load-status-mem-" + tc.name
			memSite := secHostSafe(memHost)
			memCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
			storeMemory(memHost, key, data, 3600, 0)
			if got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), memSite, memCfg, &innerbean.WebLog{}); got != nil {
				got.Body.Close()
				t.Errorf("Load(memory) status %d returned %d, want nil", tc.status, got.StatusCode)
			}

			fileHost := "sec-load-status-file-" + tc.name
			fileDir := t.TempDir()
			fileSite := secHostSafe(fileHost)
			fileCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "file", CacheDir: fileDir}
			storeFile(fileHost, key, data, fileDir, 3600, 0)
			if got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), fileSite, fileCfg, &innerbean.WebLog{}); got != nil {
				got.Body.Close()
				t.Errorf("Load(file) status %d returned %d, want nil", tc.status, got.StatusCode)
			}
		})
	}
}

func TestCacheSkipsRangeRequests(t *testing.T) {
	secSetupEnv(t)

	hostCode := "sec-range-request"
	uri := "/sec-range.html"
	dir := t.TempDir()
	site := secHostSafe(hostCode)
	cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: dir}

	StoreWebDataCache(secResponse("GET", uri, 200, "full-body", nil), site, cfg, &innerbean.WebLog{})
	key := secCacheKey(uri)
	if loadFormMemory(hostCode, key) == nil || loadFormFile(hostCode, key, dir) == nil {
		t.Fatalf("setup: full 200 response was not cached")
	}

	for _, headerName := range []string{"Range", "If-Range"} {
		req := httptest.NewRequest("GET", uri, nil)
		req.Header.Set(headerName, "bytes=0-1")
		if got := LoadWebDataFormCache(httptest.NewRecorder(), req, site, cfg, &innerbean.WebLog{}); got != nil {
			got.Body.Close()
			t.Errorf("Load with %s returned status %d, want nil (range request must not use full cached response)", headerName, got.StatusCode)
		}
	}

	rangeReq := httptest.NewRequest("GET", uri, nil)
	rangeReq.Header.Set("Range", "bytes=0-1")
	rangeResp := secResponse("GET", uri, 200, "range-body", nil)
	rangeResp.Request = rangeReq
	StoreWebDataCache(rangeResp, site, cfg, &innerbean.WebLog{})

	ifRangeReq := httptest.NewRequest("GET", uri, nil)
	ifRangeReq.Header.Set("If-Range", `"etag-1"`)
	ifRangeResp := secResponse("GET", uri, 200, "if-range-body", nil)
	ifRangeResp.Request = ifRangeReq
	StoreWebDataCache(ifRangeResp, site, cfg, &innerbean.WebLog{})

	got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), site, cfg, &innerbean.WebLog{})
	if got == nil {
		t.Fatal("Load after range-request stores returned nil, want original full response")
	}
	defer got.Body.Close()
	body, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatalf("read cached body: %v", err)
	}
	if got.StatusCode != http.StatusOK || string(body) != "full-body" {
		t.Errorf("cached response after range requests = status %d body %q, want 200 full-body", got.StatusCode, string(body))
	}
}

func TestCacheRuleRejectsNonPositiveCacheTime(t *testing.T) {
	secSetupEnv(t)

	cases := []struct {
		name     string
		ruleName string
		content  string
		cacheTTL int
		priority int
	}{
		{"zero-ttl", "zero-high", ".secret", 0, 100},
		{"negative-ttl", "negative-high", ".neg", -5, 100},
	}
	site := &wafenginmodel.HostSafe{
		Host: model.Hosts{Code: "sec-nonpositive-ttl"},
		CacheRule: []model.CacheRule{
			{RuleName: "zero-high", RuleType: 1, RuleContent: ".secret", ParamType: 1, CacheTime: 0, Priority: 100, RequestMethod: "GET"},
			{RuleName: "negative-high", RuleType: 1, RuleContent: ".neg", ParamType: 1, CacheTime: -5, Priority: 100, RequestMethod: "GET"},
			{RuleName: "normal-html", RuleType: 1, RuleContent: ".html", ParamType: 1, CacheTime: 60, Priority: 10, RequestMethod: "GET"},
			{RuleName: "positive-ok", RuleType: 1, RuleContent: ".ok", ParamType: 1, CacheTime: 30, Priority: 5, RequestMethod: "GET"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			secSetupEnv(t)
			site.Host.Code = "sec-" + tc.name + "-host"
			uri := "/sec-" + tc.name + tc.content
			key := secCacheKey(uri)
			dir := t.TempDir()
			cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: dir}

			timeout, err := checkCacheRule(site, cfg, httptest.NewRequest("GET", uri, nil))
			if err == nil || timeout != 0 {
				t.Errorf("checkCacheRule(CacheTime=%d) = (%d, %v), want (0, error)", tc.cacheTTL, timeout, err)
			}

			StoreWebDataCache(secResponse("GET", uri, 200, "cached-body", nil), site, cfg, &innerbean.WebLog{})
			if got := loadFormMemory(site.Host.Code, key); got != nil {
				t.Errorf("Store with CacheTime=%d wrote memory cache, want nothing", tc.cacheTTL)
			}
			if got := loadFormFile(site.Host.Code, key, dir); got != nil {
				t.Errorf("Store with CacheTime=%d wrote file cache, want nothing", tc.cacheTTL)
			}
			if files := secCacheFiles(t, dir); len(files) != 0 {
				t.Errorf("Store with CacheTime=%d created cache files %v, want none", tc.cacheTTL, files)
			}

			// Even if an entry already exists, Load must not serve it for a non-positive rule.
			data, dumpErr := httputil.DumpResponse(secResponse("GET", uri, 200, "stale-cached", nil), true)
			if dumpErr != nil {
				t.Fatalf("DumpResponse: %v", dumpErr)
			}
			storeMemory(site.Host.Code, key, data, 3600, 0)
			if got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), site, cfg, &innerbean.WebLog{}); got != nil {
				got.Body.Close()
				t.Errorf("Load with CacheTime=%d returned status %d, want nil", tc.cacheTTL, got.StatusCode)
			}
		})
	}

	t.Run("positive-rules-still-work", func(t *testing.T) {
		secSetupEnv(t)
		site.Host.Code = "sec-positive-ttl-host"
		cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: t.TempDir()}
		for _, path := range []string{"/sec-positive.html", "/sec-positive.ok"} {
			key := secCacheKey(path)
			StoreWebDataCache(secResponse("GET", path, 200, "ok-body-"+strings.TrimPrefix(path, "/sec-positive."), nil), site, cfg, &innerbean.WebLog{})
			if loadFormMemory(site.Host.Code, key) == nil {
				t.Errorf("%s: expected memory cache entry", path)
			}
			if loadFormFile(site.Host.Code, key, cfg.CacheDir) == nil {
				t.Errorf("%s: expected file cache entry", path)
			}
			got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil), site, cfg, &innerbean.WebLog{})
			if got == nil {
				t.Errorf("%s: Load returned nil, want cached 200", path)
			} else {
				if got.StatusCode != http.StatusOK {
					t.Errorf("%s: Load status = %d, want 200", path, got.StatusCode)
				}
				got.Body.Close()
			}
		}
	})
}

func TestWeblogHasRangeHeaderAllLines(t *testing.T) {
	cases := []struct {
		name   string
		header string
		want   bool
	}{
		{"empty-first-then-range", "Range: \r\nRange: bytes=0-0\r\n", true},
		{"empty-first-then-if-range", "If-Range: \r\nIf-Range: \"etag-1\"\r\n", true},
		{"only-empty-range", "Range:   \r\nX-Other: 1\r\n", false},
		{"absent", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			weblog := &innerbean.WebLog{HEADER: tc.header}
			if got := weblogHasRangeHeader(weblog); got != tc.want {
				t.Errorf("weblogHasRangeHeader(%q) = %v, want %v", tc.header, got, tc.want)
			}
		})
	}
}

func TestCacheVaryAcceptEncodingIsolation(t *testing.T) {
	secSetupEnv(t)

	hostCode := "sec-vary-ae-isolation"
	uri := "/app.html"
	site := secHostSafe(hostCode)
	cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}

	// 1. 存入 gzip 变体（带 Vary: Accept-Encoding）
	gzipResp := secResponse("GET", uri, 200, "gzip-payload", http.Header{
		"Content-Type":     {"application/javascript"},
		"Content-Encoding": {"gzip"},
		"Vary":             {"Accept-Encoding"},
	})
	gzipResp.Request.Header.Set("Accept-Encoding", "gzip, br")
	StoreWebDataCache(gzipResp, site, cfg, &innerbean.WebLog{HEADER: "Accept-Encoding: gzip, br\r\n"})

	// 2. 存入无压缩变体（identity）
	plainResp := secResponse("GET", uri, 200, "plain-payload", http.Header{
		"Content-Type": {"application/javascript"},
		"Vary":         {"Accept-Encoding"},
	})
	StoreWebDataCache(plainResp, site, cfg, &innerbean.WebLog{})

	// 3. 顺序颠倒的 "br, gzip" 应命中同一份压缩缓存
	reqBrGzip := httptest.NewRequest("GET", uri, nil)
	reqBrGzip.Header.Set("Accept-Encoding", "br, gzip")
	gotGzip := LoadWebDataFormCache(httptest.NewRecorder(), reqBrGzip, site, cfg, &innerbean.WebLog{HEADER: "Accept-Encoding: br, gzip\r\n"})
	if gotGzip == nil {
		t.Fatalf("expected HIT for normalized br, gzip")
	}
	bodyGzip, _ := io.ReadAll(gotGzip.Body)
	gotGzip.Body.Close()
	if string(bodyGzip) != "gzip-payload" {
		t.Fatalf("normalized br, gzip body = %q, want gzip-payload", string(bodyGzip))
	}

	// 4. 无 Accept-Encoding 与 gzip;q=0 都应命中 identity 变体，绝不拿到 gzip 内容
	for _, ae := range []string{"", "gzip;q=0"} {
		req := httptest.NewRequest("GET", uri, nil)
		wl := &innerbean.WebLog{}
		if ae != "" {
			req.Header.Set("Accept-Encoding", ae)
			wl.HEADER = "Accept-Encoding: " + ae + "\r\n"
		}
		got := LoadWebDataFormCache(httptest.NewRecorder(), req, site, cfg, wl)
		if got == nil {
			t.Fatalf("Accept-Encoding=%q: expected HIT for plain variant", ae)
		}
		b, _ := io.ReadAll(got.Body)
		got.Body.Close()
		if string(b) != "plain-payload" {
			t.Fatalf("Accept-Encoding=%q: body = %q, want plain-payload", ae, string(b))
		}
	}

	// 5. 只支持 deflate 的客户端既不该命中 br,gzip 也不该命中 identity
	reqDeflate := httptest.NewRequest("GET", uri, nil)
	reqDeflate.Header.Set("Accept-Encoding", "deflate")
	if got := LoadWebDataFormCache(httptest.NewRecorder(), reqDeflate, site, cfg, &innerbean.WebLog{HEADER: "Accept-Encoding: deflate\r\n"}); got != nil {
		got.Body.Close()
		t.Fatalf("Accept-Encoding=deflate: expected MISS, got status %d", got.StatusCode)
	}
}
