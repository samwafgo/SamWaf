package wafwebcache

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"SamWaf/cache"
	"SamWaf/common/zlog"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"SamWaf/utils"
	"SamWaf/wafenginecore/accessgate"
)

func secSetupEnv(t *testing.T) {
	t.Helper()
	old := global.GCACHE_WAFCACHE
	global.GCACHE_WAFCACHE = cache.InitWafCache()
	zlog.InitZLog(false, "console")
	t.Cleanup(func() { global.GCACHE_WAFCACHE = old })
}

func secHostSafe(hostCode string) *wafenginmodel.HostSafe {
	return &wafenginmodel.HostSafe{
		Host: model.Hosts{Code: hostCode},
		CacheRule: []model.CacheRule{{
			RuleName:      "sec-html",
			RuleType:      1,
			RuleContent:   ".html",
			ParamType:     1,
			CacheTime:     3600,
			Priority:      10,
			RequestMethod: "GET",
		}},
	}
}

func secResponse(method, uri string, status int, body string, headers http.Header) *http.Response {
	req := httptest.NewRequest(method, uri, nil)
	h := make(http.Header, len(headers))
	for k, vals := range headers {
		for _, v := range vals {
			h.Add(k, v)
		}
	}
	return &http.Response{
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		StatusCode:    status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

func secCacheKey(uri string) string {
	return webCacheKeyVersion + utils.Md5String("get"+uri)
}

func secCacheFiles(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(path, ".cache") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	return files
}

func secAssertCredentialRejected(t *testing.T, headerName, headerValue, tag string) {
	t.Helper()
	secSetupEnv(t)

	uri := "/sec-" + tag + "-load.html"
	key := secCacheKey(uri)

	// Load from memory: prefill with a clean request, then read with credential header.
	memHost := "sec-" + tag + "-load-mem"
	memSite := secHostSafe(memHost)
	memCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
	StoreWebDataCache(secResponse("GET", uri, 200, "cached-body", nil), memSite, memCfg, &innerbean.WebLog{})
	if loadFormMemory(memHost, key) == nil {
		t.Fatalf("setup: memory prefill failed")
	}
	memReq := httptest.NewRequest("GET", uri, nil)
	memReq.Header.Set(headerName, headerValue)
	if got := LoadWebDataFormCache(httptest.NewRecorder(), memReq, memSite, memCfg, &innerbean.WebLog{}); got != nil {
		t.Errorf("LoadWebDataFormCache(memory) with %s returned status %d, want nil", headerName, got.StatusCode)
	}

	// Load from file: prefill with a clean request, then read with credential header.
	fileHost := "sec-" + tag + "-load-file"
	fileDir := t.TempDir()
	fileSite := secHostSafe(fileHost)
	fileCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "file", CacheDir: fileDir}
	StoreWebDataCache(secResponse("GET", uri, 200, "cached-body", nil), fileSite, fileCfg, &innerbean.WebLog{})
	if loadFormFile(fileHost, key, fileDir) == nil {
		t.Fatalf("setup: file prefill failed")
	}
	fileReq := httptest.NewRequest("GET", uri, nil)
	fileReq.Header.Set(headerName, headerValue)
	if got := LoadWebDataFormCache(httptest.NewRecorder(), fileReq, fileSite, fileCfg, &innerbean.WebLog{}); got != nil {
		t.Errorf("LoadWebDataFormCache(file) with %s returned status %d, want nil", headerName, got.StatusCode)
	}

	// Store: the original client request snapshot (weblog.HEADER) must block storing.
	storeHost := "sec-" + tag + "-store"
	storeURI := "/sec-" + tag + "-store.html"
	storeSite := secHostSafe(storeHost)
	storeDir := t.TempDir()
	storeCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: storeDir}
	resp := secResponse("GET", storeURI, 200, "cached-body", nil)
	weblog := &innerbean.WebLog{HEADER: headerName + ": " + headerValue + "\r\n"}
	StoreWebDataCache(resp, storeSite, storeCfg, weblog)
	storeKey := secCacheKey(storeURI)
	if got := loadFormMemory(storeHost, storeKey); got != nil {
		t.Errorf("StoreWebDataCache with %s wrote memory cache, want nothing", headerName)
	}
	if got := loadFormFile(storeHost, storeKey, storeDir); got != nil {
		t.Errorf("StoreWebDataCache with %s wrote file cache, want nothing", headerName)
	}
	if files := secCacheFiles(t, storeDir); len(files) != 0 {
		t.Errorf("StoreWebDataCache with %s created cache files %v, want none", headerName, files)
	}
}

func TestCacheRejectsCookieCredentials(t *testing.T) {
	secAssertCredentialRejected(t, "Cookie", "sid=secret", "cookie")
}

func TestCacheRejectsAuthorizationCredentials(t *testing.T) {
	secAssertCredentialRejected(t, "Authorization", "Basic dTpw", "auth")
}

func TestCacheRejectsAccessUserCredentials(t *testing.T) {
	secAssertCredentialRejected(t, "X-SamWaf-Access-User", "alice", "access-user")
}

func TestCacheRejectsAccessSessionCredentials(t *testing.T) {
	secAssertCredentialRejected(t, "X-SamWaf-Access-Session", "sess-1", "access-session")
}

func TestCacheRejectsProxyAuthorizationCredentials(t *testing.T) {
	secAssertCredentialRejected(t, "Proxy-Authorization", "Basic dTpw", "proxy-auth")
}

func TestCacheSkipsAccessAuthenticatedRequest(t *testing.T) {
	secSetupEnv(t)

	const uri = "/sec-access-auth.html"
	key := secCacheKey(uri)

	// Load from memory must skip an Access-authenticated request even after
	// AccessGate stripped cookies and no identity header is present.
	memHost := "sec-access-auth-load-mem"
	memSite := secHostSafe(memHost)
	memCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
	StoreWebDataCache(secResponse("GET", uri, 200, "cached-body", nil), memSite, memCfg, &innerbean.WebLog{})
	if loadFormMemory(memHost, key) == nil {
		t.Fatalf("setup: memory prefill failed")
	}
	req := httptest.NewRequest("GET", uri, nil)
	accessgate.MarkAccessAuthenticated(req)
	if !accessgate.IsAccessAuthenticated(req) {
		t.Fatalf("MarkAccessAuthenticated did not mark request")
	}
	if got := LoadWebDataFormCache(httptest.NewRecorder(), req, memSite, memCfg, &innerbean.WebLog{}); got != nil {
		got.Body.Close()
		t.Errorf("LoadWebDataFormCache(access-authenticated) memory returned status %d, want nil", got.StatusCode)
	}

	// Same for file cache.
	fileHost := "sec-access-auth-load-file"
	fileDir := t.TempDir()
	fileSite := secHostSafe(fileHost)
	fileCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "file", CacheDir: fileDir}
	StoreWebDataCache(secResponse("GET", uri, 200, "cached-body", nil), fileSite, fileCfg, &innerbean.WebLog{})
	if loadFormFile(fileHost, key, fileDir) == nil {
		t.Fatalf("setup: file prefill failed")
	}
	fileReq := httptest.NewRequest("GET", uri, nil)
	accessgate.MarkAccessAuthenticated(fileReq)
	if got := LoadWebDataFormCache(httptest.NewRecorder(), fileReq, fileSite, fileCfg, &innerbean.WebLog{}); got != nil {
		got.Body.Close()
		t.Errorf("LoadWebDataFormCache(access-authenticated) file returned status %d, want nil", got.StatusCode)
	}

	// Store must reject an Access-authenticated resp.Request with an empty weblog.
	storeHost := "sec-access-auth-store"
	storeURI := "/sec-access-auth-store.html"
	storeDir := t.TempDir()
	storeSite := secHostSafe(storeHost)
	storeCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: storeDir}
	resp := secResponse("GET", storeURI, 200, "private-body", nil)
	accessgate.MarkAccessAuthenticated(resp.Request)
	StoreWebDataCache(resp, storeSite, storeCfg, &innerbean.WebLog{})
	storeKey := secCacheKey(storeURI)
	if got := loadFormMemory(storeHost, storeKey); got != nil {
		t.Errorf("StoreWebDataCache(access-authenticated) wrote memory cache, want nothing")
	}
	if got := loadFormFile(storeHost, storeKey, storeDir); got != nil {
		t.Errorf("StoreWebDataCache(access-authenticated) wrote file cache, want nothing")
	}
	if files := secCacheFiles(t, storeDir); len(files) != 0 {
		t.Errorf("StoreWebDataCache(access-authenticated) created cache files %v, want none", files)
	}
}

func TestCacheDoesNotLoadLegacyUnversionedEntries(t *testing.T) {
	secSetupEnv(t)

	const uri = "/sec-legacy-unversioned.html"
	oldKey := utils.Md5String("get" + uri)
	data, err := httputil.DumpResponse(secResponse("GET", uri, 200, "legacy-personal", nil), true)
	if err != nil {
		t.Fatalf("DumpResponse: %v", err)
	}

	memHost := "sec-legacy-unversioned-mem"
	memSite := secHostSafe(memHost)
	memCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
	storeMemory(memHost, oldKey, data, 3600, 0)
	if loadFormMemory(memHost, oldKey) == nil {
		t.Fatalf("setup: memory prefill failed")
	}
	if got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), memSite, memCfg, &innerbean.WebLog{}); got != nil {
		got.Body.Close()
		t.Errorf("LoadWebDataFormCache loaded legacy unversioned memory entry with status %d, want nil", got.StatusCode)
	}

	fileHost := "sec-legacy-unversioned-file"
	fileDir := t.TempDir()
	fileSite := secHostSafe(fileHost)
	fileCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "file", CacheDir: fileDir}
	storeFile(fileHost, oldKey, data, fileDir, 3600, 0)
	if loadFormFile(fileHost, oldKey, fileDir) == nil {
		t.Fatalf("setup: file prefill failed")
	}
	if got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), fileSite, fileCfg, &innerbean.WebLog{}); got != nil {
		got.Body.Close()
		t.Errorf("LoadWebDataFormCache loaded legacy unversioned file entry with status %d, want nil", got.StatusCode)
	}

	// A clean Store with the versioned key must still round-trip through Load.
	newHost := "sec-legacy-unversioned-new"
	newDir := t.TempDir()
	newSite := secHostSafe(newHost)
	newCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: newDir}
	StoreWebDataCache(secResponse("GET", uri, 200, "legacy-personal", nil), newSite, newCfg, &innerbean.WebLog{})
	if loadFormMemory(newHost, secCacheKey(uri)) == nil {
		t.Errorf("StoreWebDataCache wrote no memory cache under versioned key")
	}
	if loadFormFile(newHost, secCacheKey(uri), newDir) == nil {
		t.Errorf("StoreWebDataCache wrote no file cache under versioned key")
	}
	got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), newSite, newCfg, &innerbean.WebLog{})
	if got == nil {
		t.Errorf("LoadWebDataFormCache after clean Store returned nil, want cached response")
	} else {
		got.Body.Close()
	}
}

func TestCacheRejectsTrustedAccessIdentityOnUpstreamRequest(t *testing.T) {
	secSetupEnv(t)

	for _, name := range []string{"X-SamWaf-Access-User", "X-SamWaf-Access-Session"} {
		hostCode := "sec-trusted-" + strings.ToLower(name)
		uri := "/sec-trusted-" + strings.ToLower(name) + ".html"
		dir := t.TempDir()
		site := secHostSafe(hostCode)
		cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: dir}
		resp := secResponse("GET", uri, 200, "cached-body", nil)
		resp.Request.Header.Set(name, "trusted")
		StoreWebDataCache(resp, site, cfg, &innerbean.WebLog{})

		key := secCacheKey(uri)
		if got := loadFormMemory(hostCode, key); got != nil {
			t.Errorf("StoreWebDataCache with trusted %s wrote memory cache, want nothing", name)
		}
		if got := loadFormFile(hostCode, key, dir); got != nil {
			t.Errorf("StoreWebDataCache with trusted %s wrote file cache, want nothing", name)
		}
		if files := secCacheFiles(t, dir); len(files) != 0 {
			t.Errorf("StoreWebDataCache with trusted %s created cache files %v, want none", name, files)
		}
	}
}

func TestCacheCredentialHeaderMultiValueAndWhitespace(t *testing.T) {
	secSetupEnv(t)

	checkRejected := func(name, secret, tag string) {
		t.Helper()
		uri := "/sec-multi-" + tag + ".html"
		key := secCacheKey(uri)

		memHost := "sec-multi-" + tag + "-load-mem"
		memSite := secHostSafe(memHost)
		memCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
		StoreWebDataCache(secResponse("GET", uri, 200, "cached-body", nil), memSite, memCfg, &innerbean.WebLog{})
		if loadFormMemory(memHost, key) == nil {
			t.Fatalf("%s: setup: memory prefill failed", name)
		}
		req := httptest.NewRequest("GET", uri, nil)
		req.Header.Add(name, " ")
		req.Header.Add(name, secret)
		if got := LoadWebDataFormCache(httptest.NewRecorder(), req, memSite, memCfg, &innerbean.WebLog{}); got != nil {
			t.Errorf("LoadWebDataFormCache with multi-value %s returned status %d, want nil", name, got.StatusCode)
		}

		storeHost := "sec-multi-" + tag + "-store"
		storeURI := "/sec-multi-" + tag + "-store.html"
		storeDir := t.TempDir()
		storeSite := secHostSafe(storeHost)
		storeCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: storeDir}
		weblog := &innerbean.WebLog{HEADER: name + ":  \r\n" + name + ": " + secret + "\r\n"}
		StoreWebDataCache(secResponse("GET", storeURI, 200, "cached-body", nil), storeSite, storeCfg, weblog)
		storeKey := secCacheKey(storeURI)
		if got := loadFormMemory(storeHost, storeKey); got != nil {
			t.Errorf("StoreWebDataCache with multi-value %s wrote memory cache, want nothing", name)
		}
		if got := loadFormFile(storeHost, storeKey, storeDir); got != nil {
			t.Errorf("StoreWebDataCache with multi-value %s wrote file cache, want nothing", name)
		}
		if files := secCacheFiles(t, storeDir); len(files) != 0 {
			t.Errorf("StoreWebDataCache with multi-value %s created cache files %v, want none", name, files)
		}
	}

	checkRejected("Cookie", "sid=secret", "cookie")
	checkRejected("Authorization", "Bearer x", "auth")
}

func TestCacheWhitespaceOnlyCookieStillCaches(t *testing.T) {
	secSetupEnv(t)

	const uri = "/sec-ws-cookie.html"
	key := secCacheKey(uri)
	hostCode := "sec-ws-cookie"
	site := secHostSafe(hostCode)
	dir := t.TempDir()
	cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: dir}
	weblog := &innerbean.WebLog{HEADER: "Cookie:    \r\n", COOKIES: "null"}
	StoreWebDataCache(secResponse("GET", uri, 200, "cached-body", nil), site, cfg, weblog)

	if loadFormMemory(hostCode, key) == nil {
		t.Errorf("StoreWebDataCache with whitespace-only Cookie wrote no memory cache, want stored")
	}
	if loadFormFile(hostCode, key, dir) == nil {
		t.Errorf("StoreWebDataCache with whitespace-only Cookie wrote no file cache, want stored")
	}
	req := httptest.NewRequest("GET", uri, nil)
	req.Header.Set("Cookie", "   ")
	got := LoadWebDataFormCache(httptest.NewRecorder(), req, site, cfg, &innerbean.WebLog{})
	if got == nil {
		t.Errorf("LoadWebDataFormCache with whitespace-only Cookie returned nil, want cached response")
	} else {
		got.Body.Close()
	}
}

func TestCacheServiceTokenHeaderPolicy(t *testing.T) {
	secSetupEnv(t)

	old := accessgate.Get()
	t.Cleanup(func() { accessgate.SetConfig(old) })
	accessgate.SetConfig(&accessgate.Config{ServiceTokenHeader: "X-Service-Token"})

	// Clean request populates cache; request with service token must bypass it.
	uri := "/sec-token.html"
	key := secCacheKey(uri)
	hostCode := "sec-token"
	site := secHostSafe(hostCode)
	cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
	StoreWebDataCache(secResponse("GET", uri, 200, "cached-body", nil), site, cfg, &innerbean.WebLog{})
	if loadFormMemory(hostCode, key) == nil {
		t.Fatalf("setup: memory prefill failed")
	}
	req := httptest.NewRequest("GET", uri, nil)
	req.Header.Set("X-Service-Token", "tok")
	if got := LoadWebDataFormCache(httptest.NewRecorder(), req, site, cfg, &innerbean.WebLog{}); got != nil {
		t.Errorf("LoadWebDataFormCache with service token returned status %d, want nil", got.StatusCode)
	}

	// Store must not cache a request carrying the configured service token.
	storeURI := "/sec-token-store.html"
	storeHost := "sec-token-store"
	storeDir := t.TempDir()
	storeSite := secHostSafe(storeHost)
	storeCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: storeDir}
	weblog := &innerbean.WebLog{HEADER: "X-Service-Token: tok\r\n"}
	StoreWebDataCache(secResponse("GET", storeURI, 200, "cached-body", nil), storeSite, storeCfg, weblog)
	storeKey := secCacheKey(storeURI)
	if got := loadFormMemory(storeHost, storeKey); got != nil {
		t.Errorf("StoreWebDataCache with service token wrote memory cache, want nothing")
	}
	if got := loadFormFile(storeHost, storeKey, storeDir); got != nil {
		t.Errorf("StoreWebDataCache with service token wrote file cache, want nothing")
	}
	if files := secCacheFiles(t, storeDir); len(files) != 0 {
		t.Errorf("StoreWebDataCache with service token created cache files %v, want none", files)
	}

	// Without the service token header caching still works.
	cleanURI := "/sec-token-clean.html"
	cleanHost := "sec-token-clean"
	cleanDir := t.TempDir()
	cleanSite := secHostSafe(cleanHost)
	cleanCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: cleanDir}
	StoreWebDataCache(secResponse("GET", cleanURI, 200, "cached-body", nil), cleanSite, cleanCfg, &innerbean.WebLog{})
	if loadFormMemory(cleanHost, secCacheKey(cleanURI)) == nil {
		t.Errorf("StoreWebDataCache without service token wrote no memory cache, want stored")
	}
	if loadFormFile(cleanHost, secCacheKey(cleanURI), cleanDir) == nil {
		t.Errorf("StoreWebDataCache without service token wrote no file cache, want stored")
	}
	got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", cleanURI, nil), cleanSite, cleanCfg, &innerbean.WebLog{})
	if got == nil {
		t.Errorf("LoadWebDataFormCache without service token returned nil, want cached response")
	} else {
		got.Body.Close()
	}
}

func TestCacheLoadRejectsLegacyDisallowedResponses(t *testing.T) {
	secSetupEnv(t)

	cases := []struct {
		name string
		hdr  http.Header
	}{
		{"set-cookie", http.Header{"Set-Cookie": {"sid=abc; Path=/"}}},
		{"cache-control-private", http.Header{"Cache-Control": {"private"}}},
		{"cache-control-no-cache", http.Header{"Cache-Control": {"no-cache"}}},
		{"vary-star", http.Header{"Vary": {"Origin, *"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			uri := "/sec-legacy-" + tc.name + ".html"
			key := secCacheKey(uri)
			data, err := httputil.DumpResponse(secResponse("GET", uri, 200, "legacy-private", tc.hdr), true)
			if err != nil {
				t.Fatalf("DumpResponse: %v", err)
			}

			memHost := "sec-legacy-" + tc.name + "-mem"
			memSite := secHostSafe(memHost)
			storeMemory(memHost, key, data, 3600, 0)
			if loadFormMemory(memHost, key) == nil {
				t.Fatalf("setup: memory prefill failed")
			}
			memCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
			got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), memSite, memCfg, &innerbean.WebLog{})
			if got != nil {
				got.Body.Close()
				t.Errorf("legacy memory response (%s) loaded with status %d, want nil", tc.name, got.StatusCode)
			}

			fileHost := "sec-legacy-" + tc.name + "-file"
			dir := t.TempDir()
			fileSite := secHostSafe(fileHost)
			storeFile(fileHost, key, data, dir, 3600, 0)
			if loadFormFile(fileHost, key, dir) == nil {
				t.Fatalf("setup: file prefill failed")
			}
			fileCfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "file", CacheDir: dir}
			gotFile := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), fileSite, fileCfg, &innerbean.WebLog{})
			if gotFile != nil {
				gotFile.Body.Close()
				t.Errorf("legacy file response (%s) loaded with status %d, want nil", tc.name, gotFile.StatusCode)
			}
		})
	}
}

func TestCacheStoreIgnoresUpstreamAddedCredentials(t *testing.T) {
	secSetupEnv(t)

	const uri = "/sec-upstream-only.html"
	key := secCacheKey(uri)
	hostCode := "sec-upstream-only"
	site := secHostSafe(hostCode)
	dir := t.TempDir()
	cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: dir}
	resp := secResponse("GET", uri, 200, "cached-body", nil)
	resp.Request.Header.Set("Authorization", "Bearer upstream")
	resp.Request.Header.Set("Cookie", "upstream=1")
	StoreWebDataCache(resp, site, cfg, &innerbean.WebLog{})

	if loadFormMemory(hostCode, key) == nil {
		t.Errorf("StoreWebDataCache with upstream-only credentials wrote no memory cache, want stored")
	}
	if loadFormFile(hostCode, key, dir) == nil {
		t.Errorf("StoreWebDataCache with upstream-only credentials wrote no file cache, want stored")
	}
	got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("GET", uri, nil), site, cfg, &innerbean.WebLog{})
	if got == nil {
		t.Errorf("Load after upstream-only store returned nil, want cached response")
	} else {
		got.Body.Close()
	}
}

func TestCacheRejectsSetCookieResponse(t *testing.T) {
	secSetupEnv(t)

	hostCode := "sec-setcookie-store"
	uri := "/sec-setcookie.html"
	dir := t.TempDir()
	site := secHostSafe(hostCode)
	cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: dir}

	hdr := http.Header{}
	hdr.Set("Content-Type", "text/html")
	hdr.Set("Set-Cookie", "sid=abc; Path=/; HttpOnly")
	StoreWebDataCache(secResponse("GET", uri, 200, "cached", hdr), site, cfg, &innerbean.WebLog{})

	key := secCacheKey(uri)
	if got := loadFormMemory(hostCode, key); got != nil {
		t.Errorf("response with Set-Cookie was stored in memory")
	}
	if got := loadFormFile(hostCode, key, dir); got != nil {
		t.Errorf("response with Set-Cookie was stored in file")
	}
	if files := secCacheFiles(t, dir); len(files) != 0 {
		t.Errorf("response with Set-Cookie created cache files %v, want none", files)
	}
}

func TestCacheRejectsVaryStarResponse(t *testing.T) {
	secSetupEnv(t)

	cases := []struct {
		name string
		vary string
	}{
		{"star", "*"},
		{"origin-star", "Origin, *"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hostCode := "sec-vary-" + tc.name
			uri := "/sec-vary-" + tc.name + ".html"
			dir := t.TempDir()
			site := secHostSafe(hostCode)
			cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: dir}

			hdr := http.Header{}
			hdr.Set("Vary", tc.vary)
			StoreWebDataCache(secResponse("GET", uri, 200, "body", hdr), site, cfg, &innerbean.WebLog{})

			key := secCacheKey(uri)
			if got := loadFormMemory(hostCode, key); got != nil {
				t.Errorf("Vary %q: stored in memory, want rejected", tc.vary)
			}
			if got := loadFormFile(hostCode, key, dir); got != nil {
				t.Errorf("Vary %q: stored in file, want rejected", tc.vary)
			}
			if files := secCacheFiles(t, dir); len(files) != 0 {
				t.Errorf("Vary %q: wrote cache files %v, want none", tc.vary, files)
			}
		})
	}
}

func TestCacheControlResponsePolicy(t *testing.T) {
	secSetupEnv(t)

	cases := []struct {
		name        string
		value       string
		shouldStore bool
	}{
		{"private", "private", false},
		{"no-cache", "no-cache", false},
		{"public-no-store", "public, no-store", false},
		{"Private", "Private", false},
		{"private-set-cookie", `private="Set-Cookie"`, false},
		{"public-max-age", "public, max-age=60", true},
		{"no-store-match", "no-store-match", true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			hostCode := "sec-cc-" + tc.name
			uri := "/sec-cc-" + tc.name + ".html"
			dir := t.TempDir()
			site := secHostSafe(hostCode)
			cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: dir}

			hdr := http.Header{}
			hdr.Set("Content-Type", "text/plain")
			hdr.Set("Cache-Control", tc.value)
			StoreWebDataCache(secResponse("GET", uri, 200, "body", hdr), site, cfg, &innerbean.WebLog{})

			key := secCacheKey(uri)
			mem := loadFormMemory(hostCode, key)
			file := loadFormFile(hostCode, key, dir)
			files := secCacheFiles(t, dir)

			if tc.shouldStore {
				if mem == nil {
					t.Errorf("Cache-Control %q: memory cache empty, want stored", tc.value)
				}
				if file == nil {
					t.Errorf("Cache-Control %q: file cache empty, want stored", tc.value)
				}
				if len(files) == 0 {
					t.Errorf("Cache-Control %q: no cache file written, want one", tc.value)
				}
			} else {
				if mem != nil {
					t.Errorf("Cache-Control %q: stored in memory, want rejected", tc.value)
				}
				if file != nil {
					t.Errorf("Cache-Control %q: stored in file, want rejected", tc.value)
				}
				if len(files) != 0 {
					t.Errorf("Cache-Control %q: wrote cache files %v, want none", tc.value, files)
				}
			}
		})
	}

	t.Run("multiple-cache-control-headers", func(t *testing.T) {
		hostCode := "sec-cc-multi"
		uri := "/sec-cc-multi.html"
		dir := t.TempDir()
		site := secHostSafe(hostCode)
		cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: dir}

		hdr := http.Header{}
		hdr.Set("Content-Type", "text/plain")
		hdr.Add("Cache-Control", "public, max-age=60")
		hdr.Add("Cache-Control", "no-store")
		StoreWebDataCache(secResponse("GET", uri, 200, "body", hdr), site, cfg, &innerbean.WebLog{})

		key := secCacheKey(uri)
		if got := loadFormMemory(hostCode, key); got != nil {
			t.Errorf("multiple Cache-Control headers: stored in memory, want rejected")
		}
		if got := loadFormFile(hostCode, key, dir); got != nil {
			t.Errorf("multiple Cache-Control headers: stored in file, want rejected")
		}
		if files := secCacheFiles(t, dir); len(files) != 0 {
			t.Errorf("multiple Cache-Control headers: wrote cache files %v, want none", files)
		}
	})
}

func TestCacheNilHostSafeDoesNotPanic(t *testing.T) {
	secSetupEnv(t)

	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("LoadWebDataFormCache panicked with nil hostSafe: %v", r)
			}
		}()
		req := httptest.NewRequest("GET", "/sec-nil-host.html", nil)
		cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
		if got := LoadWebDataFormCache(httptest.NewRecorder(), req, nil, cfg, &innerbean.WebLog{}); got != nil {
			t.Errorf("LoadWebDataFormCache with nil hostSafe = status %d, want nil", got.StatusCode)
		}
	}()

	dir := t.TempDir()
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("StoreWebDataCache panicked with nil hostSafe: %v", r)
			}
		}()
		cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "all", CacheDir: dir}
		StoreWebDataCache(secResponse("GET", "/sec-nil-host-store.html", 200, "body", nil), nil, cfg, &innerbean.WebLog{})
		if files := secCacheFiles(t, dir); len(files) != 0 {
			t.Errorf("StoreWebDataCache with nil hostSafe wrote files %v, want none", files)
		}
	}()
}

func TestCheckCacheRuleConcurrentSharedHostSafe(t *testing.T) {
	const (
		goroutines = 16
		rounds     = 8
	)
	cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}

	for round := 0; round < rounds; round++ {
		site := &wafenginmodel.HostSafe{
			Host: model.Hosts{Code: fmt.Sprintf("sec-race-%d", round)},
			CacheRule: []model.CacheRule{
				{RuleName: "low", RuleType: 1, RuleContent: ".jpg", ParamType: 1, CacheTime: 1000, Priority: 10, RequestMethod: "GET"},
				{RuleName: "high", RuleType: 1, RuleContent: ".jpg", ParamType: 1, CacheTime: 3000, Priority: 30, RequestMethod: "GET"},
				{RuleName: "mid", RuleType: 1, RuleContent: ".jpg", ParamType: 1, CacheTime: 2000, Priority: 20, RequestMethod: "GET"},
			},
		}

		type result struct {
			timeout int
			err     error
		}
		start := make(chan struct{})
		results := make(chan result, goroutines)
		var wg sync.WaitGroup
		for i := 0; i < goroutines; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				req := httptest.NewRequest("GET", "http://example.com/sec-race.jpg", nil)
				timeout, err := checkCacheRule(site, cfg, req)
				results <- result{timeout: timeout, err: err}
			}()
		}
		close(start)
		wg.Wait()
		close(results)

		for r := range results {
			if r.err != nil {
				t.Errorf("round %d: checkCacheRule error: %v", round, r.err)
			} else if r.timeout != 3000 {
				t.Errorf("round %d: checkCacheRule timeout = %d, want 3000", round, r.timeout)
			}
		}

		want := []struct {
			name    string
			prio    int
			timeout int
		}{
			{"low", 10, 1000},
			{"high", 30, 3000},
			{"mid", 20, 2000},
		}
		if len(site.CacheRule) != len(want) {
			t.Fatalf("round %d: CacheRule length = %d, want %d", round, len(site.CacheRule), len(want))
		}
		for i, w := range want {
			got := site.CacheRule[i]
			if got.RuleName != w.name || got.Priority != w.prio || got.CacheTime != w.timeout {
				t.Errorf("round %d: CacheRule[%d] mutated to {%s %d %d}, want {%s %d %d}",
					round, i, got.RuleName, got.Priority, got.CacheTime, w.name, w.prio, w.timeout)
			}
		}
	}
}

func TestCheckCacheRuleTieBreakKeepsSliceOrder(t *testing.T) {
	cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}
	site := &wafenginmodel.HostSafe{
		Host: model.Hosts{Code: "sec-tie"},
		CacheRule: []model.CacheRule{
			{RuleName: "first", RuleType: 1, RuleContent: ".jpg", ParamType: 1, CacheTime: 1111, Priority: 10, RequestMethod: "GET"},
			{RuleName: "second", RuleType: 1, RuleContent: ".jpg", ParamType: 1, CacheTime: 2222, Priority: 10, RequestMethod: "GET"},
		},
	}

	req := httptest.NewRequest("GET", "http://example.com/sec-tie.jpg", nil)
	timeout, err := checkCacheRule(site, cfg, req)
	if err != nil {
		t.Fatalf("checkCacheRule error: %v", err)
	}
	if timeout != 1111 {
		t.Fatalf("tie-break timeout = %d, want 1111 (first matching rule in slice order)", timeout)
	}
	if len(site.CacheRule) != 2 || site.CacheRule[0].RuleName != "first" || site.CacheRule[1].RuleName != "second" {
		t.Fatalf("slice order changed: %+v", site.CacheRule)
	}
}

func TestCacheVersionedPostKeyRoundTrip(t *testing.T) {
	secSetupEnv(t)

	const (
		hostCode = "sec-post-roundtrip"
		uri      = "/sec-post-roundtrip.html"
		body     = "abc"
	)
	site := secHostSafe(hostCode)
	site.CacheRule[0].RequestMethod = "POST"
	cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}

	missLog := &innerbean.WebLog{SrcByteBody: []byte(body)}
	if got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("POST", uri, nil), site, cfg, missLog); got != nil {
		got.Body.Close()
		t.Fatalf("Load on empty cache returned status %d, want nil", got.StatusCode)
	}
	if missLog.BodyHash == "" {
		t.Fatal("Load did not populate weblog.BodyHash for POST body")
	}
	key := webCacheKeyVersion + utils.Md5String("post"+uri+missLog.BodyHash)

	StoreWebDataCache(secResponse("POST", uri, 200, "post-cached", nil), site, cfg, missLog)
	if loadFormMemory(hostCode, key) == nil {
		t.Fatalf("StoreWebDataCache did not write POST response under versioned key %q", key)
	}

	got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("POST", uri, nil), site, cfg,
		&innerbean.WebLog{SrcByteBody: []byte(body)})
	if got == nil {
		t.Fatal("Load with same POST body returned nil, want cached response")
	} else {
		got.Body.Close()
	}

	if got := LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest("POST", uri, nil), site, cfg,
		&innerbean.WebLog{SrcByteBody: []byte("xyz")}); got != nil {
		got.Body.Close()
		t.Fatalf("Load with different POST body returned status %d, want nil", got.StatusCode)
	}
}
