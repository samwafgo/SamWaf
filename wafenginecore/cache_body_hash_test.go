package wafenginecore

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"SamWaf/cache"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"SamWaf/wafenginecore/wafwebcache"
)

func gzipCacheBodyTestPayload(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func cacheBodyResponse(req *http.Request, body string) *http.Response {
	return &http.Response{
		Status:        "200 OK",
		StatusCode:    http.StatusOK,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

// TestCacheBodyHashUsesFullDecompressedBody 两个 gzip 请求体超过 1 MiB 且前 1 MiB 相同、
// 尾部不同，缓存键必须区分完整解压后的正文，不能按检测前缀截断哈希。
func TestCacheBodyHashUsesFullDecompressedBody(t *testing.T) {
	oldCache := global.GCACHE_WAFCACHE
	global.GCACHE_WAFCACHE = cache.InitWafCache()
	t.Cleanup(func() { global.GCACHE_WAFCACHE = oldCache })

	const uri = "/cache-body-hash-full.bin"
	shared := bytes.Repeat([]byte("A"), detectBodyReadLimit)
	payloadA := append(append([]byte{}, shared...), bytes.Repeat([]byte("a"), 200<<10)...)
	payloadB := append(append([]byte{}, shared...), bytes.Repeat([]byte("b"), 200<<10)...)
	gzA := gzipCacheBodyTestPayload(t, payloadA)
	gzB := gzipCacheBodyTestPayload(t, payloadB)

	waf := &WafEngine{}
	reqA := httptest.NewRequest(http.MethodPost, "http://example.com"+uri, bytes.NewReader(gzA))
	reqA.Header.Set("Content-Encoding", "gzip")
	bodyA := waf.readRequestBodyForDetect(reqA, true)
	if len(bodyA) != len(payloadA) {
		t.Fatalf("cacheEnabled gzip body A length = %d, want full %d (must not truncate at %d)", len(bodyA), len(payloadA), detectBodyReadLimit)
	}
	if !bytes.Equal(bodyA, payloadA) {
		t.Fatalf("cacheEnabled gzip body A differs from full decompressed payload")
	}

	reqB := httptest.NewRequest(http.MethodPost, "http://example.com"+uri, bytes.NewReader(gzB))
	reqB.Header.Set("Content-Encoding", "gzip")
	bodyB := waf.readRequestBodyForDetect(reqB, true)
	if len(bodyB) != len(payloadB) {
		t.Fatalf("cacheEnabled gzip body B length = %d, want full %d", len(bodyB), len(payloadB))
	}
	if !bytes.Equal(bodyB, payloadB) {
		t.Fatalf("cacheEnabled gzip body B differs from full decompressed payload")
	}
	if bytes.Equal(bodyA, bodyB) {
		t.Fatalf("test payloads must differ after the shared %d-byte prefix", detectBodyReadLimit)
	}

	site := &wafenginmodel.HostSafe{
		Host: model.Hosts{Code: "cache-body-hash-full"},
		CacheRule: []model.CacheRule{{
			RuleName:      "post-bin",
			RuleType:      1,
			RuleContent:   ".bin",
			ParamType:     1,
			CacheTime:     3600,
			Priority:      10,
			RequestMethod: "POST",
		}},
	}
	cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}

	loadReqA := httptest.NewRequest(http.MethodPost, uri, nil)
	weblogA := &innerbean.WebLog{SrcByteBody: bodyA}
	if got := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), loadReqA, site, cfg, weblogA); got != nil {
		got.Body.Close()
		t.Fatalf("initial Load for body A returned status %d, want nil", got.StatusCode)
	}
	storeReqA := httptest.NewRequest(http.MethodPost, uri, nil)
	wafwebcache.StoreWebDataCache(cacheBodyResponse(storeReqA, "response-A"), site, cfg, weblogA)

	gotA := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, uri, nil), site, cfg,
		&innerbean.WebLog{SrcByteBody: bodyA})
	if gotA == nil {
		t.Fatal("Load for body A returned nil, want cached response-A")
	} else {
		body, _ := io.ReadAll(gotA.Body)
		gotA.Body.Close()
		if string(body) != "response-A" {
			t.Fatalf("cached body for A = %q, want response-A", string(body))
		}
	}

	gotB := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, uri, nil), site, cfg,
		&innerbean.WebLog{SrcByteBody: bodyB})
	if gotB != nil {
		body, _ := io.ReadAll(gotB.Body)
		gotB.Body.Close()
		t.Fatalf("Load for body B got HIT status %d body %q, want nil (keys must differ after first %d bytes)", gotB.StatusCode, string(body), detectBodyReadLimit)
	}
}

func TestCacheBodyIncompleteDisablesCache(t *testing.T) {
	oldCache := global.GCACHE_WAFCACHE
	global.GCACHE_WAFCACHE = cache.InitWafCache()
	t.Cleanup(func() { global.GCACHE_WAFCACHE = oldCache })

	const uri = "/cache-body-incomplete.bin"
	waf := &WafEngine{}
	validReq := httptest.NewRequest(http.MethodPost, "http://example.com"+uri, strings.NewReader("partial-body"))
	body, complete, err := waf.readRequestBodyForDetectState(validReq, true)
	if err != nil || !complete {
		t.Fatalf("valid body read: complete=%v err=%v, want complete and nil error", complete, err)
	}

	// A decompression failure falls back to the detection prefix and must not be treated as a cache key body.
	badReq := httptest.NewRequest(http.MethodPost, "http://example.com"+uri, strings.NewReader("not-a-gzip-stream"))
	badReq.Header.Set("Content-Encoding", "gzip")
	_, badComplete, badErr := waf.readRequestBodyForDetectState(badReq, true)
	if badErr != nil {
		t.Fatalf("invalid gzip fallback returned read error: %v", badErr)
	}
	if badComplete {
		t.Fatal("invalid gzip fallback marked cache body complete, want incomplete")
	}

	site := &wafenginmodel.HostSafe{
		Host: model.Hosts{Code: "cache-body-incomplete"},
		CacheRule: []model.CacheRule{{
			RuleName:      "post-bin",
			RuleType:      1,
			RuleContent:   ".bin",
			ParamType:     1,
			CacheTime:     3600,
			Priority:      10,
			RequestMethod: "POST",
		}},
	}
	cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}

	weblogNormal := &innerbean.WebLog{SrcByteBody: body}
	if got := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, uri, nil), site, cfg, weblogNormal); got != nil {
		got.Body.Close()
		t.Fatalf("initial Load returned status %d, want nil", got.StatusCode)
	}
	wafwebcache.StoreWebDataCache(cacheBodyResponse(httptest.NewRequest(http.MethodPost, uri, nil), "normal-cached"), site, cfg, weblogNormal)

	incomplete := &innerbean.WebLog{SrcByteBody: body, CacheBodyIncomplete: true}
	if got := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, uri, nil), site, cfg, incomplete); got != nil {
		got.Body.Close()
		t.Fatalf("Load with CacheBodyIncomplete returned status %d, want nil", got.StatusCode)
	}
	wafwebcache.StoreWebDataCache(cacheBodyResponse(httptest.NewRequest(http.MethodPost, uri, nil), "incomplete-write"), site, cfg, incomplete)

	got := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, uri, nil), site, cfg,
		&innerbean.WebLog{SrcByteBody: body})
	if got == nil {
		t.Fatal("Load after incomplete-body attempt returned nil, want original normal-cached response")
	}
	defer got.Body.Close()
	gotBody, _ := io.ReadAll(got.Body)
	if string(gotBody) != "normal-cached" {
		t.Fatalf("cached body after incomplete-body attempt = %q, want normal-cached", string(gotBody))
	}
}

func TestCacheStoreUsesBodyHashAfterSrcByteBodyCleared(t *testing.T) {
	oldCache := global.GCACHE_WAFCACHE
	global.GCACHE_WAFCACHE = cache.InitWafCache()
	t.Cleanup(func() { global.GCACHE_WAFCACHE = oldCache })

	const uri = "/cache-body-cleared.bin"
	site := &wafenginmodel.HostSafe{
		Host: model.Hosts{Code: "cache-body-cleared"},
		CacheRule: []model.CacheRule{{
			RuleName:      "post-bin",
			RuleType:      1,
			RuleContent:   ".bin",
			ParamType:     1,
			CacheTime:     3600,
			Priority:      10,
			RequestMethod: "POST",
		}},
	}
	cfg := model.CacheConfig{IsEnableCache: 1, CacheLocation: "memory"}

	weblog := &innerbean.WebLog{SrcByteBody: []byte("body-A")}
	if got := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, uri, nil), site, cfg, weblog); got != nil {
		got.Body.Close()
		t.Fatalf("initial Load returned status %d, want nil", got.StatusCode)
	}
	if weblog.BodyHash == "" {
		t.Fatal("Load did not populate weblog.BodyHash")
	}
	// Simulate ServeHTTP clearing SrcByteBody when GCONFIG_RECORD_ALL_SRC_BYTE_INFO == 0 before Store.
	weblog.SrcByteBody = nil

	wafwebcache.StoreWebDataCache(cacheBodyResponse(httptest.NewRequest(http.MethodPost, uri, nil), "cached-A"), site, cfg, weblog)

	got := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, uri, nil), site, cfg,
		&innerbean.WebLog{SrcByteBody: []byte("body-A")})
	if got == nil {
		t.Fatal("Load after Store with cleared SrcByteBody returned nil, want cached-A under same key")
	}
	gotBody, _ := io.ReadAll(got.Body)
	got.Body.Close()
	if string(gotBody) != "cached-A" {
		t.Fatalf("cached body = %q, want cached-A", string(gotBody))
	}

	if empty := wafwebcache.LoadWebDataFormCache(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, uri, nil), site, cfg, &innerbean.WebLog{}); empty != nil {
		body, _ := io.ReadAll(empty.Body)
		empty.Body.Close()
		t.Fatalf("empty-body Load got HIT status %d body %q, want nil (must not collide with non-empty body)", empty.StatusCode, string(body))
	}
}

func TestReadRequestBodyCompleteSemantics(t *testing.T) {
	waf := &WafEngine{}

	prefixReq := httptest.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader("small"))
	if _, complete, err := waf.readRequestBodyForDetectState(prefixReq, false); err != nil || !complete {
		t.Fatalf("small body cacheEnabled=false: complete=%v err=%v, want true/nil", complete, err)
	}

	largeReq := httptest.NewRequest(http.MethodPost, "http://example.com/", bytes.NewReader(bytes.Repeat([]byte("L"), detectBodyReadLimit+1)))
	if _, complete, err := waf.readRequestBodyForDetectState(largeReq, false); err != nil || complete {
		t.Fatalf("large body cacheEnabled=false: complete=%v err=%v, want false/nil", complete, err)
	}

	exactReq := httptest.NewRequest(http.MethodPost, "http://example.com/", bytes.NewReader(bytes.Repeat([]byte("E"), detectBodyReadLimit)))
	if _, complete, err := waf.readRequestBodyForDetectState(exactReq, false); err != nil || complete {
		t.Fatalf("exactly %d body cacheEnabled=false: complete=%v err=%v, want false/nil (ReadPrefix has no EOF evidence)", detectBodyReadLimit, complete, err)
	}

	largeGzipReq := httptest.NewRequest(http.MethodPost, "http://example.com/", bytes.NewReader(gzipCacheBodyTestPayload(t, bytes.Repeat([]byte("G"), detectBodyReadLimit+1))))
	largeGzipReq.Header.Set("Content-Encoding", "gzip")
	if _, complete, err := waf.readRequestBodyForDetectState(largeGzipReq, false); err != nil || complete {
		t.Fatalf("truncated decompressed body cacheEnabled=false: complete=%v err=%v, want false/nil", complete, err)
	}
}
