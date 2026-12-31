package wafenginecore

import (
	"SamWaf/global"
	"SamWaf/innerbean"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func buildBenchJSONBody(targetBytes int) string {
	var b strings.Builder
	b.Grow(targetBytes + 512)
	b.WriteString(`{"requestId":"550e8400-e29b-41d4-a716-446655440000","tenant":"acme-corp","items":[`)
	idx := 0
	for b.Len() < targetBytes {
		if idx > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"id":%d,"userId":"usr-%06d","type":"order-detail","format":"json","category":"electronics","status":"confirmed","createdAt":"2026-12-31T10:20:30+08:00","region":"cn-east-1","description":"Standard internet order model #%d with \"verified\" sync & delivery details, total 128.50 USD","tags":["normal","retail","priority-2"],"meta":{"source":"web-portal","version":"v2.14.0","notes":"Customer requested morning delivery; no special action needed."}}`, idx+1, idx+1000, idx+1)
		idx++
	}
	b.WriteString(`]}`)
	return b.String()
}

func BenchmarkCheckRce_JSON(b *testing.B) {
	oldMode := global.GCONFIG_BODY_DETECT_MODE
	global.GCONFIG_BODY_DETECT_MODE = "observe"
	b.Cleanup(func() { global.GCONFIG_BODY_DETECT_MODE = oldMode })

	waf := &WafEngine{}
	sizes := []struct {
		name string
		size int
	}{
		{"1KB", 1 << 10},
		{"10KB", 10 << 10},
		{"100KB", 100 << 10},
		{"600KB", 600 << 10},
	}

	for _, tc := range sizes {
		body := buildBenchJSONBody(tc.size)
		req := httptest.NewRequest(http.MethodPost, "http://xxxx.com/api/v1/orders/batch", nil)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cookie", "session_id=abc123def456; theme=dark; lang=zh-CN")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")

		// 预先执行一次 body 分类，使 Benchmark 聚焦在 CheckRce 自身耗时（与真实管线一致：classifyWebLogBody 在引擎前置阶段只跑一次）
		baseWL := innerbean.WebLog{
			REQ_UUID:    "bench-rce",
			URL:         "/api/v1/orders/batch",
			COOKIES:     "session_id=abc123def456; theme=dark; lang=zh-CN",
			BODY:        body,
			SrcByteBody: []byte(body),
		}
		fv := url.Values{}
		ensureWebLogBodyClassified(req, &baseWL, &fv)

		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(body)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				wl := baseWL
				res := waf.CheckRce(req, &wl, fv, nil, nil)
				if res.IsBlock {
					b.Fatalf("正常 JSON 被误拦: %s", res.Title)
				}
			}
		})
	}
}

func TestCheckRce_DedupPreservesDecodedDetection(t *testing.T) {
	oldMode := global.GCONFIG_BODY_DETECT_MODE
	global.GCONFIG_BODY_DETECT_MODE = "block"
	t.Cleanup(func() { global.GCONFIG_BODY_DETECT_MODE = oldMode })

	waf := &WafEngine{}

	t.Run("EncodedBodyDecodedStillBlocked", func(t *testing.T) {
		// 原始 BODY 经 URL 编码后不含明文 ";whoami"，解码后的 BodyDecoded 才含 ";whoami"
		body := `data=%3Bwhoami`
		req := httptest.NewRequest(http.MethodPost, "http://xxxx.com/api/raw", strings.NewReader(body))
		req.Header.Set("Content-Type", "text/plain")
		wl := &innerbean.WebLog{
			REQ_UUID:    "test-dedup-body",
			URL:         "/api/raw",
			BODY:        body,
			SrcByteBody: []byte(body),
		}
		res := waf.CheckRce(req, wl, url.Values{}, nil, nil)
		if !res.IsBlock {
			t.Fatal("解码后才显形的 Body RCE 必须被拦截，不能被去重误跳过")
		}
	})

	t.Run("EncodedCookieDecodedStillBlocked", func(t *testing.T) {
		cookie := `sid=%3Bwhoami`
		req := httptest.NewRequest(http.MethodGet, "http://xxxx.com/api/ping", nil)
		req.Header.Set("Cookie", cookie)
		wl := &innerbean.WebLog{
			REQ_UUID: "test-dedup-cookie",
			URL:      "/api/ping",
			COOKIES:  cookie,
		}
		res := waf.CheckRce(req, wl, url.Values{}, nil, nil)
		if !res.IsBlock {
			t.Fatal("解码后才显形的 Cookie RCE 必须被拦截，不能被去重误跳过")
		}
	})
}
