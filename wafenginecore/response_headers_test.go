package wafenginecore

import (
	"SamWaf/model"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestApplyDefaultXSSProtectionHeader(t *testing.T) {
	t.Run("default 1; mode=block sets header", func(t *testing.T) {
		h := http.Header{}
		applyDefaultXSSProtectionHeader(h, "1; mode=block")
		if got := h.Get("X-XSS-Protection"); got != "1; mode=block" {
			t.Fatalf("expected %q, got %q", "1; mode=block", got)
		}
	})

	t.Run("policy 0 sets 0", func(t *testing.T) {
		h := http.Header{}
		h.Set("X-XSS-Protection", "1; mode=block")
		applyDefaultXSSProtectionHeader(h, "0")
		if got := h.Get("X-XSS-Protection"); got != "0" {
			t.Fatalf("expected %q, got %q", "0", got)
		}
	})

	t.Run("policy off preserves absent and upstream header", func(t *testing.T) {
		hEmpty := http.Header{}
		applyDefaultXSSProtectionHeader(hEmpty, "off")
		if _, exists := hEmpty["X-Xss-Protection"]; exists {
			t.Fatalf("expected X-XSS-Protection absent when policy=off, got %v", hEmpty["X-Xss-Protection"])
		}

		hUpstream := http.Header{}
		hUpstream.Set("X-XSS-Protection", "0")
		applyDefaultXSSProtectionHeader(hUpstream, "off")
		if got := hUpstream.Get("X-XSS-Protection"); got != "0" {
			t.Fatalf("expected upstream value preserved %q, got %q", "0", got)
		}

		hEmptyPolicy := http.Header{}
		applyDefaultXSSProtectionHeader(hEmptyPolicy, "")
		if _, exists := hEmptyPolicy["X-Xss-Protection"]; exists {
			t.Fatalf("expected X-XSS-Protection absent when policy empty")
		}
	})
}

func TestCustomResponseHeadersSetAndDelete(t *testing.T) {
	waf := &WafEngine{}

	t.Run("delete removes default and upstream headers case-insensitively", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/index.html", nil)
		rules := []model.CustomResponseHeaderRule{
			{
				RuleName:  "global",
				MatchType: "global",
				MergeMode: "merge",
				Headers: []model.CustomHeaderItem{
					{HeaderName: "x-xss-protection", Action: "delete"},
					{HeaderName: "X-Powered-By", Action: "delete"},
					{HeaderName: "X-Client-IP", HeaderValue: "${client_ip}"}, // 兼容旧数据空 Action 默认 set
				},
			},
		}

		h := http.Header{}
		h.Set("X-Powered-By", "PHP/8.2")
		h.Set("X-Keep", "yes")
		applyDefaultXSSProtectionHeader(h, "1; mode=block")

		ops := waf.applyCustomResponseHeaders(rules, req, "1.2.3.4")
		applyCustomResponseHeaderOps(h, ops)

		if _, exists := h["X-Xss-Protection"]; exists {
			t.Fatalf("expected X-XSS-Protection deleted, still present: %v", h["X-Xss-Protection"])
		}
		if _, exists := h["X-Powered-By"]; exists {
			t.Fatalf("expected X-Powered-By deleted, still present: %v", h["X-Powered-By"])
		}
		if got := h.Get("X-Client-IP"); got != "1.2.3.4" {
			t.Fatalf("expected X-Client-IP=1.2.3.4, got %q", got)
		}
		if got := h.Get("X-Keep"); got != "yes" {
			t.Fatalf("expected X-Keep=yes, got %q", got)
		}
	})

	t.Run("merge mode lets location override global between set and delete", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/api/v1/users", nil)
		rules := []model.CustomResponseHeaderRule{
			{
				RuleName:  "global",
				MatchType: "global",
				Headers: []model.CustomHeaderItem{
					{HeaderName: "X-Frame-Options", HeaderValue: "DENY", Action: "set"},
					{HeaderName: "X-Legacy", Action: "delete"},
					{HeaderName: "X-Global-Only", HeaderValue: "1", Action: "set"},
				},
			},
			{
				RuleName:   "api",
				MatchType:  "prefix",
				MatchValue: "/api/",
				MergeMode:  "merge",
				Headers: []model.CustomHeaderItem{
					{HeaderName: "x-frame-options", Action: "delete"},
					{HeaderName: "x-legacy", HeaderValue: "restored", Action: "set"},
				},
			},
		}

		h := http.Header{}
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("X-Legacy", "old")

		ops := waf.applyCustomResponseHeaders(rules, req, "127.0.0.1")
		applyCustomResponseHeaderOps(h, ops)

		if _, exists := h["X-Frame-Options"]; exists {
			t.Fatalf("expected X-Frame-Options deleted by location rule, got %v", h["X-Frame-Options"])
		}
		if got := h.Get("X-Legacy"); got != "restored" {
			t.Fatalf("expected X-Legacy=restored, got %q", got)
		}
		if got := h.Get("X-Global-Only"); got != "1" {
			t.Fatalf("expected X-Global-Only=1, got %q", got)
		}
	})

	t.Run("override mode discards global ops", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/embed/page", nil)
		rules := []model.CustomResponseHeaderRule{
			{
				RuleName:  "global",
				MatchType: "global",
				Headers: []model.CustomHeaderItem{
					{HeaderName: "X-Global", HeaderValue: "yes", Action: "set"},
					{HeaderName: "X-Upstream", Action: "delete"},
				},
			},
			{
				RuleName:   "embed",
				MatchType:  "prefix",
				MatchValue: "/embed/",
				MergeMode:  "override",
				Headers: []model.CustomHeaderItem{
					{HeaderName: "X-Embed", HeaderValue: "ok", Action: "set"},
				},
			},
		}

		h := http.Header{}
		h.Set("X-Upstream", "keep-me")

		ops := waf.applyCustomResponseHeaders(rules, req, "127.0.0.1")
		applyCustomResponseHeaderOps(h, ops)

		if got := h.Get("X-Global"); got != "" {
			t.Fatalf("expected X-Global not applied in override mode, got %q", got)
		}
		if got := h.Get("X-Upstream"); got != "keep-me" {
			t.Fatalf("expected X-Upstream preserved in override mode, got %q", got)
		}
		if got := h.Get("X-Embed"); got != "ok" {
			t.Fatalf("expected X-Embed=ok, got %q", got)
		}
	})
}
