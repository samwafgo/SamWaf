package api

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/utils"
	"strings"
	"testing"
)

func TestValidateBackendUnavailablePage(t *testing.T) {
	oldCode := global.GWAF_GLOBAL_HOST_CODE
	global.GWAF_GLOBAL_HOST_CODE = "global-website-uuid"
	t.Cleanup(func() { global.GWAF_GLOBAL_HOST_CODE = oldCode })
	for _, tc := range []struct {
		name, host, code, attack, content, headers string
		valid                                      bool
	}{
		{"default", "global-website-uuid", "503", "", "", "[]", true},
		{"template", "global-website-uuid", "503", "", `<p>[[.SAMWAF_HOST]] [[.SAMWAF_STATUS_CODE]]</p>`, `[{"name":"Retry-After","value":"30"}]`, true},
		{"site", "site", "503", "", "", "[]", false},
		{"status", "global-website-uuid", "200", "", "", "[]", false},
		{"attack", "global-website-uuid", "503", "cc_attack", "", "[]", false},
		{"large", "global-website-uuid", "503", "", strings.Repeat("a", utils.BackendUnavailablePageMaxBytes+1), "[]", false},
		{"unknown field", "global-website-uuid", "503", "", `[[.UNKNOWN]]`, "[]", false},
		{"function", "global-website-uuid", "503", "", `[[printf "%s" .SAMWAF_HOST]]`, "[]", false},
		{"transport header", "global-website-uuid", "503", "", "", `[{"name":"Content-Length","value":"1"}]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateBlockingPage(model.BlockingPageTypeBackendUnavailable, "test page", tc.host, tc.code, tc.attack, tc.content, tc.headers)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, err=%v", tc.valid, err)
			}
		})
	}
}

func TestValidateUnmatchedHostPage(t *testing.T) {
	oldCode := global.GWAF_GLOBAL_HOST_CODE
	global.GWAF_GLOBAL_HOST_CODE = "global-website-uuid"
	t.Cleanup(func() { global.GWAF_GLOBAL_HOST_CODE = oldCode })
	cases := []struct {
		name, host, code, attack, content, headers string
		valid                                      bool
	}{
		{"default", "global-website-uuid", "403", "", "", "[]", true},
		{"template", "global-website-uuid", "403", "", `<p>[[.SAMWAF_HOST]]</p>`, `[{"name":"Content-Type","value":"text/html; charset=utf-8"}]`, true},
		{"site", "site", "403", "", "", "[]", false},
		{"status", "global-website-uuid", "500", "", "", "[]", false},
		{"attack", "global-website-uuid", "403", "cc_attack", "", "[]", false},
		{"large", "global-website-uuid", "403", "", strings.Repeat("a", 256*1024+1), "[]", false},
		{"syntax", "global-website-uuid", "403", "", `[[if]]`, "[]", false},
		{"context", "global-website-uuid", "403", "", `<a href="[[if .SAMWAF_HOST]]">broken</a>`, "[]", false},
		{"headers", "global-website-uuid", "403", "", "", "wrong", false},
		{"length", "global-website-uuid", "403", "", "", `[{"name":"content-length","value":"1"}]`, false},
		{"header name", "global-website-uuid", "403", "", "", `[{"name":"bad header","value":"1"}]`, false},
		{"header value", "global-website-uuid", "403", "", "", `[{"name":"X-Test","value":"a\r\nb"}]`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateUnmatchedHostPage(tc.host, tc.code, tc.attack, tc.content, tc.headers)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, err=%v", tc.valid, err)
			}
		})
	}
}

func TestNormalizeContentPriority(t *testing.T) {
	cases := []struct {
		name, in, blockingType, attackType, code, want string
	}{
		{"unmatched always samwaf", "waf_only", model.BlockingPageTypeUnmatchedHost, "", "403", model.BlockingPageContentPrioritySamwaf},
		{"backend unavailable always samwaf", "backend", model.BlockingPageTypeBackendUnavailable, "", "503", model.BlockingPageContentPrioritySamwaf},
		{"attack specific forces waf_only from samwaf", "samwaf", model.BlockingPageTypeOther, "cc_attack", "403", model.BlockingPageContentPriorityWafOnly},
		{"attack specific forces waf_only from backend", "backend", model.BlockingPageTypeOther, "sql_injection", "429", model.BlockingPageContentPriorityWafOnly},
		{"generic 403 empty defaults to waf_only", "", model.BlockingPageTypeOther, "", "403", model.BlockingPageContentPriorityWafOnly},
		{"generic 500 empty defaults to backend", "", model.BlockingPageTypeOther, "", "500", model.BlockingPageContentPriorityBackend},
		{"generic 403 explicit waf_only", "waf_only", model.BlockingPageTypeOther, "", "403", model.BlockingPageContentPriorityWafOnly},
		{"generic 403 explicit backend", "backend", model.BlockingPageTypeOther, "", "403", model.BlockingPageContentPriorityBackend},
		{"generic 403 explicit samwaf", "samwaf", model.BlockingPageTypeOther, "", "403", model.BlockingPageContentPrioritySamwaf},
		{"invalid value on 403 falls back to waf_only", "invalid", model.BlockingPageTypeOther, "", "403", model.BlockingPageContentPriorityWafOnly},
		{"invalid value on 404 falls back to backend", "invalid", model.BlockingPageTypeOther, "", "404", model.BlockingPageContentPriorityBackend},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeContentPriority(tc.in, tc.blockingType, tc.attackType, tc.code)
			if got != tc.want {
				t.Fatalf("normalizeContentPriority(%q,%q,%q,%q) = %q, want %q",
					tc.in, tc.blockingType, tc.attackType, tc.code, got, tc.want)
			}
		})
	}
}
