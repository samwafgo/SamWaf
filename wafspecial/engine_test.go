package wafspecial

import (
	"regexp"
	"strings"
	"testing"
)

// TestSpecialRuleIDsUniqueAndValid 强守护单测：确保内置规则编号永久唯一、格式规范、号段匹配且 CVE 格式合法。
func TestSpecialRuleIDsUniqueAndValid(t *testing.T) {
	reID := regexp.MustCompile(`^SAMWAF-(\d{2})\d{4}$`)
	reCVE := regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

	if len(basePack.Rules) == 0 {
		t.Fatal("builtin.yaml rules should not be empty")
	}
	seen := make(map[string]bool, len(basePack.Rules))
	for _, r := range basePack.Rules {
		m := reID.FindStringSubmatch(r.ID)
		if m == nil {
			t.Errorf("invalid rule id format: %q (expected ^SAMWAF-\\d{6}$)", r.ID)
			continue
		}
		if seen[r.ID] {
			t.Errorf("duplicate rule id detected: %q", r.ID)
		}
		seen[r.ID] = true
		if m[1] != r.Category {
			t.Errorf("rule %s prefix segment %s != category %s", r.ID, m[1], r.Category)
		}
		for _, cve := range r.CVEs {
			if !reCVE.MatchString(cve) {
				t.Errorf("rule %s has invalid CVE format: %q", r.ID, cve)
			}
		}
		if !IsValidAction(r.DefaultAction, false) {
			t.Errorf("rule %s has invalid default_action: %q", r.ID, r.DefaultAction)
		}
	}
}

func TestEvalRequestSpecialRules(t *testing.T) {
	SetGlobalPolicy(nil, UpgradePolicyRecommended)

	t.Run("SAMWAF-100001 Fastjson Body block", func(t *testing.T) {
		res := EvalRequest(RequestInput{
			Method:      "POST",
			BodyDecoded: `{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://127.0.0.1:1/j","autoCommit":true}`,
		}, nil)
		if !res.Hit || res.Action != ActionBlock || res.RuleID != "SAMWAF-100001" {
			t.Fatalf("expected SAMWAF-100001 block, got %+v", res)
		}
		if !strings.HasPrefix(res.LogLabel, "专项防护:SAMWAF-100001") {
			t.Fatalf("unexpected log label: %q", res.LogLabel)
		}
	})

	t.Run("SAMWAF-100001 benign @type without gadget passes", func(t *testing.T) {
		res := EvalRequest(RequestInput{
			Method:      "POST",
			BodyDecoded: `{"@type":"Article","title":"hello world"}`,
		}, nil)
		if res.Hit {
			t.Fatalf("expected benign @type to pass, got %+v", res)
		}
	})

	t.Run("SAMWAF-100002 JNDI obfuscated block", func(t *testing.T) {
		res := EvalRequest(RequestInput{
			Method:    "GET",
			RawHeader: "User-Agent: ${${lower:j}ndi:ldap://127.0.0.1:1/a}",
		}, nil)
		if !res.Hit || res.Action != ActionBlock || res.RuleID != "SAMWAF-100002" {
			t.Fatalf("expected SAMWAF-100002 block, got %+v", res)
		}
	})

	t.Run("SAMWAF-100003 SpEL default observe", func(t *testing.T) {
		res := EvalRequest(RequestInput{
			Method: "GET",
			RawURL: `/api/test?expr=T(java.lang.Runtime).getRuntime()`,
		}, nil)
		if !res.Hit || res.Action != ActionObserve || res.RuleID != "SAMWAF-100003" {
			t.Fatalf("expected SAMWAF-100003 observe, got %+v", res)
		}
		if !strings.Contains(res.LogLabel, "(观察)") {
			t.Fatalf("expected observe suffix in label, got %q", res.LogLabel)
		}
	})

	t.Run("SAMWAF-100004 PHP Upload Progress multipart block", func(t *testing.T) {
		res := EvalRequest(RequestInput{
			Method: "POST",
			GetHeader: func(name string) string {
				if strings.EqualFold(name, "Content-Type") {
					return "multipart/form-data; boundary=----abc"
				}
				return ""
			},
			IsMultipart:     true,
			MultipartFields: "PHP_SESSION_UPLOAD_PROGRESS=probe",
		}, nil)
		if !res.Hit || res.Action != ActionBlock || res.RuleID != "SAMWAF-100004" {
			t.Fatalf("expected SAMWAF-100004 block, got %+v", res)
		}
	})

	t.Run("SAMWAF-200001 NemesIIS dot-space & U+2028 block", func(t *testing.T) {
		cases := []string{
			"/abc/.. /v.aspx",
			"/abc/.../v.aspx",
			"/(X(A))/abc\u2028End Sub/v.aspx",
			"/Windows/WinSxS/amd64_test/default.aspx",
		}
		for _, p := range cases {
			res := EvalRequest(RequestInput{Method: "GET", URLPathDecoded: p}, nil)
			if !res.Hit || res.Action != ActionBlock || res.RuleID != "SAMWAF-200001" {
				t.Errorf("expected SAMWAF-200001 block for %q, got %+v", p, res)
			}
		}
	})

	t.Run("SAMWAF-200001 benign paths pass", func(t *testing.T) {
		benign := []string{
			"/assets/theme/../css/app.css",
			"/compare/v1.0...v2.0",
			"/blog/hello...",
			"/articles/\u201c测试\u201d",
		}
		for _, p := range benign {
			res := EvalRequest(RequestInput{Method: "GET", URLPathDecoded: p}, nil)
			if res.Hit {
				t.Errorf("expected benign path %q to pass, got %+v", p, res)
			}
		}
	})

	t.Run("Site override takes precedence over global", func(t *testing.T) {
		ov := map[string]string{"SAMWAF-100001": ActionOff}
		res := EvalRequest(RequestInput{
			Method:      "POST",
			BodyDecoded: `{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://127.0.0.1:1/j"}`,
		}, ov)
		if res.Hit {
			t.Fatalf("expected site override off to skip rule, got %+v", res)
		}
	})
}

func TestEvalResponseSpecialRules(t *testing.T) {
	SetGlobalPolicy(nil, UpgradePolicyRecommended)
	body := []byte(`{"code":90000,"message":"autoType is not support. com.sun.rowset.JdbcRowSetImpl","success":false}`)

	t.Run("Default observe logs without masking", func(t *testing.T) {
		res := EvalResponse(ResponseInput{ContentType: "application/json", Body: body}, nil)
		if !res.Hit || res.Action != ActionObserve || res.RuleID != "SAMWAF-300001" {
			t.Fatalf("expected SAMWAF-300001 observe, got %+v", res)
		}
		if len(res.MaskedBody) != 0 {
			t.Fatalf("observe should not mask body")
		}
	})

	t.Run("Site override block performs JSON safe mask", func(t *testing.T) {
		ov := map[string]string{"SAMWAF-300001": ActionBlock}
		res := EvalResponse(ResponseInput{ContentType: "application/json", Body: body}, ov)
		if !res.Hit || res.Action != ActionBlock || len(res.MaskedBody) == 0 {
			t.Fatalf("expected SAMWAF-300001 block with masked body, got %+v", res)
		}
		if strings.Contains(string(res.MaskedBody), "JdbcRowSetImpl") {
			t.Fatalf("masked body still leaks class name: %s", string(res.MaskedBody))
		}
	})

	t.Run("Large or binary response skipped", func(t *testing.T) {
		ov := map[string]string{"SAMWAF-300001": ActionBlock}
		if res := EvalResponse(ResponseInput{ContentType: "image/png", Body: body}, ov); res.Hit {
			t.Fatalf("binary response should be skipped")
		}
		big := make([]byte, MaxResponseInspectBytes+10)
		copy(big, body)
		if res := EvalResponse(ResponseInput{ContentType: "application/json", Body: big}, ov); res.Hit {
			t.Fatalf("oversized response should be skipped")
		}
	})
}
