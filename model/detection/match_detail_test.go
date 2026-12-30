package detection

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNewMatchDetail_EligibleAndMasking(t *testing.T) {
	// 1. 典型表单字段 SQLi 1c 命中：允许一键字段加白
	m := NewMatchDetail("SQLI", "form", "Goods[specification]", "value", "libinjection", "1c", "4.5*0.066---1斤", false)
	if !m.AllowFieldEligible {
		t.Fatalf("期望 AllowFieldEligible=true，实际 false: %+v", m)
	}
	if m.Sample != "4.5*0.066---1斤" {
		t.Fatalf("期望原样保留正常中文片段，实际 %q", m.Sample)
	}

	// 2. 密码/令牌等敏感字段：sample 脱敏为 [MASKED]，但仍允许按字段加白
	mp := NewMatchDetail("SQLI", "form", "user_password", "value", "libinjection", "1c", "1234--secret", false)
	if mp.Sample != MaskedSampleValue {
		t.Fatalf("期望敏感字段脱敏为 %q，实际 %q", MaskedSampleValue, mp.Sample)
	}
	if !mp.AllowFieldEligible {
		t.Fatalf("敏感字段仍应允许按字段加白，实际 false")
	}

	// 3. 协议歧义：Fail-Closed 禁止加白
	ma := NewMatchDetail("SQLI", "form", "Goods[specification]", "value", "libinjection", "1c", "4.5*0.066---1斤", true)
	if ma.AllowFieldEligible {
		t.Fatalf("歧义请求禁止一键字段加白")
	}

	// 4. 键名注入 / 整串 / 请求头 / 内部合成键：均禁止加白
	ineligibleCases := []*MatchDetail{
		NewMatchDetail("SQLI", "form", "bad_key", "key", "libinjection", "1c", "1--", false),
		NewMatchDetail("SQLI", "body", "", "raw", "libinjection", "1c", "1--", false),
		NewMatchDetail("SQLI", "header", "X-Api", "value", "libinjection", "1c", "1--", false),
		NewMatchDetail("SQLI", "form", "\x00_multipart_meta", "value", "libinjection", "1c", "1--", false),
		NewMatchDetail("OWASP", "form", "foo", "value", "coraza", "942100", "1--", false),
	}
	for i, tc := range ineligibleCases {
		if tc.AllowFieldEligible {
			t.Fatalf("case %d 期望 AllowFieldEligible=false，实际 true: %+v", i, tc)
		}
	}
}

func TestMatchDetail_MarshalJSONCompact_Budget(t *testing.T) {
	longUTF8 := strings.Repeat("鸡蛋规格4.5*0.066---1斤", 60)
	m := NewMatchDetail("SQLI", "form", "Goods[specification]", "value", "libinjection", "1c", longUTF8, false)
	raw := m.MarshalJSONCompact()
	if len(raw) == 0 || len(raw) > MaxMatchDetailBytes {
		t.Fatalf("期望 JSON 字节数在 (0, %d]，实际 %d: %s", MaxMatchDetailBytes, len(raw), raw)
	}
	var parsed MatchDetail
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("序列化结果必须为合法 JSON: %v", err)
	}
	if parsed.Module != "SQLI" || parsed.Field != "Goods[specification]" || parsed.Fingerprint != "1c" || !parsed.AllowFieldEligible {
		t.Fatalf("收缩后核心字段不得丢失: %+v", parsed)
	}
}

func TestIsSensitiveFieldName_RFC9421Metadata(t *testing.T) {
	for _, pub := range []string{"Signature-Agent", "signature-input"} {
		if IsSensitiveFieldName(pub) {
			t.Fatalf("RFC 9421 公开元数据头 %q 不应判定为敏感字段", pub)
		}
	}
	for _, sec := range []string{"Signature", "X-Signature", "sign", "user_token"} {
		if !IsSensitiveFieldName(sec) {
			t.Fatalf("签名/凭据字段 %q 仍应判定为敏感字段", sec)
		}
	}
}
