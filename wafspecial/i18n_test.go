package wafspecial

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestBuiltinRulesLocalizedI18n(t *testing.T) {
	_, _, zhViews := ListRuleViews(nil, false, "zh_CN")
	_, _, enViews := ListRuleViews(nil, false, "en_US")
	_, _, ruViews := ListRuleViews(nil, false, "ru_RU")
	_, _, frViews := ListRuleViews(nil, false, "fr_FR")

	if len(zhViews) == 0 {
		t.Fatal("builtin rules should not be empty")
	}
	if len(enViews) != len(zhViews) || len(ruViews) != len(zhViews) || len(frViews) != len(zhViews) {
		t.Fatalf("rule count mismatch across locales: zh=%d en=%d ru=%d fr=%d", len(zhViews), len(enViews), len(ruViews), len(frViews))
	}

	// 内置 7 条规则均已具备 en / ru 译文，且未知语言 fr 自动回退 en
	for i := range zhViews {
		if enViews[i].Name == "" || enViews[i].Name == zhViews[i].Name {
			t.Errorf("rule %s en_US name should differ from zh_CN: %q", zhViews[i].ID, enViews[i].Name)
		}
		if ruViews[i].Name == "" || ruViews[i].Name == zhViews[i].Name || ruViews[i].Name == enViews[i].Name {
			t.Errorf("rule %s ru_RU name should be Russian: %q", zhViews[i].ID, ruViews[i].Name)
		}
		if frViews[i].Name != enViews[i].Name {
			t.Errorf("rule %s fr_FR should fallback to en_US (%q), got %q", zhViews[i].ID, enViews[i].Name, frViews[i].Name)
		}
	}
}

func TestRuleSpecLegacyBackwardCompat(t *testing.T) {
	raw := `
id: SAMWAF-990001
short_name: 旧规则简称
name: 旧规则全名
summary: 旧规则摘要
detail: 旧规则详情
fp_tip: 旧规则误报提示
`
	var sp RuleSpec
	if err := yaml.Unmarshal([]byte(raw), &sp); err != nil {
		t.Fatalf("unmarshal legacy RuleSpec failed: %v", err)
	}
	// 无 i18n 字段时，任何语言都平滑回退到顶层中文
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		loc := sp.Localized(lang)
		if loc.Name != "旧规则全名" || loc.Summary != "旧规则摘要" {
			t.Fatalf("lang=%s unexpected fallback: %+v", lang, loc)
		}
	}
}
