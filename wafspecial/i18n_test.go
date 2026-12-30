package wafspecial

import (
	"strings"
	"testing"
	"unicode"

	"gopkg.in/yaml.v3"
)

func containsHanText(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

type ruleLocalizedFields struct {
	shortName    string
	name         string
	categoryName string
	phaseLabel   string
	summary      string
	detail       string
	fpTip        string
}

func fieldsFromRuleView(v RuleView) ruleLocalizedFields {
	return ruleLocalizedFields{
		shortName:    v.ShortName,
		name:         v.Name,
		categoryName: v.CategoryName,
		phaseLabel:   v.PhaseLabel,
		summary:      v.Summary,
		detail:       v.Detail,
		fpTip:        v.FPTip,
	}
}

func fieldsFromRuleTextI18n(t RuleTextI18n) ruleLocalizedFields {
	return ruleLocalizedFields{
		shortName:    t.ShortName,
		name:         t.Name,
		categoryName: t.CategoryName,
		phaseLabel:   t.PhaseLabel,
		summary:      t.Summary,
		detail:       t.Detail,
		fpTip:        t.FPTip,
	}
}

func fieldsFromRuleSpec(sp RuleSpec) ruleLocalizedFields {
	return ruleLocalizedFields{
		shortName:    sp.ShortName,
		name:         sp.Name,
		categoryName: sp.CategoryName,
		phaseLabel:   sp.PhaseLabel,
		summary:      sp.Summary,
		detail:       sp.Detail,
		fpTip:        sp.FPTip,
	}
}

func (f ruleLocalizedFields) entries() map[string]string {
	return map[string]string{
		"short_name":    f.shortName,
		"name":          f.name,
		"category_name": f.categoryName,
		"phase_label":   f.phaseLabel,
		"summary":       f.summary,
		"detail":        f.detail,
		"fp_tip":        f.fpTip,
	}
}

func TestBuiltinRulesLocalizedI18n(t *testing.T) {
	_, _, zhViews := ListRuleViews(nil, false, "zh_CN")
	_, _, enViews := ListRuleViews(nil, false, "en_US")
	_, _, ruViews := ListRuleViews(nil, false, "ru_RU")
	_, _, frViews := ListRuleViews(nil, false, "fr_FR")

	if len(zhViews) != len(basePack.Rules) {
		t.Fatalf("builtin rule count mismatch: views=%d pack=%d", len(zhViews), len(basePack.Rules))
	}
	if len(enViews) != len(zhViews) || len(ruViews) != len(zhViews) || len(frViews) != len(zhViews) {
		t.Fatalf("rule count mismatch across locales: zh=%d en=%d ru=%d fr=%d", len(zhViews), len(enViews), len(ruViews), len(frViews))
	}

	// 内置 7 条规则全部 7 个展示字段均已具备 en / ru 译文，zh 与顶层默认一致，未知语言 fr 自动回退 en
	for i := range zhViews {
		spec := basePack.Rules[i]
		zhF := fieldsFromRuleView(zhViews[i]).entries()
		specF := fieldsFromRuleSpec(spec).entries()
		enF := fieldsFromRuleView(enViews[i]).entries()
		ruF := fieldsFromRuleView(ruViews[i]).entries()
		for field, want := range specF {
			if want == "" {
				t.Errorf("rule %s top-level %s is empty", spec.ID, field)
			}
			if got := zhF[field]; got != want {
				t.Errorf("rule %s zh_CN %s = %q, want top-level %q", spec.ID, field, got, want)
			}
			en := enF[field]
			ru := ruF[field]
			if en == "" {
				t.Errorf("rule %s en_US %s is empty", spec.ID, field)
			} else {
				if containsHanText(en) {
					t.Errorf("rule %s en_US %s contains Han: %q", spec.ID, field, en)
				}
				if strings.Contains(en, "{'@") {
					t.Errorf("rule %s en_US %s contains template artifact: %q", spec.ID, field, en)
				}
				if containsHanText(want) && en == want {
					t.Errorf("rule %s en_US %s is untranslated Chinese copy: %q", spec.ID, field, en)
				}
			}
			if ru == "" {
				t.Errorf("rule %s ru_RU %s is empty", spec.ID, field)
			} else {
				if containsHanText(ru) {
					t.Errorf("rule %s ru_RU %s contains Han: %q", spec.ID, field, ru)
				}
				if strings.Contains(ru, "{'@") {
					t.Errorf("rule %s ru_RU %s contains template artifact: %q", spec.ID, field, ru)
				}
				if containsHanText(want) && ru == want {
					t.Errorf("rule %s ru_RU %s is untranslated Chinese copy: %q", spec.ID, field, ru)
				}
				if field != "phase_label" && ru == en {
					t.Errorf("rule %s ru_RU %s copies English label: %q", spec.ID, field, ru)
				}
			}
		}
		if frViews[i].Name != enViews[i].Name || frViews[i].Summary != enViews[i].Summary {
			t.Errorf("rule %s fr_FR should fallback to en_US (%q/%q), got %q/%q",
				spec.ID, enViews[i].Name, enViews[i].Summary, frViews[i].Name, frViews[i].Summary)
		}
	}
}

func TestBuiltinYAMLParseAndNoTemplateArtifacts(t *testing.T) {
	var pack RulePack
	if err := yaml.Unmarshal(builtinYAML, &pack); err != nil {
		t.Fatalf("builtin.yaml parse failed: %v", err)
	}
	if len(pack.Rules) < 7 {
		t.Fatalf("expected 7 builtin rules, got %d", len(pack.Rules))
	}
	if _, _, err := loadRulePack(builtinYAML); err != nil {
		t.Fatalf("loadRulePack failed: %v", err)
	}
	check := func(where, val string) {
		if strings.Contains(val, "{'@'}") || strings.Contains(val, "{'@") {
			t.Errorf("%s contains template artifact: %q", where, val)
		}
	}
	for _, r := range pack.Rules {
		for field, val := range fieldsFromRuleSpec(r).entries() {
			check(r.ID+"."+field, val)
		}
		for lang, block := range r.I18n {
			for field, val := range fieldsFromRuleTextI18n(block).entries() {
				check(r.ID+".i18n."+lang+"."+field, val)
			}
		}
		for _, lang := range []string{"en", "ru"} {
			if _, ok := r.I18n[lang]; !ok {
				t.Errorf("rule %s missing i18n.%s block", r.ID, lang)
			}
		}
	}
	if strings.Contains(string(builtinYAML), "{'@") {
		t.Errorf("builtin.yaml still contains template artifact {'@}")
	}
}

func TestListRuleViewsLocalizedFlag(t *testing.T) {
	cases := []struct {
		lang string
		want bool
	}{
		{"zh_CN", false},
		{"zh", false},
		{"", false},
		{"en_US", true},
		{"en", true},
		{"ru_RU", true},
		{"ru", true},
		{"fr_FR", true},
	}
	for _, tc := range cases {
		_, _, views := ListRuleViews(nil, false, tc.lang)
		if len(views) == 0 {
			t.Fatalf("lang=%q: no rule views", tc.lang)
		}
		for _, v := range views {
			if v.Localized != tc.want {
				t.Errorf("lang=%q rule %s: localized=%v, want %v", tc.lang, v.ID, v.Localized, tc.want)
			}
		}
	}
	_, _, noLangViews := ListRuleViews(nil, false)
	for _, v := range noLangViews {
		if v.Localized {
			t.Errorf("no lang argument rule %s: localized=true, want false", v.ID)
		}
	}
}

func TestRuleSpecLocalizedFallbackWithoutChineseLeak(t *testing.T) {
	sp := RuleSpec{
		ShortName: "中文简称",
		Name:      "中文名称",
		Summary:   "中文摘要",
		Detail:    "中文详情",
		I18n: map[string]RuleTextI18n{
			"en": {ShortName: "EN short", Name: "EN name", Summary: "EN summary"},
			"ru": {Name: "Русское имя"},
		},
	}
	for _, lang := range []string{"en_US", "ru_RU", "fr_FR"} {
		loc := sp.Localized(lang)
		for field, val := range fieldsFromRuleTextI18n(loc).entries() {
			if containsHanText(val) {
				t.Errorf("lang=%s field=%s leaked Chinese: %q", lang, field, val)
			}
		}
	}
	ru := sp.Localized("ru_RU")
	if ru.Name != "Русское имя" {
		t.Errorf("ru name = %q, want Russian translation", ru.Name)
	}
	if ru.ShortName != "EN short" || ru.Summary != "EN summary" {
		t.Errorf("ru should fall back to en for missing fields, got %+v", ru)
	}
	if ru.Detail != "" {
		t.Errorf("missing i18n field must stay empty instead of Chinese fallback, got %q", ru.Detail)
	}
	en := sp.Localized("en_US")
	if en.ShortName != "EN short" || en.Name != "EN name" || en.Summary != "EN summary" {
		t.Errorf("en localization mismatch: %+v", en)
	}
	if en.Detail != "" {
		t.Errorf("en missing field must stay empty, got %q", en.Detail)
	}
}

func TestFormatLogLabelPreservesUpstreamFormat(t *testing.T) {
	cases := []struct {
		name      string
		ruleID    string
		shortName string
		action    string
		phase     string
		want      string
	}{
		{"request block", "SAMWAF-100001", "Fastjson反序列化", ActionBlock, PhaseRequest, "专项防护:SAMWAF-100001 Fastjson反序列化"},
		{"request observe", "SAMWAF-100003", "SpEL/OGNL表达式注入", ActionObserve, PhaseRequest, "专项防护:SAMWAF-100003 SpEL/OGNL表达式注入(观察)"},
		{"response observe", "SAMWAF-300001", "响应报错泄露", ActionObserve, PhaseResponse, "专项防护:SAMWAF-300001 响应报错泄露(观察)"},
		{"response block mask", "SAMWAF-300001", "响应报错泄露", ActionBlock, PhaseResponse, "专项防护:SAMWAF-300001 响应报错泄露(脱敏)"},
		{"response block with request phase", "SAMWAF-300002", "敏感凭证响应泄露", ActionBlock, PhaseRequest, "专项防护:SAMWAF-300002 敏感凭证响应泄露"},
	}
	for _, tc := range cases {
		got := FormatLogLabel(tc.ruleID, tc.shortName, tc.action, tc.phase)
		if got != tc.want {
			t.Errorf("%s: FormatLogLabel = %q, want %q", tc.name, got, tc.want)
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
