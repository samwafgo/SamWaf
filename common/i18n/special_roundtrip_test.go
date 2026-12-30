package i18n_test

import (
	"SamWaf/common/i18n"
	"SamWaf/wafspecial"
	"strings"
	"testing"
	"unicode"
)

func hasHanRT(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Han, r) })
}

// TestSpecialLogLabelRoundTrip: хранимый в журнале формат спецправил совпадает с upstream,
// а на выдаче переводится без Han и находится фильтром (round-trip) на всех языках.
func TestSpecialLogLabelRoundTrip(t *testing.T) {
	_, _, views := wafspecial.ListRuleViews(nil, false)
	if len(views) == 0 {
		t.Fatal("ListRuleViews returned no builtin rules (builtin.yaml not loaded?)")
	}
	checked := 0
	for _, v := range views {
		for _, tc := range []struct{ action, phase string }{
			{wafspecial.ActionBlock, wafspecial.PhaseRequest},
			{wafspecial.ActionObserve, wafspecial.PhaseRequest},
			{wafspecial.ActionBlock, wafspecial.PhaseResponse},
		} {
			raw := wafspecial.FormatLogLabel(v.ID, v.ShortName, tc.action, tc.phase)
			if got := i18n.RuleLabel("zh_CN", raw); got != raw {
				t.Errorf("zh RuleLabel changed stored label: %q -> %q", raw, got)
			}
			for _, lang := range []string{"en_US", "ru_RU"} {
				label := i18n.RuleLabel(lang, raw)
				if hasHanRT(label) || label == raw {
					t.Errorf("%s RuleLabel(%q) = %q (Han or unchanged)", lang, raw, label)
				}
				vals := i18n.RuleFilterValues(label)
				found := false
				for _, cand := range vals {
					if cand == raw || strings.TrimSuffix(cand, ",") == raw {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("%s filter roundtrip failed: label %q -> vals %v missing stored %q", lang, label, vals, raw)
				}
			}
			checked++
		}
	}
	t.Logf("checked %d stored special-rule labels across all languages", checked)
}
