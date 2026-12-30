package i18n

import (
	"slices"
	"testing"
)

func TestRuleLabelBotFakeName(t *testing.T) {
	cases := []struct {
		zh string
		en string
		ru string
	}{
		{"伪装Google爬虫", "Fake Googlebot", "Поддельный Googlebot"},
		{"伪装Bing爬虫", "Fake Bingbot", "Поддельный Bingbot"},
		{"伪装百度爬虫", "Fake Baiduspider", "Поддельный Baiduspider"},
		{"伪装搜狗爬虫", "Fake Sogou spider", "Поддельный робот Sogou"},
		{"伪装360爬虫", "Fake 360 spider", "Поддельный робот 360"},
		{"伪装神马搜索爬虫", "Fake Shenma spider", "Поддельный робот Shenma"},
		{"伪装字节跳动爬虫", "Fake ByteDance spider", "Поддельный робот ByteDance"},
		{"伪装Apple爬虫", "Fake Applebot", "Поддельный Applebot"},
	}
	for _, tc := range cases {
		if got := RuleLabel(langRU, tc.zh); got != tc.ru {
			t.Fatalf("ru RuleLabel(%q) = %q, want %q", tc.zh, got, tc.ru)
		}
		if got := RuleLabel(langEN, tc.zh); got != tc.en {
			t.Fatalf("en RuleLabel(%q) = %q, want %q", tc.zh, got, tc.en)
		}
		assertNoHanLabel(t, "ru "+tc.zh, RuleLabel(langRU, tc.zh))
		assertNoHanLabel(t, "en "+tc.zh, RuleLabel(langEN, tc.zh))
		if got := RuleLabel(langZH, tc.zh); got != tc.zh {
			t.Fatalf("zh RuleLabel(%q) = %q, want source", tc.zh, got)
		}
		// empty lang defaults to zh_CN (no X-Lang header)
		if got := RuleLabel("", tc.zh); got != tc.zh {
			t.Fatalf("empty-lang RuleLabel(%q) = %q, want source", tc.zh, got)
		}
		for _, loc := range []string{tc.en, tc.ru} {
			if !slices.Contains(RuleFilterValues(loc), tc.zh) {
				t.Fatalf("RuleFilterValues(%q) = %v, want raw %q", loc, RuleFilterValues(loc), tc.zh)
			}
		}
		if got := GuestLabel(langRU, tc.zh); got != tc.ru {
			t.Fatalf("ru GuestLabel(%q) = %q, want %q", tc.zh, got, tc.ru)
		}
		if got := GuestLabel(langEN, tc.zh); got != tc.en {
			t.Fatalf("en GuestLabel(%q) = %q, want %q", tc.zh, got, tc.en)
		}
		if got := GuestLabel(langZH, tc.zh); got != tc.zh {
			t.Fatalf("zh GuestLabel(%q) = %q, want source", tc.zh, got)
		}
	}
}
