package utils

import "testing"

func TestNormalizeLang(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", LangZH},
		{"   ", LangZH},
		{"zh", LangZH},
		{"zh-CN", LangZH},
		{"zh_CN", LangZH},
		{"en", LangEN},
		{"en-US", LangEN},
		{"EN_us", LangEN},
		{"ru", LangRU},
		{"ru-RU", LangRU},
		{"ru_RU", LangRU},
		{"ru-RU,ru;q=0.9,en;q=0.8", LangRU},
		{"en-GB,en;q=0.9", LangEN},
		{"ja-JP", "ja_JP"},
		{"fr", "fr"},
		{"123_invalid", LangZH},
	}
	for _, tc := range cases {
		if got := NormalizeLang(tc.in); got != tc.want {
			t.Errorf("NormalizeLang(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestLangBaseAndResolve(t *testing.T) {
	if got := LangBase("ru-RU"); got != "ru" {
		t.Fatalf("LangBase(ru-RU) = %q, want ru", got)
	}
	if got := LangBase("en_US"); got != "en" {
		t.Fatalf("LangBase(en_US) = %q, want en", got)
	}
	if got := LangBase(""); got != "zh" {
		t.Fatalf("LangBase('') = %q, want zh", got)
	}
	if got := ResolveLang("", "ru_RU", "en_US"); got != LangRU {
		t.Fatalf("ResolveLang = %q, want %q", got, LangRU)
	}
	if got := ResolveLang("en", "ru_RU"); got != LangEN {
		t.Fatalf("ResolveLang = %q, want %q", got, LangEN)
	}
	if got := ResolveLang("", " "); got != LangZH {
		t.Fatalf("ResolveLang empty = %q, want %q", got, LangZH)
	}
}
