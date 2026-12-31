package i18n

import "testing"

func TestNormalizeLang(t *testing.T) {
	cases := map[string]string{
		"":               "zh_CN",
		"zh":             "zh_CN",
		"zh-CN":          "zh_CN",
		"en":             "en_US",
		" en-us ":        "en_US",
		"ru-RU,ru;q=0.9": "ru_RU",
		"ja_JP":          "zh_CN",
		"de":             "zh_CN",
	}
	for in, want := range cases {
		if got := NormalizeLang(in); got != want {
			t.Fatalf("NormalizeLang(%q) = %q, want %q", in, got, want)
		}
	}
	if got := NormalizeLangOr("xx", "ru_RU"); got != "ru_RU" {
		t.Fatalf("NormalizeLangOr fallback = %q", got)
	}
}
