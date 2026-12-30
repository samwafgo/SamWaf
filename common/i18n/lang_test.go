package i18n

import "testing"

func TestNormalizeLang(t *testing.T) {
	cases := map[string]string{
		"":                        langZH,
		"   ":                     langZH,
		"zh":                      langZH,
		"zh-CN":                   langZH,
		"zh_CN":                   langZH,
		"zh-Hans-CN":              langZH,
		"en":                      langEN,
		"en-US":                   langEN,
		"en_US":                   langEN,
		"ru":                      langRU,
		"ru-RU":                   langRU,
		"ru_RU":                   langRU,
		"en-US,en;q=0.9,ru;q=0.8": langEN,
		"ru-RU, ru;q=0.9":         langRU,
		"zh-CN;q=0.8, en;q=0.5":   langZH,
		"de-DE":                   langZH,
		"de_DE":                   langZH,
		"fr":                      langZH,
		"ja_JP":                   langZH,
		"xx":                      langZH,
		"zh-PH":                   langZH,
		"zh_CN-something":         langZH,
		"zh_CN-x":                 langZH,
		"en-US,en;q=0.9":          langEN,
		"unknown":                 langZH,
	}
	for raw, want := range cases {
		got := NormalizeLang(raw)
		if got != want {
			t.Errorf("NormalizeLang(%q) = %q, want %q", raw, got, want)
		}
		if got != langZH && got != langEN && got != langRU {
			t.Errorf("NormalizeLang(%q) returned unsupported language %q", raw, got)
		}
	}
}

func TestNormalizeLangOr(t *testing.T) {
	if got := NormalizeLangOr("", "en"); got != langEN {
		t.Errorf("empty raw with en fallback = %q, want %q", got, langEN)
	}
	if got := NormalizeLangOr("de-DE", "ru_RU"); got != langRU {
		t.Errorf("unknown raw with ru fallback = %q, want %q", got, langRU)
	}
	if got := NormalizeLangOr("de-DE", "fr-FR"); got != langZH {
		t.Errorf("unknown raw and unknown fallback = %q, want %q", got, langZH)
	}
	if got := NormalizeLangOr("ru-RU", "en"); got != langRU {
		t.Errorf("known raw overrides fallback = %q, want %q", got, langRU)
	}
}

func TestLangFromHeaders(t *testing.T) {
	cases := []struct {
		header, query, want string
	}{
		{"ru-RU", "en-US", langRU},
		{"", "en-US", langEN},
		{"  ", "ru", langRU},
		{"", "", langZH},
		{"zh-CN", "", langZH},
		{"", "de-DE", langZH},
	}
	for _, tc := range cases {
		if got := LangFromHeaders(tc.header, tc.query); got != tc.want {
			t.Errorf("LangFromHeaders(%q, %q) = %q, want %q", tc.header, tc.query, got, tc.want)
		}
	}
}
