package i18n

import "testing"

func TestPlaceholderLabel(t *testing.T) {
	cases := []struct {
		raw, en, ru string
	}{
		{"未知", "Unknown", "Неизвестно"},
		{"内网", "Local network", "Локальная сеть"},
		{"内网IP", "Local network", "Локальная сеть"},
		{"无效IP", "Invalid IP", "Некорректный IP"},
		{"查询失败", "Lookup failed", "Ошибка запроса"},
		{"未配置", "Not configured", "Не настроено"},
	}
	for _, tc := range cases {
		if got := PlaceholderLabel(langZH, tc.raw); got != tc.raw {
			t.Errorf("PlaceholderLabel(zh, %q) = %q, want raw", tc.raw, got)
		}
		if got := PlaceholderLabel(langEN, tc.raw); got != tc.en || hasHan(got) {
			t.Errorf("PlaceholderLabel(en, %q) = %q, want %q", tc.raw, got, tc.en)
		}
		if got := PlaceholderLabel(langRU, tc.raw); got != tc.ru || hasHan(got) {
			t.Errorf("PlaceholderLabel(ru, %q) = %q, want %q", tc.raw, got, tc.ru)
		}
	}
	for _, raw := range []string{"", "LAN", "unknown placeholder", "custom label"} {
		for _, lang := range []string{langZH, langEN, langRU} {
			if got := PlaceholderLabel(lang, raw); got != raw {
				t.Errorf("PlaceholderLabel(%q, %q) = %q, want raw", lang, raw, got)
			}
		}
	}
	// Неизвестная Han-строка возвращается как есть, не generic.
	const unknown = "未知的占位符"
	for _, lang := range []string{langEN, langRU} {
		if got := PlaceholderLabel(lang, unknown); got != unknown {
			t.Errorf("PlaceholderLabel(%q, unknown Han) = %q, want raw", lang, got)
		}
	}
}
