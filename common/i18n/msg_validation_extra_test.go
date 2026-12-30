package i18n

import (
	"strings"
	"testing"
	"unicode"
)

func sampleValidationRaw(key string) (string, string) {
	raw := key
	expected := ""
	switch {
	case strings.Contains(key, "%q"):
		raw = strings.ReplaceAll(key, "%q", `"sample_table"`)
		expected = `"sample_table"`
	case strings.Contains(key, "%w"):
		raw = strings.ReplaceAll(key, "%w", "database is locked")
		expected = "database is locked"
	case strings.Contains(key, "%v"):
		raw = strings.ReplaceAll(key, "%v", "12.5")
		expected = "12.5"
	case strings.Contains(key, "%s"):
		raw = strings.ReplaceAll(key, "%s", "example.com")
		expected = "example.com"
	}
	return raw, expected
}

func containsHanValidation(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestValidationExtraMessagesAllKeys(t *testing.T) {
	if len(validationExtraMessages) < 70 {
		t.Fatalf("expected at least 70 validation extra keys, got %d", len(validationExtraMessages))
	}
	for key, tr := range validationExtraMessages {
		if strings.TrimSpace(tr.En) == "" || strings.TrimSpace(tr.Ru) == "" {
			t.Errorf("key %q empty translation: En=%q Ru=%q", key, tr.En, tr.Ru)
			continue
		}
		if containsHanValidation(tr.En) || containsHanValidation(tr.Ru) {
			t.Errorf("key %q translation contains Han: En=%q Ru=%q", key, tr.En, tr.Ru)
		}
		for _, bad := range []string{"Operation failed", "Не удалось выполнить операцию"} {
			if strings.Contains(tr.En, bad) || strings.Contains(tr.Ru, bad) {
				t.Errorf("key %q translation contains generic phrase %q", key, bad)
			}
		}

		raw, expected := sampleValidationRaw(key)
		if got := Message("zh_CN", raw); got != raw {
			t.Errorf("key %q zh_CN changed: %q != %q", key, got, raw)
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := Message(lang, raw)
			if got == "" || got == raw && strings.ContainsFunc(raw, func(r rune) bool { return unicode.Is(unicode.Han, r) }) {
				t.Errorf("key %q lang %s not translated: %q", key, lang, got)
				continue
			}
			if containsHanValidation(got) {
				t.Errorf("key %q lang %s result has Han: %q", key, lang, got)
			}
			if got == genericEn || got == genericRu || strings.Contains(got, "Operation failed") || strings.Contains(got, "Не удалось выполнить операцию") {
				t.Errorf("key %q lang %s fell to generic: %q", key, lang, got)
			}
			if expected != "" && !strings.Contains(got, expected) {
				t.Errorf("key %q lang %s lost parameter %q: %q", key, lang, expected, got)
			}
		}
	}
}

func TestValidationExtraHostAddErrorNoGeneric(t *testing.T) {
	raw := "后端域名必须以 http:// 或 https:// 开头，例如 http://xxxx.com 或 http://[240e::1]"
	en := Message("en_US", raw)
	if en != "Backend host must start with http:// or https://, e.g. http://xxxx.com or http://[240e::1]" {
		t.Fatalf("unexpected en: %q", en)
	}
	ru := Message("ru_RU", raw)
	if strings.Contains(ru, "http://") == false || containsHanValidation(ru) || ru == genericRu {
		t.Fatalf("unexpected ru: %q", ru)
	}
	if Message("zh_CN", raw) != raw {
		t.Fatalf("zh changed: %q", Message("zh_CN", raw))
	}
}

func TestValidationExtraHostPortErrorKeepsHost(t *testing.T) {
	raw := "后端域名不能包含端口号，请将端口填写到「后端端口」中，例如 http://example.org"
	en := Message("en_US", raw)
	if !strings.Contains(en, "http://example.org") || containsHanValidation(en) {
		t.Fatalf("en host port error bad: %q", en)
	}
	ru := Message("ru_RU", raw)
	if !strings.Contains(ru, "http://example.org") || containsHanValidation(ru) {
		t.Fatalf("ru host port error bad: %q", ru)
	}
}

func TestValidationExtraRetentionDiskErrorFormatting(t *testing.T) {
	raw := "可用磁盘空间不足，无法安全执行 VACUUM：需要至少 24.7 MB，当前仅剩 3.2 MB"
	en := Message("en_US", raw)
	if !strings.Contains(en, "24.7 MB") || !strings.Contains(en, "3.2 MB") || containsHanValidation(en) {
		t.Fatalf("en disk error lost numbers: %q", en)
	}
	ru := Message("ru_RU", raw)
	if !strings.Contains(ru, "24.7 MB") || !strings.Contains(ru, "3.2 MB") || containsHanValidation(ru) {
		t.Fatalf("ru disk error lost numbers: %q", ru)
	}
}
