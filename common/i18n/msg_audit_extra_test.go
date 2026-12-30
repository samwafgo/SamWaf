package i18n

import "testing"

func TestAuditExtraMessagesTranslate(t *testing.T) {
	for key := range auditExtraMessages {
		if got := Message(langZH, key); got != key {
			t.Errorf("zh %q = %q, want raw", key, got)
		}
		for _, lang := range []string{langEN, langRU} {
			got := Message(lang, key)
			if got == "" || hasHan(got) || got == key || got == genericMessage(lang) {
				t.Errorf("%s %q = %q (want translated, non-Han, non-generic)", lang, key, got)
			}
		}
	}
}
