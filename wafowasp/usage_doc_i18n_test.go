package wafowasp

import (
	"strings"
	"testing"
	"unicode"
)

func testContainsHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestUsageDocForLang(t *testing.T) {
	zh := UsageDocMarkdown()
	if zh != usageDocMD {
		t.Fatalf("UsageDocMarkdown must return the original Chinese document")
	}
	for _, lang := range []string{"zh", "zh_CN", "zh-CN", "ZH_cn", " zh_CN ", "", "fr_FR", "de_DE"} {
		if got := UsageDocForLang(lang); got != zh {
			t.Errorf("UsageDocForLang(%q) must return original Chinese document byte-for-byte", lang)
		}
	}
	if testContainsHan(zh) == false {
		t.Errorf("original document should stay Chinese")
	}

	needles := []string{
		"override_registry.json",
		"data/owasp/coreruleset/rules/*.conf",
		"samwaf_base.json",
		"00-samwaf-base.conf",
		"10-disabled-rules.conf",
		"20-custom-rules.conf",
		"rule_engine",
		"DetectionOnly",
		"SecRuleRemoveById",
		"data/owasp/lock.txt",
		"tx.anomaly_score",
		"rule 901160",
		"942xxx",
		"941xxx",
		"SecRequestBodyLimit",
	}
	headingCount := strings.Count(zh, "\n## ")

	en := ""
	for _, lang := range []string{"en", "en_US", "EN-us"} {
		got := UsageDocForLang(lang)
		if got == "" || got == zh {
			t.Fatalf("UsageDocForLang(%q) must return English translation", lang)
		}
		if testContainsHan(got) {
			t.Errorf("UsageDocForLang(%q) contains Han", lang)
		}
		if !strings.HasPrefix(got, "# OWASP Rule Management Guide") || !strings.Contains(got, "\n## 1. How It Works\n") {
			t.Errorf("UsageDocForLang(%q) lost English headings", lang)
		}
		if got := strings.Count(got, "\n## "); got != headingCount {
			t.Errorf("English document has %d sections, want %d", got, headingCount)
		}
		for _, needle := range needles {
			if !strings.Contains(got, needle) {
				t.Errorf("English document missing identifier %q", needle)
			}
		}
		en = got
	}

	ru := ""
	for _, lang := range []string{"ru", "ru_RU", "RU-ru"} {
		got := UsageDocForLang(lang)
		if got == "" || got == zh {
			t.Fatalf("UsageDocForLang(%q) must return Russian translation", lang)
		}
		if testContainsHan(got) {
			t.Errorf("UsageDocForLang(%q) contains Han", lang)
		}
		if !strings.HasPrefix(got, "# Руководство по онлайн-управлению правилами OWASP") || !strings.Contains(got, "\n## 1. Как это работает\n") {
			t.Errorf("UsageDocForLang(%q) lost Russian headings", lang)
		}
		if got := strings.Count(got, "\n## "); got != headingCount {
			t.Errorf("Russian document has %d sections, want %d", got, headingCount)
		}
		for _, needle := range needles {
			if !strings.Contains(got, needle) {
				t.Errorf("Russian document missing identifier %q", needle)
			}
		}
		ru = got
	}
	if en == ru {
		t.Errorf("English and Russian documents must differ")
	}
}

func TestAuditActionLabelForLang(t *testing.T) {
	actions := []AuditAction{
		AuditDisabled, AuditEnabled, AuditModified, AuditReset,
		AuditTuning, AuditCustomSaved, AuditCustomToggled, AuditCustomDeleted,
	}
	for _, action := range actions {
		zh := AuditActionLabelForLang("zh_CN", action)
		en := AuditActionLabelForLang("en_US", action)
		ru := AuditActionLabelForLang("ru_RU", action)
		if zh == "" || zh == string(action) || !testContainsHan(zh) {
			t.Errorf("zh label for %s = %q, want Chinese label", action, zh)
		}
		if en == "" || en == string(action) || testContainsHan(en) {
			t.Errorf("en label for %s = %q", action, en)
		}
		if ru == "" || ru == string(action) || testContainsHan(ru) {
			t.Errorf("ru label for %s = %q", action, ru)
		}
		if en == ru {
			t.Errorf("en and ru labels for %s must differ: %q", action, en)
		}
	}
	if got := AuditActionLabelForLang("en_US", AuditAction("unknown_action")); got != "unknown_action" {
		t.Errorf("unknown action label = %q, want raw code", got)
	}
	if got := AuditActionLabelForLang("fr_FR", AuditDisabled); got != AuditActionLabelForLang("zh_CN", AuditDisabled) {
		t.Errorf("unknown language should fallback to zh label, got %q", got)
	}
}

func TestLocalizeAuditNote(t *testing.T) {
	notes := []string{
		"SecRuleRemoveById 写入 10-disabled-rules.conf",
		"从 10-disabled-rules.conf 移除 SecRuleRemoveById",
		"用户改写内容写入 20-custom-rules.conf",
		"还原为上游版本，移除所有 override 记录",
		"保存用户自定义扩展规则并热重载",
		"启用用户自定义扩展文件并热重载",
		"停用用户自定义扩展文件并热重载",
		"删除用户自定义扩展文件并热重载",
	}
	for _, note := range notes {
		for _, lang := range []string{"zh", "zh_CN", "", "fr_FR"} {
			if got := LocalizeAuditNote(lang, note); got != note {
				t.Errorf("LocalizeAuditNote(%q) must keep original note, got %q", lang, got)
			}
		}
		en := LocalizeAuditNote("en_US", note)
		ru := LocalizeAuditNote("ru_RU", note)
		if en == "" || en == note || testContainsHan(en) {
			t.Errorf("en note for %q = %q", note, en)
		}
		if ru == "" || ru == note || testContainsHan(ru) {
			t.Errorf("ru note for %q = %q", note, ru)
		}
		if en == ru {
			t.Errorf("en and ru notes must differ for %q: %q", note, en)
		}
	}

	ascii := "blocking_pl=1 detection_pl=2 inbound_threshold=7 engine=DetectionOnly"
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		if got := LocalizeAuditNote(lang, ascii); got != ascii {
			t.Errorf("technical ASCII note should stay unchanged for %s, got %q", lang, got)
		}
	}
	if got := LocalizeAuditNote("en_US", ""); got != "" {
		t.Errorf("empty note = %q", got)
	}
	unknown := "旧版未知中文备注"
	if got := LocalizeAuditNote("zh_CN", unknown); got != unknown {
		t.Errorf("zh unknown note = %q", got)
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		got := LocalizeAuditNote(lang, unknown)
		if got == "" || testContainsHan(got) || got == unknown {
			t.Errorf("fallback note for %s = %q, want non-Han generic fallback", lang, got)
		}
	}
}
