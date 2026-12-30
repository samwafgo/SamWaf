package i18n

import (
	"bufio"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode"
)

var formatVerbRe = regexp.MustCompile(`%[a-z]`)

func formatVerbs(s string) []string {
	verbs := formatVerbRe.FindAllString(s, -1)
	sort.Strings(verbs)
	return verbs
}

func TestMessageCoverageAllZhMessages(t *testing.T) {
	f, err := os.Open("testdata/msg_unique_zh.txt")
	if err != nil {
		t.Fatalf("open testdata: %v", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNo := 0
	checked := 0
	for scanner.Scan() {
		lineNo++
		raw := scanner.Text()
		if strings.TrimSpace(raw) == "" {
			continue
		}
		checked++

		if got := Message(langZH, raw); got != raw {
			t.Errorf("line %d: Message(zh_CN, %q) = %q, want raw", lineNo, raw, got)
		}

		rawIsTemplate := len(formatVerbs(raw)) > 0
		for _, lang := range []string{langEN, langRU} {
			got := Message(lang, raw)
			if got == "" {
				t.Errorf("line %d: Message(%s, %q) is empty", lineNo, lang, raw)
				continue
			}
			if got == raw {
				t.Errorf("line %d: Message(%s, %q) returned raw Chinese", lineNo, lang, raw)
			}
			if hasHan(got) {
				t.Errorf("line %d: Message(%s, %q) contains Han: %q", lineNo, lang, raw, got)
			}
			if got == genericMessage(lang) {
				if tr, ok := msgCatalog[raw]; !ok || pickTranslation(lang, tr) == "" {
					t.Errorf("line %d: Message(%s, %q) fell back to generic %q (no translation in catalog)", lineNo, lang, raw, got)
				}
			}
			if rawIsTemplate {
				// Для сырых %-шаблонов достаточно non-empty/no-Han/!=generic:
				// точный ключ возвращает переведённый шаблон. Подстановка и
				// сохранение аргументов проверяются на реальных отформатированных
				// сообщениях в TestMessageFormatTemplatesAllCatalogVerbs/TestMessageSuffixPrefixRealExamples.
				continue
			}
			wantVerbs := formatVerbs(raw)
			gotVerbs := formatVerbs(got)
			if strings.Join(wantVerbs, ",") != strings.Join(gotVerbs, ",") {
				t.Errorf("line %d: Message(%s, %q) format verbs changed: got %v, want %v (result %q)", lineNo, lang, raw, gotVerbs, wantVerbs, got)
			}

			if strings.HasSuffix(raw, ":") || strings.HasSuffix(raw, "：") || strings.HasSuffix(raw, " ") {
				probe := raw + "SQLSTATE 42P01: boom"
				out := Message(lang, probe)
				if hasHan(out) {
					t.Errorf("line %d: prefix Message(%s, %q) contains Han: %q", lineNo, lang, probe, out)
				}
				if !strings.Contains(out, "SQLSTATE 42P01") {
					t.Errorf("line %d: prefix Message(%s, %q) lost detail: %q", lineNo, lang, probe, out)
				}
				if out == genericMessage(lang) {
					t.Errorf("line %d: prefix Message(%s, %q) fell back to generic", lineNo, lang, probe)
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan testdata: %v", err)
	}
	if checked == 0 {
		t.Fatal("testdata contained no messages")
	}
}

func TestMsgCatalogMatchesTestdataAndQuality(t *testing.T) {
	f, err := os.Open("testdata/msg_unique_zh.txt")
	if err != nil {
		t.Fatalf("open testdata: %v", err)
	}
	defer f.Close()

	expected := map[string]struct{}{}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		raw := scanner.Text()
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if _, dup := expected[raw]; dup {
			t.Errorf("duplicate testdata key %q", raw)
		}
		expected[raw] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan testdata: %v", err)
	}
	if len(expected) != 590 {
		t.Errorf("testdata keys = %d, expected 590", len(expected))
	}
	// Дополнительный каталог валидации/retention/ip-lookup регистрируется в
	// msgCatalog из msg_validation_extra.go и обязан быть переведён так же.
	for key := range validationExtraMessages {
		expected[key] = struct{}{}
	}
	// Аудиторские динамические фразы (msg_audit_extra.go) тоже часть каталога.
	for key := range auditExtraMessages {
		expected[key] = struct{}{}
	}
	if len(msgCatalog) != len(expected) {
		t.Errorf("msgCatalog size = %d, testdata keys = %d", len(msgCatalog), len(expected))
	}
	for key := range expected {
		if _, ok := msgCatalog[key]; !ok {
			t.Errorf("msgCatalog missing key %q", key)
		}
	}
	for key := range msgCatalog {
		if _, ok := expected[key]; !ok {
			t.Errorf("msgCatalog has unexpected key %q", key)
		}
	}

	uniqueEn := map[string]struct{}{}
	uniqueRu := map[string]struct{}{}
	cyrillicRu := 0
	for key, tr := range msgCatalog {
		if tr.En == "" {
			t.Errorf("msgCatalog[%q]: empty En", key)
		}
		if tr.Ru == "" {
			t.Errorf("msgCatalog[%q]: empty Ru", key)
		}
		if hasHan(tr.En) {
			t.Errorf("msgCatalog[%q]: Han in En: %q", key, tr.En)
		}
		if hasHan(tr.Ru) {
			t.Errorf("msgCatalog[%q]: Han in Ru: %q", key, tr.Ru)
		}
		if tr.En == tr.Ru {
			t.Errorf("msgCatalog[%q]: Ru equals En: %q", key, tr.En)
		}
		uniqueEn[tr.En] = struct{}{}
		uniqueRu[tr.Ru] = struct{}{}
		for _, r := range tr.Ru {
			if unicode.Is(unicode.Cyrillic, r) {
				cyrillicRu++
				break
			}
		}
	}
	total := len(msgCatalog)
	if total == 0 {
		t.Fatal("msgCatalog is empty")
	}
	if len(uniqueRu)*10 < total*9 {
		t.Errorf("unique Ru = %d/%d (< 90%%)", len(uniqueRu), total)
	}
	if len(uniqueEn)*10 < total*9 {
		t.Errorf("unique En = %d/%d (< 90%%)", len(uniqueEn), total)
	}
	if cyrillicRu*2 <= total {
		t.Errorf("Ru entries with Cyrillic = %d/%d, want majority", cyrillicRu, total)
	}
}
