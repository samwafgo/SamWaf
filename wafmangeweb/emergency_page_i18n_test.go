package wafmangeweb

import (
	"SamWaf/global"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode"
)

func emergencyHasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestEmergencyPageAcceptLanguageWhitelist(t *testing.T) {
	cases := []struct {
		header string
		want   string
	}{
		{"ru-RU,ru;q=0.9", "ru"},
		{"en-US,en;q=0.8", "en"},
		{"zh-CN", "zh"},
		{"", "zh"},
		{"*", "zh"},
		{"fr-FR,fr;q=0.9", "zh"},
		{"en;q=0.4,ru;q=0.9", "ru"},
	}
	for _, tc := range cases {
		if got := emergencyPageLangFromAcceptLanguage(tc.header); got != tc.want {
			t.Fatalf("emergencyPageLangFromAcceptLanguage(%q) = %q, want %q", tc.header, got, tc.want)
		}
	}
}

func TestEmergencyPageRespectsPublicPageLangSetting(t *testing.T) {
	orig := global.GWAF_PUBLIC_PAGE_LANG
	t.Cleanup(func() { global.GWAF_PUBLIC_PAGE_LANG = orig })

	cases := []struct {
		setting string
		header  string
		want    string
	}{
		{"en", "ru-RU,ru;q=0.9", "en"},
		{"ru", "en-US,en;q=0.8", "ru"},
		{"zh", "en-US,en;q=0.8", "zh"},
		{"auto", "ru-RU,ru;q=0.9", "ru"},
		{"", "en-US,en;q=0.8", "en"},
		{"auto", "de-DE,de;q=0.9,en-US;q=0.8", "en"},
	}
	for _, tc := range cases {
		global.GWAF_PUBLIC_PAGE_LANG = tc.setting
		r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
		r.Header.Set("Accept-Language", tc.header)
		if got := emergencyPageLangForRequest(r); got != tc.want {
			t.Fatalf("setting=%q header=%q: got %q, want %q", tc.setting, tc.header, got, tc.want)
		}
	}
}

func TestEmergencyRenderPagePlaceholders(t *testing.T) {
	const secretPath = "secret-path-123"
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"zh", "zh"},
		{"en", "en"},
		{"ru", "ru"},
		{"fr", "zh"},
		{"", "zh"},
		{"ru' ; alert(1);//", "zh"},
	} {
		out := renderEmergencyPage(secretPath, tc.lang)
		if !strings.Contains(out, "var EMERGENCY_PATH = '"+secretPath+"';") {
			t.Fatalf("path placeholder not replaced for lang=%q", tc.lang)
		}
		if !strings.Contains(out, "var SERVER_LANG = '"+tc.want+"';") {
			t.Fatalf("lang placeholder for %q has no whitelisted value %q", tc.lang, tc.want)
		}
		if strings.Contains(out, "{{EMERGENCY_PATH}}") || strings.Contains(out, "{{EMERGENCY_LANG}}") {
			t.Fatalf("unreplaced emergency placeholders for lang=%q", tc.lang)
		}
		if strings.Contains(out, "{{") {
			t.Fatalf("unexpected unparsed placeholder left in rendered page for lang=%q", tc.lang)
		}
	}
}

func TestEmergencyRenderPageEscapesPathInJS(t *testing.T) {
	badPath := "ab'c</script>\\d"
	out := renderEmergencyPage(badPath, "ru")
	if strings.Contains(out, "ab'c") {
		t.Fatal("raw path with single quote leaked into rendered page")
	}
	if !strings.Contains(out, "var EMERGENCY_PATH = '"+template.JSEscapeString(badPath)+"';") {
		t.Fatal("escaped path literal not found in rendered page")
	}
	// вставленный литерал не должен закрывать script-тег раньше времени
	start := strings.Index(out, "var EMERGENCY_PATH = '")
	if start < 0 {
		t.Fatal("path literal not found")
	}
	lineEnd := strings.Index(out[start:], "';")
	if lineEnd < 0 {
		t.Fatal("unterminated path literal")
	}
	literal := out[start : start+lineEnd]
	if strings.Contains(literal, "</script") {
		t.Fatalf("path literal contains raw </script: %q", literal)
	}
	// обычный alnum путь не меняется
	plain := renderEmergencyPage("stand-emg-test-9911", "en")
	if !strings.Contains(plain, "var EMERGENCY_PATH = 'stand-emg-test-9911';") {
		t.Fatal("plain path changed by JS escaping")
	}
}

func extractI18NObject(t *testing.T, name string) string {
	t.Helper()
	re := regexp.MustCompile(`(?s)var ` + name + ` = \{(.*?)\n\};`)
	m := re.FindStringSubmatch(emergencyPageHTML)
	if len(m) != 2 {
		t.Fatalf("dictionary %s not found in emergency page", name)
	}
	return m[1]
}

func dictionaryKeys(body string) []string {
	re := regexp.MustCompile(`(?m)^\s*([A-Za-z][A-Za-z0-9_]*)\s*:`)
	seen := map[string]bool{}
	var keys []string
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			keys = append(keys, m[1])
		}
	}
	sort.Strings(keys)
	return keys
}

func TestEmergencyPageI18NDictionaries(t *testing.T) {
	zh := extractI18NObject(t, "I18N_ZH")
	en := extractI18NObject(t, "I18N_EN")
	ru := extractI18NObject(t, "I18N_RU")

	if emergencyHasHan(en) {
		t.Fatal("emergency English dictionary contains Han characters")
	}
	if emergencyHasHan(ru) {
		t.Fatal("emergency Russian dictionary contains Han characters")
	}
	if !emergencyHasHan(zh) {
		t.Fatal("emergency Chinese dictionary should contain Han characters")
	}

	zk := dictionaryKeys(zh)
	ek := dictionaryKeys(en)
	rk := dictionaryKeys(ru)
	if strings.Join(zk, ",") != strings.Join(ek, ",") || strings.Join(zk, ",") != strings.Join(rk, ",") {
		t.Fatalf("dictionary keys differ: zh=%v en=%v ru=%v", zk, ek, rk)
	}

	// каждое значение словарей en/ru должно быть непустой строкой
	valRe := regexp.MustCompile(`(?m)^\s*([A-Za-z][A-Za-z0-9_]*)\s*:\s*'((?:[^'\\]|\\.)*)'`)
	for name, body := range map[string]string{"en": en, "ru": ru} {
		matches := valRe.FindAllStringSubmatch(body, -1)
		if len(matches) == 0 {
			t.Fatalf("dictionary %s has no parsed values", name)
		}
		for _, m := range matches {
			if strings.TrimSpace(m[2]) == "" {
				t.Fatalf("dictionary %s has empty value for key %q", name, m[1])
			}
		}
	}

	// реальная проверка синтаксиса JS через node, если он установлен
	if nodePath, err := exec.LookPath("node"); err == nil {
		start := strings.Index(emergencyPageHTML, "<script>")
		end := strings.LastIndex(emergencyPageHTML, "</script>")
		if start < 0 || end < 0 || end <= start {
			t.Fatal("script block not found in emergency page")
		}
		js := emergencyPageHTML[start+len("<script>") : end]
		tmp := filepath.Join(t.TempDir(), "emg.js")
		if err := os.WriteFile(tmp, []byte(js), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(nodePath, "--check", tmp).CombinedOutput(); err != nil {
			t.Fatalf("node --check failed: %v\n%s", err, out)
		}
	} else {
		t.Log("node not installed; skip JS syntax check")
	}

	// every data-i18n / data-i18n-placeholder key in the static HTML must exist
	keySet := map[string]bool{}
	for _, k := range zk {
		keySet[k] = true
	}
	attrRe := regexp.MustCompile(`data-i18n(?:-placeholder)?="([A-Za-z0-9_]+)"`)
	for _, m := range attrRe.FindAllStringSubmatch(emergencyPageHTML, -1) {
		if !keySet[m[1]] {
			t.Fatalf("static HTML references unknown i18n key %q", m[1])
		}
	}
}
