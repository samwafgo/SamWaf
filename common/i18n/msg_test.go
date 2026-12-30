package i18n

import (
	"strings"
	"testing"
)

func TestMessageZhPreservesRaw(t *testing.T) {
	lines := []string{"移除成功", "解析失败: sql: no rows", " 不存在", "200 OK", ""}
	for _, s := range lines {
		if got := Message("zh_CN", s); got != s {
			t.Errorf("Message(zh_CN, %q) = %q", s, got)
		}
		if got := Message("", s); got != s {
			t.Errorf("Message(empty lang, %q) = %q, want raw", s, got)
		}
	}
}

func TestMessageEmptyForNonZh(t *testing.T) {
	for _, lang := range []string{langEN, langRU} {
		if got := Message(lang, ""); got != "" {
			t.Errorf("Message(%q, empty) = %q, want empty", lang, got)
		}
	}
}

func TestMessageCatalogAndFallback(t *testing.T) {
	const key = "测试临时键_xyz"
	const fallbackKey = "测试临时仅英文_xyz"
	const ruOnlyKey = "测试临时仅俄文_xyz"
	registerMessages(map[string]msgTranslation{
		key:         {En: "Temporary key", Ru: "Временный ключ"},
		fallbackKey: {En: "English fallback", Ru: ""},
		ruOnlyKey:   {En: "", Ru: "Только русский"},
	})
	t.Cleanup(func() {
		delete(msgCatalog, key)
		delete(msgCatalog, fallbackKey)
		delete(msgCatalog, ruOnlyKey)
	})

	if got := Message(langRU, key); got != "Временный ключ" {
		t.Errorf("ru exact = %q", got)
	}
	if got := Message(langEN, key); got != "Temporary key" {
		t.Errorf("en exact = %q", got)
	}
	if got := Message(langRU, fallbackKey); got != "English fallback" {
		t.Errorf("ru fallback to en = %q", got)
	}
	if got := Message(langEN, ruOnlyKey); got != genericEn {
		t.Errorf("en must not fall back to ru: got %q, want generic %q", got, genericEn)
	}
}

func TestMessageUnknownHanIsGeneric(t *testing.T) {
	for _, lang := range []string{langEN, langRU} {
		out := Message(lang, "完全未知的不存在消息")
		if out != genericMessage(lang) {
			t.Errorf("Message(%q, unknown) = %q, want generic %q", lang, out, genericMessage(lang))
		}
		if hasHan(out) {
			t.Errorf("Message(%q, unknown) contains Han: %q", lang, out)
		}
	}
}

func TestMessagePrefixWithDetail(t *testing.T) {
	const prefixKey = "测试前缀失败_xyz: "
	const nestedKey = "内部未知失败_xyz: "
	registerMessages(map[string]msgTranslation{
		prefixKey: {En: "Test prefix failed: ", Ru: "Тестовая ошибка: "},
		nestedKey: {En: "Inner failed:", Ru: "Внутренняя ошибка"},
	})
	t.Cleanup(func() {
		delete(msgCatalog, prefixKey)
		delete(msgCatalog, nestedKey)
	})

	cases := []struct {
		lang, raw, want string
	}{
		{langRU, prefixKey + "sql: no rows", "Тестовая ошибка: sql: no rows"},
		{langEN, prefixKey + "sql: no rows", "Test prefix failed: sql: no rows"},
		{langEN, "测试前缀失败_xyz: SQLSTATE 42P01: boom", "Test prefix failed: SQLSTATE 42P01: boom"},
		{langRU, "测试前缀失败_xyz:SQLSTATE 42P01", "Тестовая ошибка: SQLSTATE 42P01"},
		{langEN, prefixKey, "Test prefix failed: "},
		{langEN, "测试前缀失败_xyz: 内部未知失败_xyz: boom", "Test prefix failed: Inner failed: boom"},
	}
	for _, tc := range cases {
		if got := Message(tc.lang, tc.raw); got != tc.want {
			t.Errorf("Message(%q, %q) = %q, want %q", tc.lang, tc.raw, got, tc.want)
		}
	}

	// Unknown Han detail must not leak Han or drop the prefix.
	for _, lang := range []string{langEN, langRU} {
		out := Message(lang, prefixKey+"内部未翻译错误")
		if hasHan(out) {
			t.Errorf("Message(%q, prefix+unknown Han) contains Han: %q", lang, out)
		}
		if !strings.HasPrefix(out, strings.TrimRight(map[string]string{langEN: "Test prefix failed", langRU: "Тестовая ошибка"}[lang], ": ")) {
			t.Errorf("Message(%q, prefix+unknown Han) lost prefix: %q", lang, out)
		}
	}
}

func TestMessageGoValidator(t *testing.T) {
	raw := "参数校验失败: Key: 'Req.Username' Error:Field validation for 'Username' failed on the 'required' tag"
	if got := Message(langEN, raw); got != "Invalid request parameters (field Username: required)" {
		t.Errorf("en validator = %q", got)
	}
	if got := Message(langRU, raw); got != "Неверные параметры запроса (поле Username: обязательно)" {
		t.Errorf("ru validator = %q", got)
	}

	multi := "Key: 'Req.A' Error:Field validation for 'A' failed on the 'required' tag\n" +
		"Key: 'Req.B.Email' Error:Field validation for 'B.Email' failed on the 'email' tag"
	gotEn := Message(langEN, multi)
	if gotEn != "Invalid request parameters (field A: required); Invalid request parameters (field Email: email)" {
		t.Errorf("en multi validator = %q", gotEn)
	}
	gotRu := Message(langRU, multi)
	if gotRu != "Неверные параметры запроса (поле A: обязательно); Неверные параметры запроса (поле Email: email)" {
		t.Errorf("ru multi validator = %q", gotRu)
	}
}

func TestMessageNonHanPassthrough(t *testing.T) {
	for _, raw := range []string{"200 OK", "sql: no rows in result set", "connection refused"} {
		for _, lang := range []string{langEN, langRU} {
			if got := Message(lang, raw); got != raw {
				t.Errorf("Message(%q, %q) = %q, want raw", lang, raw, got)
			}
		}
	}
}
