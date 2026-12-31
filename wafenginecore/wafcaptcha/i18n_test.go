package wafcaptcha

import (
	"SamWaf/cache"
	"SamWaf/model"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

func hasHanString(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestResolveCaptchaLang(t *testing.T) {
	cases := []struct {
		name   string
		target string
		lang   string
		cookie string
		header string
		want   string
	}{
		{"query ru", "http://example.test/samwaf_captcha/click_basic?lang=ru", "", "", "", "ru"},
		{"query en", "http://example.test/samwaf_captcha/click_basic?lang=en", "", "", "", "en"},
		{"query zh", "http://example.test/samwaf_captcha/click_basic?lang=zh", "", "", "", "zh"},
		{"query ru_RU", "http://example.test/samwaf_captcha/click_basic?lang=ru_RU", "", "", "", "ru"},
		{"query wins", "http://example.test/samwaf_captcha/click_basic?lang=ru", "", "en", "zh-CN", "ru"},
		{"cookie ru_RU", "http://example.test/samwaf_captcha/click_basic", "samwaf_lang", "ru_RU", "en-US,en;q=0.9", "ru"},
		{"cookie zh", "http://example.test/samwaf_captcha/click_basic", "samwaf_lang", "zh", "", "zh"},
		{"header ru-RU", "http://example.test/samwaf_captcha/click_basic", "", "", "ru-RU,ru;q=0.9", "ru"},
		{"header en-US", "http://example.test/samwaf_captcha/click_basic", "", "", "en-US,en;q=0.8", "en"},
		{"header zh-CN", "http://example.test/samwaf_captcha/click_basic", "", "", "zh-CN", "zh"},
		{"header empty", "http://example.test/samwaf_captcha/click_basic", "", "", "", "en"},
		{"header wildcard", "http://example.test/samwaf_captcha/click_basic", "", "", "*", "en"},
		{"header unknown zh fallback", "http://example.test/samwaf_captcha/click_basic", "", "", "fr-FR,zh;q=0.8", "zh"},
		{"header q zero zh ignored", "http://example.test/samwaf_captcha/click_basic", "", "", "zh;q=0,fr", "en"},
		{"header unsupported top falls back to en", "http://example.test/samwaf_captcha/click_basic", "", "", "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7", "en"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.target, nil)
			if tc.cookie != "" {
				r.AddCookie(&http.Cookie{Name: "samwaf_lang", Value: tc.cookie})
			}
			if tc.header != "" {
				r.Header.Set("Accept-Language", tc.header)
			}
			if got := resolveCaptchaLang(r); got != tc.want {
				t.Fatalf("resolveCaptchaLang = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGetClickBasicCaptDataLanguages(t *testing.T) {
	InitCaptchaService(cache.InitWafCache())
	s := GetService()

	cases := []struct {
		name   string
		target string
		cookie string
		header string
	}{
		{"lang ru", "http://example.test/samwaf_captcha/click_basic?lang=ru", "", ""},
		{"lang en", "http://example.test/samwaf_captcha/click_basic?lang=en", "", ""},
		{"lang zh", "http://example.test/samwaf_captcha/click_basic?lang=zh", "", ""},
		{"cookie ru_RU", "http://example.test/samwaf_captcha/click_basic", "ru_RU", ""},
		{"header ru", "http://example.test/samwaf_captcha/click_basic", "", "ru-RU,ru;q=0.9"},
		{"header en", "http://example.test/samwaf_captcha/click_basic", "", "en-US,en;q=0.9"},
		{"header zh", "http://example.test/samwaf_captcha/click_basic", "", "zh-CN"},
		{"header empty", "http://example.test/samwaf_captcha/click_basic", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.target, nil)
			if tc.cookie != "" {
				r.AddCookie(&http.Cookie{Name: "samwaf_lang", Value: tc.cookie})
			}
			if tc.header != "" {
				r.Header.Set("Accept-Language", tc.header)
			}
			w := httptest.NewRecorder()
			s.GetClickBasicCaptData(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d", w.Code)
			}
			var data struct {
				Code        int    `json:"code"`
				CaptchaKey  string `json:"captcha_key"`
				ImageBase64 string `json:"image_base64"`
				ThumbBase64 string `json:"thumb_base64"`
				Message     string `json:"message"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
				t.Fatalf("invalid JSON response: %v (%s)", err, w.Body.String())
			}
			if data.Code != 0 || data.CaptchaKey == "" || data.ImageBase64 == "" || data.ThumbBase64 == "" {
				t.Fatalf("unexpected captcha payload: %+v", data)
			}
			// Ответ успешной генерации — строго 4 поля без message/локализованных сообщений;
			// язык влияет на набор символов (zh/ru/en), поэтому проверяем точный контракт JSON.
			if data.Message != "" {
				t.Fatalf("success response must carry no message, got %q", data.Message)
			}
			var raw map[string]interface{}
			if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
				t.Fatal(err)
			}
			if _, ok := raw["message"]; ok {
				t.Fatalf("success captcha response must not include message key: %s", w.Body.String())
			}
			if len(raw) != 4 {
				t.Fatalf("success captcha response keys = %v, want code/captcha_key/image_base64/thumb_base64", raw)
			}
		})
	}
}

func readExedata(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join("..", "..", "cmd", "samwaf", "exedata", name, "index.html")
	raw, err := os.ReadFile(filepath.FromSlash(p))
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return string(raw)
}

func TestRenderCapJsTemplateLanguageTexts(t *testing.T) {
	tpl := readExedata(t, "capjs")

	// defaults: zh/en unchanged, ru gets built-in Russian defaults
	def := model.ParseCaptchaConfig("")
	def.EngineType = model.CaptchaEngineCapJs
	out := renderCapJsTemplate(tpl, def, "/samwaf_captcha", "req-1")
	for _, want := range []string{
		"infoTitle: '安全验证',",
		"infoText: '为了确保您的访问安全，请完成以下验证',",
		"infoTitle: 'Security Verification',",
		"infoText: 'To ensure the security of your access, please complete the following verification',",
		"infoTitle: 'Проверка безопасности',",
		"infoText: 'Для обеспечения безопасности доступа пройдите проверку ниже',",
		"<h2 id=\"info-title\">安全验证</h2>",
		"req-1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered capjs page missing %q", want)
		}
	}

	// custom ru texts replace the ru dictionary entries and leave zh/en intact
	cfg := model.ParseCaptchaConfig("")
	cfg.EngineType = model.CaptchaEngineCapJs
	cfg.CapJsConfig.InfoTitle.Ru = "Своя проверка"
	cfg.CapJsConfig.InfoText.Ru = "Свой текст проверки"
	cfg.CapJsConfig.InfoTitle.En = "Custom Title"
	cfg.CapJsConfig.InfoText.En = "Custom Text"
	out = renderCapJsTemplate(tpl, cfg, "/pref", "req-2")
	for _, want := range []string{
		"infoTitle: 'Своя проверка',",
		"infoText: 'Свой текст проверки',",
		"infoTitle: 'Custom Title',",
		"infoText: 'Custom Text',",
		"infoTitle: '安全验证',",
		"/pref/",
		"req-2",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered capjs page with custom texts missing %q", want)
		}
	}
}

func TestRenderCapJsTemplateEscapesUserTexts(t *testing.T) {
	tpl := readExedata(t, "capjs")
	cfg := model.ParseCaptchaConfig("")
	cfg.EngineType = model.CaptchaEngineCapJs
	cfg.CapJsConfig.InfoTitle.Ru = "Проверка' тест"
	cfg.CapJsConfig.InfoText.Ru = "<b>привет</b>"
	out := renderCapJsTemplate(tpl, cfg, "/pref", "req-x")

	if strings.Contains(out, "infoTitle: 'Проверка' тест',") {
		t.Fatal("single quote in InfoTitle.Ru not escaped inside JS string")
	}
	if !strings.Contains(out, `infoTitle: 'Проверка\' тест',`) {
		t.Fatal("expected JS-escaped InfoTitle.Ru not found")
	}
	if !strings.Contains(out, `infoText: '\u003Cb\u003Eпривет\u003C/b\u003E',`) {
		t.Fatal("expected JS-escaped InfoText.Ru not found")
	}
	if strings.Contains(out, "<b>привет</b>") {
		t.Fatal("raw HTML <b> from InfoText.Ru leaked into rendered page")
	}
	// пользовательский zh title в HTML-узле экранируется как HTML
	cfg2 := model.ParseCaptchaConfig("")
	cfg2.EngineType = model.CaptchaEngineCapJs
	cfg2.CapJsConfig.InfoTitle.Zh = `<i>标题</i>`
	out2 := renderCapJsTemplate(tpl, cfg2, "/pref", "req-y")
	if strings.Contains(out2, `<h2 id="info-title"><i>标题</i></h2>`) {
		t.Fatal("raw HTML from InfoTitle.Zh leaked into h2 element")
	}
	if !strings.Contains(out2, `<h2 id="info-title">&lt;i&gt;标题&lt;/i&gt;</h2>`) {
		t.Fatal("expected HTML-escaped InfoTitle.Zh not found")
	}
}

func extractRuDictionary(t *testing.T, tpl string) string {
	t.Helper()
	start := strings.Index(tpl, "'ru': {")
	if start < 0 {
		start = strings.Index(tpl, "\"ru\": {")
	}
	if start < 0 {
		t.Fatal("ru dictionary not found")
	}
	depth := 0
	for i := start; i < len(tpl); i++ {
		switch tpl[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return tpl[start : i+1]
			}
		}
	}
	t.Fatal("unterminated ru dictionary")
	return ""
}

func TestCaptchaTemplatesRuDictionaryNoHan(t *testing.T) {
	for _, name := range []string{"captcha", "capjs"} {
		tpl := readExedata(t, name)
		ruBlock := extractRuDictionary(t, tpl)
		if hasHanString(ruBlock) {
			t.Fatalf("%s ru dictionary contains Han characters: %s", name, ruBlock)
		}
		for _, key := range []string{"title", "verifySuccess", "verifyFail"} {
			if !regexp.MustCompile(`(?m)^\s*'?` + key + `'?\s*:`).MatchString(ruBlock) {
				t.Fatalf("%s ru dictionary missing key %q", name, key)
			}
		}
	}
	capjs := readExedata(t, "capjs")
	for _, key := range []string{"infoTitle", "infoText", "capWidget", "validationError"} {
		if !strings.Contains(extractRuDictionary(t, capjs), key) {
			t.Fatalf("capjs ru dictionary missing key %q", key)
		}
	}
}

func TestCapJsConfigRuJSONRoundTrip(t *testing.T) {
	raw := `{"is_enable_captcha":1,"engine_type":"capJs","cap_js_config":{` +
		`"challengeCount":50,"challengeSize":32,"challengeDifficulty":4,"expiresMs":600000,` +
		`"infoTitle":{"zh":"安全验证","en":"Security Verification","ru":"Проверка безопасности"},` +
		`"infoText":{"zh":"为了确保您的访问安全，请完成以下验证","en":"To ensure the security of your access, please complete the following verification","ru":"Для обеспечения безопасности доступа пройдите проверку ниже"}}}`
	cfg := model.ParseCaptchaConfig(raw)
	if cfg.CapJsConfig.InfoTitle.Ru != "Проверка безопасности" || cfg.CapJsConfig.InfoText.Ru != "Для обеспечения безопасности доступа пройдите проверку ниже" {
		t.Fatalf("ru fields lost when parsing: %+v", cfg.CapJsConfig)
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"infoTitle":{"en":"Security Verification","zh":"安全验证","ru":"Проверка безопасности"}`) &&
		!strings.Contains(string(out), `"ru":"Проверка безопасности"`) {
		t.Fatalf("ru title missing after marshal: %s", out)
	}
	if !strings.Contains(string(out), `"ru":"Для обеспечения безопасности доступа пройдите проверку ниже"`) {
		t.Fatalf("ru text missing after marshal: %s", out)
	}
	again := model.ParseCaptchaConfig(string(out))
	if again.CapJsConfig.InfoTitle.Ru != "Проверка безопасности" || again.CapJsConfig.InfoText.Ru != "Для обеспечения безопасности доступа пройдите проверку ниже" {
		t.Fatalf("ru fields lost after round trip: %+v", again.CapJsConfig)
	}

	// default config keeps Ru empty (existing DB rows / DeepEqual defaults unchanged)
	def := model.ParseCaptchaConfig("")
	if def.CapJsConfig.InfoTitle.Ru != "" || def.CapJsConfig.InfoText.Ru != "" {
		t.Fatalf("default Ru must stay empty: %+v", def.CapJsConfig)
	}
}

func TestInjectReqUUIDLangFallbackAndPlaceholder(t *testing.T) {
	base := "<html><body><h1>Captcha</h1></body></html>"
	uuid := "req-uuid-123"

	zhOut := injectReqUUIDLang(base, uuid, "zh")
	if !strings.Contains(zhOut, "识别码 / Ref: ") || !strings.Contains(zhOut, uuid) {
		t.Fatalf("zh fallback label missing: %q", zhOut)
	}
	if zhOut != injectReqUUID(base, uuid) {
		t.Fatalf("injectReqUUID must stay byte-identical to zh label")
	}
	if got := injectReqUUIDLang(base, uuid, "zh_CN"); got != zhOut {
		t.Fatalf("zh_CN label differs from zh: %q", got)
	}
	enOut := injectReqUUIDLang(base, uuid, "en")
	if hasHanString(enOut) || !strings.Contains(enOut, "Reference / Ref: ") || !strings.Contains(enOut, uuid) {
		t.Fatalf("en fallback label bad: %q", enOut)
	}
	for _, lang := range []string{"en_US", "fr"} {
		got := injectReqUUIDLang(base, uuid, lang)
		if hasHanString(got) || !strings.Contains(got, uuid) {
			t.Fatalf("%s fallback label bad: %q", lang, got)
		}
	}
	ruOut := injectReqUUIDLang(base, uuid, "ru_RU")
	if hasHanString(ruOut) || !strings.Contains(ruOut, "Идентификатор запроса / Ref: ") || !strings.Contains(ruOut, uuid) {
		t.Fatalf("ru fallback label bad: %q", ruOut)
	}

	// Шаблон с плейсхолдером: просто подстановка uuid, подпись не добавляется.
	tpl := "<html><body>code: [[.SAMWAF_REQ_UUID]]</body></html>"
	for _, lang := range []string{"zh", "en", "ru"} {
		got := injectReqUUIDLang(tpl, uuid, lang)
		if !strings.Contains(got, uuid) || strings.Contains(got, "Ref:") || strings.Contains(got, "Reference") && lang != "en" {
			t.Fatalf("%s placeholder replacement bad: %q", lang, got)
		}
		if strings.TrimSpace(got) == strings.TrimSpace(tpl) {
			t.Fatalf("%s placeholder not replaced: %q", lang, got)
		}
	}
	if got := injectReqUUIDLang(tpl, uuid, "en"); hasHanString(got) {
		t.Fatalf("en placeholder output has Han: %q", got)
	}
}

func TestRenderCapJsTemplateLangFallbackLabel(t *testing.T) {
	tpl := readExedata(t, "capjs")
	cfg := model.ParseCaptchaConfig("")
	cfg.EngineType = model.CaptchaEngineCapJs
	for _, tc := range []struct {
		lang    string
		wantHas string
	}{
		{"zh", "识别码 / Ref: "},
		{"en", "Reference / Ref: "},
		{"ru", "Идентификатор запроса / Ref: "},
	} {
		out := renderCapJsTemplateLang(tpl, cfg, "/samwaf_captcha", "req-lang-1", tc.lang)
		if !strings.Contains(out, tc.wantHas) || !strings.Contains(out, "req-lang-1") {
			t.Errorf("%s captcha fallback label missing: want %q", tc.lang, tc.wantHas)
		}
		// Встроенный шаблон содержит zh-словарь (JS), поэтому проверяем
		// именно блок подписи fallback-метки вокруг uuid.
		idx := strings.Index(out, tc.wantHas)
		if idx >= 0 {
			end := idx + len(tc.wantHas) + len("req-lang-1") + 120
			if end > len(out) {
				end = len(out)
			}
			seg := out[idx:end]
			if tc.lang != "zh" && hasHanString(seg) {
				t.Errorf("%s captcha fallback label block has Han: %q", tc.lang, seg)
			}
		}
	}
	// Старая обёртка остаётся zh-совместимой.
	if a, b := renderCapJsTemplate(tpl, cfg, "/samwaf_captcha", "req-old"), renderCapJsTemplateLang(tpl, cfg, "/samwaf_captcha", "req-old", "zh"); a != b {
		t.Fatalf("renderCapJsTemplate must equal zh variant")
	}
}
