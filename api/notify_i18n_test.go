package api

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/service/waf_service"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/gin-gonic/gin"
	sqlite "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type notifyI18nResponse struct {
	Code int             `json:"code"`
	Data json.RawMessage `json:"data"`
	Msg  string          `json:"msg"`
}

func notifyI18nHasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func notifyI18nCall(t *testing.T, method, target string, body interface{}, lang string, handler func(*gin.Context)) notifyI18nResponse {
	t.Helper()
	gin.SetMode(gin.TestMode)
	var req *http.Request
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		req = httptest.NewRequest(method, target, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	if lang != "" {
		req.Header.Set("X-Lang", lang)
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = req
	c.Set("is_openapi", true)
	handler(c)
	var resp notifyI18nResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%s %s: invalid JSON response %q: %v", method, target, rec.Body.String(), err)
	}
	return resp
}

func notifyI18nCallOK(t *testing.T, method, target string, body interface{}, lang string, handler func(*gin.Context)) notifyI18nResponse {
	t.Helper()
	resp := notifyI18nCall(t, method, target, body, lang, handler)
	if resp.Code != 0 {
		t.Fatalf("%s %s (%s): code=%d msg=%q body=%s", method, target, lang, resp.Code, resp.Msg, string(resp.Data))
	}
	return resp
}

func notifyI18nSetupDB(t *testing.T, models ...interface{}) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "core.db")), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if len(models) > 0 {
		if err := db.AutoMigrate(models...); err != nil {
			t.Fatalf("automigrate: %v", err)
		}
	}
	prevDB := global.GWAF_LOCAL_DB
	prevTenant := global.GWAF_TENANT_ID
	prevUser := global.GWAF_USER_CODE
	global.GWAF_LOCAL_DB = db
	global.GWAF_TENANT_ID = "SamWafCom"
	global.GWAF_USER_CODE = "i18n-test-user"
	t.Cleanup(func() {
		global.GWAF_LOCAL_DB = prevDB
		global.GWAF_TENANT_ID = prevTenant
		global.GWAF_USER_CODE = prevUser
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func TestNotifyI18nChannelLangNormalizeAndInvalidAPI(t *testing.T) {
	db := notifyI18nSetupDB(t, &model.NotifyChannel{}, &model.NotifySubscription{})
	api := &WafNotifyChannelApi{}

	addBody := func(name, lang string) map[string]interface{} {
		return map[string]interface{}{
			"name":        name,
			"type":        "dingtalk",
			"webhook_url": "https://example.com/hook",
			"status":      1,
			"lang":        lang,
		}
	}

	notifyI18nCallOK(t, http.MethodPost, "/notify/channel/add", addBody("ch-ru", "ru"), "ru_RU", api.AddApi)
	var ch model.NotifyChannel
	if err := db.Where("name = ?", "ch-ru").First(&ch).Error; err != nil {
		t.Fatalf("query added channel: %v", err)
	}
	if ch.Lang != "ru_RU" {
		t.Fatalf("Add lang 'ru' saved %q, want ru_RU", ch.Lang)
	}

	editBody := map[string]interface{}{
		"id": ch.Id, "name": "ch-ru", "type": "dingtalk",
		"webhook_url": "https://example.com/hook", "status": 1, "lang": "en",
	}
	notifyI18nCallOK(t, http.MethodPost, "/notify/channel/edit", editBody, "en_US", api.ModifyApi)
	if err := db.Where("id = ?", ch.Id).First(&ch).Error; err != nil {
		t.Fatal(err)
	}
	if ch.Lang != "en_US" {
		t.Fatalf("Edit lang 'en' saved %q, want en_US", ch.Lang)
	}

	notifyI18nCallOK(t, http.MethodPost, "/notify/channel/add", addBody("ch-zh", "zh"), "zh_CN", api.AddApi)
	var zhCh model.NotifyChannel
	if err := db.Where("name = ?", "ch-zh").First(&zhCh).Error; err != nil {
		t.Fatal(err)
	}
	if zhCh.Lang != "zh_CN" {
		t.Fatalf("Add lang 'zh' saved %q, want zh_CN", zhCh.Lang)
	}
	notifyI18nCallOK(t, http.MethodPost, "/notify/channel/add", addBody("ch-empty", ""), "", api.AddApi)
	var emptyCh model.NotifyChannel
	if err := db.Where("name = ?", "ch-empty").First(&emptyCh).Error; err != nil {
		t.Fatal(err)
	}
	if emptyCh.Lang != "" {
		t.Fatalf("Add lang '' saved %q, want empty", emptyCh.Lang)
	}

	// Невалидный lang отклоняется; текст ошибки API остаётся исходным (не входит в PR3).
	for _, rawLang := range []string{"xx", "de_DE"} {
		r := notifyI18nCall(t, http.MethodPost, "/notify/channel/add", addBody("bad-"+rawLang, rawLang), "ru_RU", api.AddApi)
		if r.Code == 0 {
			t.Fatalf("add invalid lang %q accepted", rawLang)
		}
		if r.Msg != "参数错误: lang" {
			t.Fatalf("invalid add msg=%q, want 参数错误: lang", r.Msg)
		}
		var cnt int64
		db.Model(&model.NotifyChannel{}).Where("name = ?", "bad-"+rawLang).Count(&cnt)
		if cnt != 0 {
			t.Fatalf("invalid add %q still inserted row", rawLang)
		}
	}

	body := map[string]interface{}{
		"id": ch.Id, "name": "ch-ru", "type": "dingtalk",
		"webhook_url": "https://example.com/hook", "status": 1, "lang": "de_DE",
	}
	r := notifyI18nCall(t, http.MethodPost, "/notify/channel/edit", body, "en_US", api.ModifyApi)
	if r.Code == 0 || r.Msg != "参数错误: lang" {
		t.Fatalf("invalid edit code=%d msg=%q, want 参数错误: lang", r.Code, r.Msg)
	}
	if err := db.Where("id = ?", ch.Id).First(&ch).Error; err != nil {
		t.Fatal(err)
	}
	if ch.Lang != "en_US" {
		t.Fatalf("invalid edit mutated lang to %q", ch.Lang)
	}
}

type notifyPreviewData struct {
	Title        string `json:"title"`
	Content      string `json:"content"`
	TemplateUsed string `json:"template_used"`
	IsFallback   bool   `json:"is_fallback"`
}

func decodeNotifyPreviewTest(t *testing.T, resp notifyI18nResponse) notifyPreviewData {
	t.Helper()
	var data notifyPreviewData
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		t.Fatalf("decode preview data %s: %v", string(resp.Data), err)
	}
	return data
}

func TestNotifyI18nSubscriptionPreviewLang(t *testing.T) {
	api := &WafNotifySubscriptionApi{}

	for _, lang := range []string{"en_US", "ru_RU"} {
		for _, mt := range waf_service.AllMessageTypes() {
			resp := notifyI18nCallOK(t, http.MethodPost, "/notify/subscription/preview",
				map[string]interface{}{"message_type": mt}, lang, api.PreviewApi)
			data := decodeNotifyPreviewTest(t, resp)
			if data.Title == "" || data.Content == "" {
				t.Fatalf("%s/%s empty preview: %+v", lang, mt, data)
			}
			if notifyI18nHasHan(data.Title) || notifyI18nHasHan(data.Content) {
				t.Fatalf("%s/%s preview has Han: title=%q content=%q", lang, mt, data.Title, data.Content)
			}
		}
	}

	// zh_CN и отсутствие заголовка дословно совпадают с базовыми SampleNotifyEvent/RenderNotifyMessage.
	for _, mt := range waf_service.AllMessageTypes() {
		ev := waf_service.SampleNotifyEvent(mt)
		sub := model.NotifySubscription{MessageType: mt}
		baseTitle, baseContent, baseUsed := waf_service.RenderNotifyMessage(sub, "", ev)
		for _, lang := range []string{"zh_CN", ""} {
			resp := notifyI18nCallOK(t, http.MethodPost, "/notify/subscription/preview",
				map[string]interface{}{"message_type": mt}, lang, api.PreviewApi)
			data := decodeNotifyPreviewTest(t, resp)
			if data.Title != baseTitle || data.Content != baseContent || data.TemplateUsed != baseUsed {
				t.Fatalf("%s/%s diverged from base: got %q/%q/%q want %q/%q/%q",
					lang, mt, data.Title, data.Content, data.TemplateUsed, baseTitle, baseContent, baseUsed)
			}
		}
	}

	tplTitle := "Alert: {{.MessageTypeName}}"
	tplContent := "{{.OperaType}} | {{.RuleInfo}} | {{.Ip}}"
	for _, lang := range []string{"en_US", "ru_RU"} {
		evSample := waf_service.SampleNotifyEventForLang("rule_trigger", lang)
		wantOp := evSample.Vars["OperaType"]
		wantRule := evSample.Vars["RuleInfo"]
		wantIP := evSample.Vars["Ip"]
		if wantOp == "" || wantRule == "" || wantIP == "" {
			t.Fatalf("%s empty sample vars: %+v", lang, evSample.Vars)
		}
		resp := notifyI18nCallOK(t, http.MethodPost, "/notify/subscription/preview", map[string]interface{}{
			"message_type":     model.MSG_TYPE_RULE_TRIGGER,
			"channel_type":     "email",
			"title_template":   tplTitle,
			"content_template": tplContent,
		}, lang, api.PreviewApi)
		data := decodeNotifyPreviewTest(t, resp)
		if data.TemplateUsed != model.TemplateUsedCustom {
			t.Fatalf("%s template_used=%q, want custom", lang, data.TemplateUsed)
		}
		if !strings.HasPrefix(data.Title, "Alert: ") || data.Title == "Alert: " {
			t.Fatalf("%s custom title broken: %q", lang, data.Title)
		}
		if notifyI18nHasHan(data.Title) || notifyI18nHasHan(data.Content) {
			t.Fatalf("%s custom preview has Han: title=%q content=%q", lang, data.Title, data.Content)
		}
		for _, want := range []string{wantOp, wantRule, wantIP} {
			if !strings.Contains(data.Content, want) {
				t.Fatalf("%s custom content lost %q: %q", lang, want, data.Content)
			}
		}
	}

	ruResp := notifyI18nCallOK(t, http.MethodPost, "/notify/subscription/preview",
		map[string]interface{}{"message_type": model.MSG_TYPE_RULE_TRIGGER, "lang": "ru"},
		"ru_RU", api.PreviewApi)
	ruData := decodeNotifyPreviewTest(t, ruResp)
	ruOverride := notifyI18nCallOK(t, http.MethodPost, "/notify/subscription/preview",
		map[string]interface{}{"message_type": model.MSG_TYPE_RULE_TRIGGER, "lang": "ru"},
		"en_US", api.PreviewApi)
	ruOverrideData := decodeNotifyPreviewTest(t, ruOverride)
	if ruOverrideData.Title != ruData.Title || ruOverrideData.Content != ruData.Content {
		t.Fatalf("body lang ru did not win over X-Lang en_US: %+v vs %+v", ruOverrideData, ruData)
	}
	enResp := notifyI18nCallOK(t, http.MethodPost, "/notify/subscription/preview",
		map[string]interface{}{"message_type": model.MSG_TYPE_RULE_TRIGGER}, "en_US", api.PreviewApi)
	enData := decodeNotifyPreviewTest(t, enResp)
	badLang := notifyI18nCallOK(t, http.MethodPost, "/notify/subscription/preview",
		map[string]interface{}{"message_type": model.MSG_TYPE_RULE_TRIGGER, "lang": "xx"}, "en_US", api.PreviewApi)
	badLangData := decodeNotifyPreviewTest(t, badLang)
	if badLangData.Title != enData.Title || badLangData.Content != enData.Content {
		t.Fatalf("invalid body lang did not fall back to X-Lang: %+v vs %+v", badLangData, enData)
	}

	// query ?lang= работает, если нет ни тела, ни X-Lang.
	qResp := notifyI18nCallOK(t, http.MethodPost, "/notify/subscription/preview?lang=ru_RU",
		map[string]interface{}{"message_type": model.MSG_TYPE_RULE_TRIGGER}, "", api.PreviewApi)
	qData := decodeNotifyPreviewTest(t, qResp)
	if qData.Title != ruData.Title || qData.Content != ruData.Content {
		t.Fatalf("query lang=ru_RU did not work: %+v vs %+v", qData, ruData)
	}
}

func TestNotifyI18nDefaultLangNormalizeAndValidate(t *testing.T) {
	item := waf_service.SystemConfigItemNotifyDefaultLang
	valid := []struct{ in, out string }{
		{"", ""},
		{"   ", ""},
		{"zh_CN", "zh_CN"},
		{"zh", "zh_CN"},
		{"zh-cn", "zh_CN"},
		{"en_US", "en_US"},
		{"en", "en_US"},
		{" en-us ", "en_US"},
		{"ru_RU", "ru_RU"},
		{"ru", "ru_RU"},
		{"RU-ru", "ru_RU"},
	}
	for _, tc := range valid {
		got, ok := normalizeSystemConfigValue(item, tc.in)
		if !ok || got != tc.out {
			t.Errorf("normalize(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.out)
		}
		if msg, ok := checkSystemConfigValue(item, tc.in); !ok {
			t.Errorf("check(%q) valid got rejected: %q", tc.in, msg)
		}
	}
	invalid := []string{"ja_JP", "de", "zh_TW", "english", "ru_RU;DROP", "中文"}
	for _, in := range invalid {
		if got, ok := normalizeSystemConfigValue(item, in); ok {
			t.Errorf("normalize(%q) accepted as %q, want invalid", in, got)
		}
		msg, ok := checkSystemConfigValue(item, in)
		if ok {
			t.Errorf("check(%q) accepted, want rejected", in)
		}
		if msg != "通知默认语言不合法，仅支持 zh_CN、en_US、ru_RU 或留空" {
			t.Errorf("check(%q) msg = %q", in, msg)
		}
	}
	if got, ok := normalizeSystemConfigValue("other_item", "  foo "); !ok || got != "  foo " {
		t.Errorf("other item altered: %q %v", got, ok)
	}
	if _, ok := checkSystemConfigValue("other_item", "any"); !ok {
		t.Errorf("other item rejected")
	}
}

func TestNotifyI18nDefaultLangModifyApiReject(t *testing.T) {
	db := notifyI18nSetupDB(t, &model.SystemConfig{})
	cfg := model.SystemConfig{
		BaseOrm:  baseorm.BaseOrm{Id: "1", Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE},
		Item:     waf_service.SystemConfigItemNotifyDefaultLang,
		ItemType: "options",
		Value:    "zh_CN",
	}
	if err := db.Create(&cfg).Error; err != nil {
		t.Fatalf("seed system config: %v", err)
	}
	api := &WafSystemConfigApi{}

	// Невалидное значение отклоняется, значение в БД не меняется.
	// Текст ошибки API не локализуется в PR3, поэтому остаётся китайским при любом X-Lang.
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		r := notifyI18nCall(t, http.MethodPost, "/api/v1/systemconfig/edit", map[string]interface{}{
			"id":    "1",
			"item":  waf_service.SystemConfigItemNotifyDefaultLang,
			"value": "ja_JP",
		}, lang, api.ModifyApi)
		if r.Code == 0 {
			t.Fatalf("%s invalid value accepted", lang)
		}
		if r.Msg != "通知默认语言不合法，仅支持 zh_CN、en_US、ru_RU 或留空" {
			t.Fatalf("%s msg changed: %q", lang, r.Msg)
		}
	}
	var got model.SystemConfig
	if err := db.Where("id = ?", "1").First(&got).Error; err != nil {
		t.Fatalf("reload system config: %v", err)
	}
	if got.Value != "zh_CN" {
		t.Fatalf("invalid edit changed DB value to %q", got.Value)
	}
}
