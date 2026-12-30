package api

import (
	"SamWaf/model"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func callNotifyChannelRaw(t *testing.T, target string, body interface{}, lang string, handler func(*gin.Context)) i18nPlainResponse {
	t.Helper()
	gin.SetMode(gin.TestMode)
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if lang != "" {
		req.Header.Set("X-Lang", lang)
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = req
	c.Set("is_openapi", true)
	handler(c)
	var resp i18nPlainResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON response %q: %v", rec.Body.String(), err)
	}
	return resp
}

func TestNotifyChannelLangNormalizeAndInvalidLocalizedAPI(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.NotifyChannel{}, &model.NotifySubscription{})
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

	// Add 'ru' -> 'ru_RU'
	resp := callI18nHandler(t, http.MethodPost, "/notify/channel/add", addBody("ch-ru", "ru"), "ru_RU", api.AddApi)
	if resp.Code != 0 {
		t.Fatalf("add ru code=%d msg=%q", resp.Code, resp.Msg)
	}
	var ch model.NotifyChannel
	if err := db.Where("name = ?", "ch-ru").First(&ch).Error; err != nil {
		t.Fatalf("query added channel: %v", err)
	}
	if ch.Lang != "ru_RU" {
		t.Fatalf("Add lang 'ru' saved %q, want ru_RU", ch.Lang)
	}

	// Edit 'en' -> 'en_US'
	editBody := map[string]interface{}{
		"id": ch.Id, "name": "ch-ru", "type": "dingtalk",
		"webhook_url": "https://example.com/hook", "status": 1, "lang": "en",
	}
	resp = callI18nHandler(t, http.MethodPost, "/notify/channel/edit", editBody, "en_US", api.ModifyApi)
	if resp.Code != 0 {
		t.Fatalf("edit en code=%d msg=%q", resp.Code, resp.Msg)
	}
	if err := db.Where("id = ?", ch.Id).First(&ch).Error; err != nil {
		t.Fatal(err)
	}
	if ch.Lang != "en_US" {
		t.Fatalf("Edit lang 'en' saved %q, want en_US", ch.Lang)
	}

	// Add 'zh' -> 'zh_CN', '' stays ''
	if r := callI18nHandler(t, http.MethodPost, "/notify/channel/add", addBody("ch-zh", "zh"), "zh_CN", api.AddApi); r.Code != 0 {
		t.Fatalf("add zh code=%d msg=%q", r.Code, r.Msg)
	}
	var zhCh model.NotifyChannel
	if err := db.Where("name = ?", "ch-zh").First(&zhCh).Error; err != nil {
		t.Fatal(err)
	}
	if zhCh.Lang != "zh_CN" {
		t.Fatalf("Add lang 'zh' saved %q, want zh_CN", zhCh.Lang)
	}
	if r := callI18nHandler(t, http.MethodPost, "/notify/channel/add", addBody("ch-empty", ""), "", api.AddApi); r.Code != 0 {
		t.Fatalf("add empty code=%d msg=%q", r.Code, r.Msg)
	}
	var emptyCh model.NotifyChannel
	if err := db.Where("name = ?", "ch-empty").First(&emptyCh).Error; err != nil {
		t.Fatal(err)
	}
	if emptyCh.Lang != "" {
		t.Fatalf("Add lang '' saved %q, want empty", emptyCh.Lang)
	}

	// Invalid add: xx / de_DE rejected with localized msg.
	invalidAdd := []struct {
		lang    string
		rawLang string
		zhMsg   bool
	}{
		{"ru_RU", "xx", false},
		{"en_US", "de_DE", false},
		{"zh_CN", "xx", true},
	}
	for _, tc := range invalidAdd {
		r := callNotifyChannelRaw(t, "/notify/channel/add", addBody("bad-"+tc.lang, tc.rawLang), tc.lang, api.AddApi)
		if r.Code == 0 {
			t.Fatalf("add invalid lang %q (%s) accepted", tc.rawLang, tc.lang)
		}
		if !tc.zhMsg && hasHanRune(r.Msg) {
			t.Fatalf("add invalid msg has Han for %s: %q", tc.lang, r.Msg)
		}
		if tc.zhMsg {
			if r.Msg != "参数错误: lang" {
				t.Fatalf("zh invalid msg=%q, want 参数错误: lang", r.Msg)
			}
		} else if r.Msg == "参数错误: lang" || !strings.Contains(r.Msg, "lang") {
			t.Fatalf("%s invalid msg not localized: %q", tc.lang, r.Msg)
		}
		var cnt int64
		db.Model(&model.NotifyChannel{}).Where("name = ?", "bad-"+tc.lang).Count(&cnt)
		if cnt != 0 {
			t.Fatalf("invalid add %q still inserted row", tc.rawLang)
		}
	}

	// Invalid edit: rejected, existing lang untouched.
	for _, tc := range []struct {
		lang    string
		rawLang string
		zhMsg   bool
	}{
		{"ru_RU", "de_DE", false},
		{"en_US", "xx", false},
		{"zh_CN", "de_DE", true},
	} {
		body := map[string]interface{}{
			"id": ch.Id, "name": "ch-ru", "type": "dingtalk",
			"webhook_url": "https://example.com/hook", "status": 1, "lang": tc.rawLang,
		}
		r := callNotifyChannelRaw(t, "/notify/channel/edit", body, tc.lang, api.ModifyApi)
		if r.Code == 0 {
			t.Fatalf("edit invalid lang %q (%s) accepted", tc.rawLang, tc.lang)
		}
		if !tc.zhMsg && hasHanRune(r.Msg) {
			t.Fatalf("edit invalid msg has Han for %s: %q", tc.lang, r.Msg)
		}
		if tc.zhMsg {
			if r.Msg != "参数错误: lang" {
				t.Fatalf("zh invalid edit msg=%q, want 参数错误: lang", r.Msg)
			}
		} else if r.Msg == "参数错误: lang" || !strings.Contains(r.Msg, "lang") {
			t.Fatalf("%s invalid edit msg not localized: %q", tc.lang, r.Msg)
		}
	}
	if err := db.Where("id = ?", ch.Id).First(&ch).Error; err != nil {
		t.Fatal(err)
	}
	if ch.Lang != "en_US" {
		t.Fatalf("invalid edit mutated lang to %q", ch.Lang)
	}
}
