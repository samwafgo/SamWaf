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
	"strings"
	"testing"
	"unicode"

	"github.com/gin-gonic/gin"
)

func hanInNotifyLangTest(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestNotifyDefaultLangNormalizeAndValidate(t *testing.T) {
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
	// Другие items не затрагиваются normalize/check.
	if got, ok := normalizeSystemConfigValue("other_item", "  foo "); !ok || got != "  foo " {
		t.Errorf("other item altered: %q %v", got, ok)
	}
	if _, ok := checkSystemConfigValue("other_item", "any"); !ok {
		t.Errorf("other item rejected")
	}
}

func TestNotifyDefaultLangModifyApiInvalidValueLocalized(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := setupI18nHandlerDB(t, &model.SystemConfig{})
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
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		body, _ := json.Marshal(map[string]interface{}{
			"id":    "1",
			"item":  waf_service.SystemConfigItemNotifyDefaultLang,
			"value": "ja_JP",
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/systemconfig/edit", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Lang", lang)
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = req
		c.Set("is_openapi", true)
		api.ModifyApi(c)
		var out map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s decode %q: %v", lang, rec.Body.String(), err)
		}
		msg, _ := out["msg"].(string)
		if lang == "zh_CN" {
			if msg != "通知默认语言不合法，仅支持 zh_CN、en_US、ru_RU 或留空" {
				t.Fatalf("zh msg changed: %q", msg)
			}
		} else {
			if msg == "" || hanInNotifyLangTest(msg) || msg == "Operation failed" || msg == "Не удалось выполнить операцию" {
				t.Fatalf("%s msg bad: %q", lang, msg)
			}
			for _, keep := range []string{"zh_CN", "en_US", "ru_RU"} {
				if !strings.Contains(msg, keep) {
					t.Errorf("%s msg lost %q: %q", lang, keep, msg)
				}
			}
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
