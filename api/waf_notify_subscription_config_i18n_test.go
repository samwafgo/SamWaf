package api

import (
	"SamWaf/model"
	"SamWaf/service/waf_service"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

type notifyPreviewData struct {
	Title        string `json:"title"`
	Content      string `json:"content"`
	TemplateUsed string `json:"template_used"`
	IsFallback   bool   `json:"is_fallback"`
}

func decodeNotifyPreview(t *testing.T, resp i18nPlainResponse) notifyPreviewData {
	t.Helper()
	var data notifyPreviewData
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		t.Fatalf("decode preview data %s: %v", string(resp.Data), err)
	}
	return data
}

func TestNotifySubscriptionPreviewLang(t *testing.T) {
	api := &WafNotifySubscriptionApi{}

	for _, lang := range []string{"en_US", "ru_RU"} {
		for _, mt := range waf_service.AllMessageTypes() {
			resp := callI18nHandler(t, http.MethodPost, "/notify/subscription/preview",
				map[string]interface{}{"message_type": mt}, lang, api.PreviewApi)
			data := decodeNotifyPreview(t, resp)
			if data.Title == "" || data.Content == "" {
				t.Fatalf("%s/%s empty preview: %+v", lang, mt, data)
			}
			if hasHanRune(data.Title) || hasHanRune(data.Content) {
				t.Fatalf("%s/%s preview has Han: title=%q content=%q", lang, mt, data.Title, data.Content)
			}
		}
	}

	// zh_CN (and no header) byte-identical to base SampleNotifyEvent/RenderNotifyMessage.
	for _, mt := range waf_service.AllMessageTypes() {
		ev := waf_service.SampleNotifyEvent(mt)
		sub := model.NotifySubscription{MessageType: mt}
		baseTitle, baseContent, baseUsed := waf_service.RenderNotifyMessage(sub, "", ev)
		for _, lang := range []string{"zh_CN", ""} {
			resp := callI18nHandler(t, http.MethodPost, "/notify/subscription/preview",
				map[string]interface{}{"message_type": mt}, lang, api.PreviewApi)
			data := decodeNotifyPreview(t, resp)
			if data.Title != baseTitle || data.Content != baseContent || data.TemplateUsed != baseUsed {
				t.Fatalf("%s/%s diverged from base: got %q/%q/%q want %q/%q/%q",
					lang, mt, data.Title, data.Content, data.TemplateUsed, baseTitle, baseContent, baseUsed)
			}
		}
	}

	// Custom user template survives and renders localized system fields.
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
		resp := callI18nHandler(t, http.MethodPost, "/notify/subscription/preview", map[string]interface{}{
			"message_type":     model.MSG_TYPE_RULE_TRIGGER,
			"channel_type":     "email",
			"title_template":   tplTitle,
			"content_template": tplContent,
		}, lang, api.PreviewApi)
		data := decodeNotifyPreview(t, resp)
		if data.TemplateUsed != model.TemplateUsedCustom {
			t.Fatalf("%s template_used=%q, want custom", lang, data.TemplateUsed)
		}
		if !strings.HasPrefix(data.Title, "Alert: ") || data.Title == "Alert: " {
			t.Fatalf("%s custom title broken: %q", lang, data.Title)
		}
		if hasHanRune(data.Title) || hasHanRune(data.Content) {
			t.Fatalf("%s custom preview has Han: title=%q content=%q", lang, data.Title, data.Content)
		}
		for _, want := range []string{wantOp, wantRule, wantIP} {
			if !strings.Contains(data.Content, want) {
				t.Fatalf("%s custom content lost %q: %q", lang, want, data.Content)
			}
		}
	}

	// Body lang wins over X-Lang when valid; invalid body lang falls back to X-Lang.
	ruResp := callI18nHandler(t, http.MethodPost, "/notify/subscription/preview",
		map[string]interface{}{"message_type": model.MSG_TYPE_RULE_TRIGGER, "lang": "ru"},
		"ru_RU", api.PreviewApi)
	ruData := decodeNotifyPreview(t, ruResp)
	ruOverride := callI18nHandler(t, http.MethodPost, "/notify/subscription/preview",
		map[string]interface{}{"message_type": model.MSG_TYPE_RULE_TRIGGER, "lang": "ru"},
		"en_US", api.PreviewApi)
	ruOverrideData := decodeNotifyPreview(t, ruOverride)
	if ruOverrideData.Title != ruData.Title || ruOverrideData.Content != ruData.Content {
		t.Fatalf("body lang ru did not win over X-Lang en_US: %+v vs %+v", ruOverrideData, ruData)
	}
	enResp := callI18nHandler(t, http.MethodPost, "/notify/subscription/preview",
		map[string]interface{}{"message_type": model.MSG_TYPE_RULE_TRIGGER}, "en_US", api.PreviewApi)
	enData := decodeNotifyPreview(t, enResp)
	badLang := callI18nHandler(t, http.MethodPost, "/notify/subscription/preview",
		map[string]interface{}{"message_type": model.MSG_TYPE_RULE_TRIGGER, "lang": "xx"}, "en_US", api.PreviewApi)
	badLangData := decodeNotifyPreview(t, badLang)
	if badLangData.Title != enData.Title || badLangData.Content != enData.Content {
		t.Fatalf("invalid body lang did not fall back to X-Lang: %+v vs %+v", badLangData, enData)
	}
}
