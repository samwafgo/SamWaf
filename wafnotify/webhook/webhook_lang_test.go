package webhook

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode"
)

func hasHanWebhookTest(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestWebhookSampleAndPayloadLang(t *testing.T) {
	zhSample := sampleMessageForLang("zh_CN")
	if zhSample.Title != "SamWaf 测试通知" || zhSample.Content != "这是一条用于校验模板的样例正文" || zhSample.MessageTypeName != "规则触发" {
		t.Fatalf("zh sample changed: %+v", zhSample)
	}
	if sampleMessage() != zhSample {
		t.Fatal("legacy sampleMessage() diverged from zh")
	}

	for _, lang := range []string{"en_US", "ru_RU"} {
		msg := sampleMessageForLang(lang)
		if msg.Title == zhSample.Title || hasHanWebhookTest(msg.Title+msg.Content+msg.MessageTypeName) {
			t.Fatalf("%s sample not localized: %+v", lang, msg)
		}
		// MessageType code 不翻译
		if msg.MessageType != "rule_trigger" {
			t.Fatalf("%s message type code changed: %q", lang, msg.MessageType)
		}
	}

	// 默认报文与自定义模板：JSON 键保持不变
	w := &WebhookNotifier{Config: Config{ContentType: "application/json"}}
	msg := sampleMessageForLang("ru_RU")
	raw, err := w.RenderBody(msg)
	if err != nil {
		t.Fatalf("RenderBody default failed: %v", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("default body not valid JSON: %v (%s)", err, string(raw))
	}
	for _, key := range []string{"title", "content", "time", "message_type", "message_type_name", "severity", "server_name"} {
		if _, ok := m[key]; !ok {
			t.Fatalf("default webhook body missing JSON key %q: %s", key, string(raw))
		}
	}
	if m["title"] != msg.Title || m["message_type"] != "rule_trigger" {
		t.Fatalf("unexpected webhook values: %s", string(raw))
	}

	wCustom := &WebhookNotifier{Config: Config{
		ContentType:  "application/json",
		BodyTemplate: `{"title":"{{.Title}}","message_type":"{{.MessageType}}","message_type_name":"{{.MessageTypeName}}"}`,
	}}
	rawCustom, err := wCustom.RenderBody(msg)
	if err != nil {
		t.Fatalf("RenderBody custom failed: %v", err)
	}
	var mc map[string]interface{}
	if err := json.Unmarshal(rawCustom, &mc); err != nil {
		t.Fatalf("custom body invalid JSON: %v (%s)", err, string(rawCustom))
	}
	if mc["title"] != msg.Title || mc["message_type"] != "rule_trigger" || mc["message_type_name"] != "Срабатывание правила" || strings.Contains(string(rawCustom), "规则触发") {
		t.Fatalf("custom body unexpected: %s", string(rawCustom))
	}
}
