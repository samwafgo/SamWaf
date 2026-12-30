package api

import (
	"SamWaf/global"
	"SamWaf/model"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGetRuleAiPromptLanguages(t *testing.T) {
	if got := GetRuleAiPrompt("zh_CN"); got != ruleAiPromptZH {
		t.Errorf("zh_CN GetRuleAiPrompt must equal original ruleAiPromptZH")
	}
	en := GetRuleAiPrompt("en_US")
	if !strings.Contains(en, ruleAiPromptEN) || !strings.Contains(en, "write the rule description and explanation in English.") {
		t.Errorf("en_US GetRuleAiPrompt missing English base or directive")
	}
	wantRUSuffix := "\n\nВАЖНО: пояснение правила, описание и все комментарии для пользователя пиши на русском языке. Имена полей, операторы, коды правил и синтаксис grule не переводи.\n"
	ru := GetRuleAiPrompt("ru_RU")
	if ru != ruleAiPromptEN+wantRUSuffix {
		t.Errorf("ru_RU GetRuleAiPrompt mismatch: suffix=%q", ru[len(ruleAiPromptEN):])
	}
	if !strings.Contains(ru, "MF.SRC_IP") || !strings.Contains(ru, "RF.Deny();") || !strings.Contains(ru, "grule") {
		t.Errorf("ru_RU prompt must preserve English grule identifiers and RF calls")
	}
}

func TestRuleGenSystemPromptForLang(t *testing.T) {
	if got := ruleGenSystemPromptForLang("zh_CN"); got != ruleGenSystemPromptZH {
		t.Errorf("zh system prompt changed")
	}
	if got := ruleGenSystemPromptForLang("en_US"); got != ruleGenSystemPromptEN {
		t.Errorf("en system prompt should be existing English knowledge")
	}
	ru := ruleGenSystemPromptForLang("ru_RU")
	if !strings.Contains(ru, "ВАЖНО: описание правила") || !strings.Contains(ru, "ТОЛЬКО текст правила") || !strings.Contains(ru, "grule") {
		t.Errorf("ru system prompt must require Russian rule description inside the rule and forbid text outside it")
	}
}

func TestGptSystemPromptBySceneLang(t *testing.T) {
	wantRUStrict := "Всегда отвечай на русском языке (коды, заголовки, URL, payload и названия правил можно приводить в оригинале)."
	for _, scene := range []string{GptSceneSecurityLog, GptSceneOwaspRule, GptSceneGeneral, "unknown"} {
		zh := gptSystemPromptBySceneLang(scene, "zh_CN")
		if zh != gptSystemPromptByScene(scene) {
			t.Errorf("zh prompt for scene %q changed from base", scene)
		}
		en := gptSystemPromptBySceneLang(scene, "en_US")
		if !strings.Contains(en, "Always answer in English.") || hasHanInExtraTest(en) {
			t.Errorf("en prompt for scene %q must contain Always answer in English. and 0 Han", scene)
		}
		ru := gptSystemPromptBySceneLang(scene, "ru_RU")
		if !strings.Contains(ru, wantRUStrict) || hasHanInExtraTest(ru) {
			t.Errorf("ru prompt for scene %q must contain exact Russian directive and 0 Han", scene)
		}
	}
	if got := gptSystemPromptBySceneLang("unknown", "ru_RU"); got != gptSystemPromptGeneralRU {
		t.Errorf("unknown scene must fall back to general RU prompt")
	}
}

func TestLocalizeGptTextAndRetryPrompt(t *testing.T) {
	raws := []string{
		"尚未配置AI密钥，请点击【AI 参数设置】填写接口地址/模型/密钥后再使用。",
		"对话请求解析失败：invalid character",
		"访问报错Post \"https://api.example.com/v1/chat/completions\": context deadline exceeded",
		"解析AI响应失败",
		"AI未返回内容",
		"AI 请求失败: 解析AI响应失败",
		"必须且只能生成一条规则",
		"规则语法有误: syntax error near MF",
	}
	for _, raw := range raws {
		if got := localizeGptText("zh_CN", raw); got != raw {
			t.Errorf("zh localizeGptText changed %q -> %q", raw, got)
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeGptText(lang, raw)
			if got == "" || hasHanInExtraTest(got) {
				t.Errorf("%s localizeGptText(%q) = %q (empty or has Han)", lang, raw, got)
			}
		}
	}
	ruErr := localizeGptText("ru_RU", "AI 请求失败: 解析AI响应失败")
	if !strings.Contains(ruErr, "ответ AI") {
		t.Errorf("ru nested error lost detail: %q", ruErr)
	}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		r := ruleFixRetryPrompt(lang, "err")
		if !strings.Contains(r, "err") || !strings.Contains(r, "RF.Deny();") {
			t.Errorf("retry prompt for %s lost technical hint: %q", lang, r)
		}
	}
}

func TestCallGPTOnceLocalServer(t *testing.T) {
	oldURL := global.GCONFIG_RECORD_GPT_URL
	oldTok := global.GCONFIG_RECORD_GPT_TOKEN
	oldModel := global.GCONFIG_RECORD_GPT_MODEL
	defer func() {
		global.GCONFIG_RECORD_GPT_URL = oldURL
		global.GCONFIG_RECORD_GPT_TOKEN = oldTok
		global.GCONFIG_RECORD_GPT_MODEL = oldModel
	}()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.Error(w, "wrong path", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"content":"rule RTest \"x\" salience 10 { when true then RF.Deny(); }"}}]}`)
	}))
	defer srv.Close()
	global.GCONFIG_RECORD_GPT_URL = srv.URL
	global.GCONFIG_RECORD_GPT_TOKEN = "test-local-token"
	global.GCONFIG_RECORD_GPT_MODEL = "test-model"

	got, err := callGPTOnce([]model.GptMessage{{Role: "user", Content: "test"}})
	if err != nil || !strings.Contains(got, "RF.Deny();") {
		t.Fatalf("callGPTOnce against local httptest server failed: out=%q err=%v", got, err)
	}
}
