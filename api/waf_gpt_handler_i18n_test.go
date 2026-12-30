package api

import (
	"SamWaf/global"
	"SamWaf/model"
	commonresponse "SamWaf/model/common/response"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
)

type gptCapturedRequest struct {
	Path          string
	Method        string
	Authorization string
	Model         string
	Stream        bool
	Messages      []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
}

func callAiGenRuleTestHandler(t *testing.T, lang, intent string) (int, i18nPlainResponse) {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"intent": intent})
	if err != nil {
		t.Fatalf("marshal aigen request: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/wafhost/rule/aigen", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if lang != "" {
		req.Header.Set("X-Lang", lang)
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = req
	c.Set("is_openapi", true)
	(&WafRuleAPi{}).AiGenRuleApi(c)
	var resp i18nPlainResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode aigen response %q: %v", rec.Body.String(), err)
	}
	return rec.Code, resp
}

func TestAiGenRuleApiLocalServerI18n(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const (
		token      = "test-gpt-token-123"
		modelName  = "test-model"
		intentText = "block admin pages except GET"
	)
	ruleText := `rule Rtest01 "Block test" salience 10 {
    when
        MF.URL.Contains("/admin") == true
    then
        RF.Deny();
}`

	var mu sync.Mutex
	var captured gptCapturedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqBody struct {
			Model    string `json:"model"`
			Stream   bool   `json:"stream"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		captured = gptCapturedRequest{
			Path:          r.URL.Path,
			Method:        r.Method,
			Authorization: r.Header.Get("Authorization"),
			Model:         reqBody.Model,
			Stream:        reqBody.Stream,
			Messages:      reqBody.Messages,
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"id":      "x",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   "m",
			"choices": []interface{}{map[string]interface{}{
				"index":         0,
				"message":       map[string]string{"role": "assistant", "content": ruleText},
				"finish_reason": "stop",
			}},
		})
	}))
	t.Cleanup(srv.Close)

	oldURL, oldTok, oldModel := global.GCONFIG_RECORD_GPT_URL, global.GCONFIG_RECORD_GPT_TOKEN, global.GCONFIG_RECORD_GPT_MODEL
	global.GCONFIG_RECORD_GPT_URL = srv.URL
	global.GCONFIG_RECORD_GPT_TOKEN = token
	global.GCONFIG_RECORD_GPT_MODEL = modelName
	t.Cleanup(func() {
		global.GCONFIG_RECORD_GPT_URL = oldURL
		global.GCONFIG_RECORD_GPT_TOKEN = oldTok
		global.GCONFIG_RECORD_GPT_MODEL = oldModel
	})

	cases := []struct {
		lang       string
		wantPrompt string
	}{
		{"zh_CN", ruleGenSystemPromptZH},
		{"en_US", ruleGenSystemPromptEN},
		{"ru_RU", ruleAiKnowledgeEN + ruleGenExplainRussianSuffix},
	}
	for _, tc := range cases {
		t.Run(tc.lang, func(t *testing.T) {
			mu.Lock()
			captured = gptCapturedRequest{}
			mu.Unlock()

			status, resp := callAiGenRuleTestHandler(t, tc.lang, intentText)
			if status != http.StatusOK {
				t.Fatalf("http status = %d, want 200", status)
			}
			if resp.Code != commonresponse.SUCCESS {
				t.Fatalf("code = %d msg=%q body=%s", resp.Code, resp.Msg, string(resp.Data))
			}
			var data struct {
				RuleContent string `json:"rule_content"`
				Valid       bool   `json:"valid"`
				Action      string `json:"action"`
				Error       string `json:"error"`
				Attempts    int    `json:"attempts"`
			}
			if err := json.Unmarshal(resp.Data, &data); err != nil {
				t.Fatalf("decode aigen data %s: %v", string(resp.Data), err)
			}
			if !data.Valid || data.Attempts != 1 || data.Error != "" {
				t.Fatalf("aigen result unexpected: %+v", data)
			}
			if !strings.Contains(data.RuleContent, "RF.Deny();") {
				t.Fatalf("rule_content lost action: %q", data.RuleContent)
			}

			mu.Lock()
			got := captured
			mu.Unlock()
			if got.Path != "/v1/chat/completions" {
				t.Fatalf("LLM path = %q, want /v1/chat/completions", got.Path)
			}
			if got.Method != http.MethodPost {
				t.Fatalf("LLM method = %q, want POST", got.Method)
			}
			if got.Authorization != "Bearer "+token {
				t.Fatalf("Authorization = %q, want Bearer %s", got.Authorization, token)
			}
			if got.Model != modelName {
				t.Fatalf("model = %q, want %q", got.Model, modelName)
			}
			if got.Stream {
				t.Fatalf("callGPTOnce must be non-streaming")
			}
			if len(got.Messages) != 2 {
				t.Fatalf("messages len = %d, want 2: %+v", len(got.Messages), got.Messages)
			}
			if got.Messages[0].Role != "system" {
				t.Fatalf("messages[0].role = %q, want system", got.Messages[0].Role)
			}
			if got.Messages[0].Content != tc.wantPrompt {
				t.Fatalf("%s system prompt mismatch:\n got=%q\nwant=%q", tc.lang, got.Messages[0].Content, tc.wantPrompt)
			}
			if tc.lang != "zh_CN" && strings.ContainsFunc(got.Messages[0].Content, isHanRune) {
				t.Fatalf("%s system prompt contains Han", tc.lang)
			}
			if got.Messages[len(got.Messages)-1].Role != "user" || got.Messages[len(got.Messages)-1].Content != intentText {
				t.Fatalf("%s last message must be user intent: %+v", tc.lang, got.Messages[len(got.Messages)-1])
			}
			switch tc.lang {
			case "zh_CN":
				if got.Messages[0].Content != ruleGenSystemPromptZH {
					t.Fatalf("zh system prompt must be byte-identical to ruleGenSystemPromptZH")
				}
			case "en_US":
				if !strings.Contains(got.Messages[0].Content, "Output ONLY the rule text") ||
					strings.Contains(got.Messages[0].Content, "ВАЖНО") ||
					strings.Contains(got.Messages[0].Content, "русском") {
					t.Fatalf("en system prompt has wrong directive: %q", got.Messages[0].Content)
				}
			case "ru_RU":
				for _, part := range []string{"русском языке", "grule", "не переводи", "MF.SRC_IP", "RF.Deny();"} {
					if !strings.Contains(got.Messages[0].Content, part) {
						t.Errorf("ru system prompt missing %q", part)
					}
				}
			}
		})
	}
}

func TestCallGPTOnceErrorsAndHandlerLocalization(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const (
		token      = "test-gpt-token-123"
		modelName  = "test-model"
		intentText = "block admin pages"
	)

	oldURL, oldTok, oldModel := global.GCONFIG_RECORD_GPT_URL, global.GCONFIG_RECORD_GPT_TOKEN, global.GCONFIG_RECORD_GPT_MODEL
	t.Cleanup(func() {
		global.GCONFIG_RECORD_GPT_URL = oldURL
		global.GCONFIG_RECORD_GPT_TOKEN = oldTok
		global.GCONFIG_RECORD_GPT_MODEL = oldModel
	})
	global.GCONFIG_RECORD_GPT_TOKEN = token
	global.GCONFIG_RECORD_GPT_MODEL = modelName

	checkHandlerErrorsNoHan := func(t *testing.T, lang string) {
		t.Helper()
		status, resp := callAiGenRuleTestHandler(t, lang, intentText)
		if status != http.StatusOK {
			t.Fatalf("%s http status = %d, want 200 (API error is in body code)", lang, status)
		}
		if resp.Code != commonresponse.ERROR {
			t.Fatalf("%s code = %d, want %d (msg=%q)", lang, resp.Code, commonresponse.ERROR, resp.Msg)
		}
		if strings.TrimSpace(resp.Msg) == "" {
			t.Fatalf("%s empty error msg", lang)
		}
		if hasHanInExtraTest(resp.Msg) {
			t.Fatalf("%s user-facing error msg still has Han: %q", lang, resp.Msg)
		}
	}

	errorCases := []struct {
		name string
		body string
		code int
	}{
		{"http-500-error", `{"error":"boom"}`, http.StatusInternalServerError},
		{"bad-json", `{not-json`, http.StatusOK},
		{"empty-choices", `{"choices":[]}`, http.StatusOK},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			global.GCONFIG_RECORD_GPT_URL = srv.URL
			global.GCONFIG_RECORD_GPT_TOKEN = token
			global.GCONFIG_RECORD_GPT_MODEL = modelName

			out, err := callGPTOnce([]model.GptMessage{{Role: "user", Content: intentText}})
			if err == nil {
				t.Fatalf("callGPTOnce(%s) succeeded with %q, want error", tc.name, out)
			}
			if out != "" {
				t.Fatalf("callGPTOnce(%s) out = %q, want empty on error", tc.name, out)
			}
			for _, lang := range []string{"ru_RU", "en_US"} {
				checkHandlerErrorsNoHan(t, lang)
			}
		})
	}

	t.Run("network-error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		url := srv.URL
		srv.Close()
		global.GCONFIG_RECORD_GPT_URL = url
		global.GCONFIG_RECORD_GPT_TOKEN = token
		global.GCONFIG_RECORD_GPT_MODEL = modelName

		out, err := callGPTOnce([]model.GptMessage{{Role: "user", Content: intentText}})
		if err == nil {
			t.Fatalf("callGPTOnce on closed server succeeded with %q, want error", out)
		}
		for _, lang := range []string{"ru_RU", "en_US"} {
			checkHandlerErrorsNoHan(t, lang)
		}
	})
}
