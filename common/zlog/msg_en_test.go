package zlog

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"unicode"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func collectObserverOutput(logs *observer.ObservedLogs) string {
	var b strings.Builder
	for _, entry := range logs.All() {
		b.WriteString(entry.Message)
		b.WriteByte('\n')
		enc := zapcore.NewMapObjectEncoder()
		for _, f := range entry.Context {
			f.AddTo(enc)
		}
		for k, v := range enc.Fields {
			b.WriteString(k)
			b.WriteByte('=')
			b.WriteString(fmt.Sprintf("%v", v))
			b.WriteByte(' ')
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func TestServerLogSecretMasking(t *testing.T) {
	oldLogger := logger
	defer func() { logger = oldLogger }()

	core, logs := observer.New(zapcore.DebugLevel)
	logger = zap.New(core)

	secrets := []string{
		"SecretPass123",
		"ArgSecret789",
		"ApiKeyVal000",
		"HeaderTok999",
		"CookieValABC",
		"ErrSecret555",
		"FieldPass111",
		"AnyApiKey222",
		"FieldAuth333",
		"InnerPass444",
		"PEMSECRETKEYMATERIAL",
		"InitialPlainPwd99",
	}

	Info("用户登录失败 password=SecretPass123 token=SecretPass123", "password", "ArgSecret789", "apiKey", "ApiKeyVal000", "数量", 3, "条数", 5)
	Error("auth failed Authorization: Bearer HeaderTok999; Cookie: session=CookieValABC; other=1", errors.New("token=ErrSecret555 failed"))
	ErrorCall("request failed",
		zap.String("password", "FieldPass111"),
		zap.Any("apiKey", "AnyApiKey222"),
		zap.String("authorization", "Bearer FieldAuth333"),
		zap.String("error", "failed password=InnerPass444"),
		zap.String("ip", "192.168.1.10"),
	)
	pemText := "-----BEGIN PRIVATE KEY-----\nPEMSECRETKEYMATERIAL\n-----END PRIVATE KEY-----"
	Info("cert load failed: "+pemText, "detail", "初始口令=InitialPlainPwd99")
	Warn("登录失败", "用户名", "admin", "password", "SecretPass123")

	out := collectObserverOutput(logs)
	for _, sec := range secrets {
		if strings.Contains(out, sec) {
			t.Errorf("secret %q leaked in log output:\n%s", sec, out)
		}
	}
	for _, keep := range []string{"192.168.1.10", "count", "***", "***PRIVATE_KEY***"} {
		if !strings.Contains(out, keep) {
			t.Errorf("expected non-secret marker %q missing in log output:\n%s", keep, out)
		}
	}
	if strings.Contains(out, "条数") {
		t.Errorf("known Chinese inter key was not translated:\n%s", out)
	}
}

type logTestCreds struct {
	Host     string `json:"host"`
	Password string `json:"password"`
	ApiKey   string `json:"x-api-key"`
}

func TestMaskTypedStructSliceAndZapField(t *testing.T) {
	creds := []logTestCreds{{Host: "example.com", Password: "PlainPw123", ApiKey: "KeyABC999"}}
	out := sanitizeLogValue(creds)
	flat := ""
	for _, item := range out.([]interface{}) {
		for k, v := range item.(map[string]interface{}) {
			flat += k + "=" + v.(string) + ";"
		}
	}
	for _, secret := range []string{"PlainPw123", "KeyABC999"} {
		if strings.Contains(flat, secret) {
			t.Errorf("typed struct slice leaked %q: %s", secret, flat)
		}
	}
	if !strings.Contains(flat, "example.com") || !strings.Contains(flat, "password=***") {
		t.Errorf("typed struct slice lost safe fields or masking marker: %s", flat)
	}

	oldLogger := logger
	defer func() { logger = oldLogger }()
	core, logs := observer.New(zapcore.DebugLevel)
	logger = zap.New(core)
	Debug("remote config", zap.Any("Http Auth", creds))
	Debug("remote config", zap.Any("config", creds))
	outText := collectObserverOutput(logs)
	for _, secret := range []string{"PlainPw123", "KeyABC999"} {
		if strings.Contains(outText, secret) {
			t.Errorf("Debug(zap.Any) leaked %q: %s", secret, outText)
		}
	}
	if !strings.Contains(outText, "example.com") {
		t.Errorf("Debug(zap.Any) lost non-secret field: %s", outText)
	}
	res := sanitizeZapFields([]zap.Field{zap.Any("Http Auth", creds)})
	if res[0].Key != "Http Auth" || res[0].String != "***" {
		t.Errorf("sensitive field key 'Http Auth' not masked: %+v", res[0])
	}
}

func TestMaskServerLogSecretsInlineForms(t *testing.T) {
	cases := map[string]string{
		`password='my secret value' ok`:     `password='***' ok`,
		`{"password":"jsonpass","u":"bob"}`: `{"password":"***","u":"bob"}`,
		`密码：abc123 完成`:                      `密码：*** 完成`,
		`token="tok with space" next`:       `token="***" next`,
		`api_key: sk-live-999` + " end":     `api_key: ***` + " end",
		`X-Api-Key: keyHdr1234 other=1`:     `X-Api-Key: *** other=1`,
		`X-Key-Id keyidABC rest`:            `X-Key-Id *** rest`,
		`api-key: sk-live-777 end`:          `api-key: *** end`,
		`{"private-key":"privkeyABC"}`:      `{"private-key":"***"}`,
	}
	for in, want := range cases {
		got := maskServerLogSecretsInText(in)
		if got != want {
			t.Errorf("mask(%q) = %q, want %q", in, got, want)
		}
	}
	if got := localizeServerLog("plain ascii log message %s"); got != "plain ascii log message %s" {
		t.Errorf("ASCII fast path changed string: %q", got)
	}
}

func TestServerLogFormatTemplateHelpers(t *testing.T) {
	re, verbs, c0 := buildFormatRegex("任务 %s 执行失败: %v")
	if re == nil || verbs != 2 || c0 != "任务 " {
		t.Fatalf("buildFormatRegex bad result: %v verbs=%d c0=%q", re, verbs, c0)
	}
	m := re.FindStringSubmatch("任务 daily-clean 执行失败: timeout")
	if len(m) != 3 || m[1] != "daily-clean" || m[2] != "timeout" {
		t.Fatalf("unexpected captures: %#v", m)
	}
	got := replaceVerbsSequential("task %s failed: %v", m[1:])
	if got != "task daily-clean failed: timeout" {
		t.Errorf("replaceVerbsSequential = %q", got)
	}
}

func TestServerLogTranslationCoverage(t *testing.T) {
	data, err := os.ReadFile("testdata/zlog_literals_zh.txt")
	if err != nil {
		t.Fatalf("read testdata/zlog_literals_zh.txt failed: %v", err)
	}
	// JSON array keeps literals with significant leading/trailing spaces intact
	// while leaving no trailing whitespace at line ends.
	var lines []string
	if err := json.Unmarshal(data, &lines); err != nil {
		t.Fatalf("parse testdata/zlog_literals_zh.txt as JSON array failed: %v", err)
	}
	total := 0
	for _, line := range lines {
		if line == "" {
			continue
		}
		total++
		en := localizeServerLog(line)
		if strings.TrimSpace(en) == "" {
			t.Errorf("empty English translation for %q", line)
			continue
		}
		for _, r := range en {
			if unicode.Is(unicode.Han, r) {
				t.Errorf("English translation contains Han for %q -> %q", line, en)
				break
			}
		}
	}
	if total < 1000 {
		t.Errorf("expected at least 1000 extracted literals in testdata, got %d", total)
	}
}
