package zlog

import (
	"errors"
	"fmt"
	"strings"
	"testing"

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

func TestMaskServerLogSecretsURLAndCompositeKeys(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"postgres://u:SecretUrlPw@db:5432/x", "postgres://u:***@db:5432/x"},
		{"redis://:SecretPass99@127.0.0.1:6379/0", "redis://:***@127.0.0.1:6379/0"},
		{"amqp://:pass123@mq:5672", "amqp://:***@mq:5672"},
		{"http://example.com:8080/api", "http://example.com:8080/api"},
		{"http://host:8080/path", "http://host:8080/path"},
		{"https://example.com:443/path", "https://example.com:443/path"},
		{"https://example.com/path:a@b", "https://example.com/path:a@b"},
		{"1.2.3.4:5432", "1.2.3.4:5432"},
		{"smtp_password=S3cr3t1", "smtp_password=***"},
		{"gpt_token=S3cr3t2", "gpt_token=***"},
		{"secret_key=S3cr3t3", "secret_key=***"},
		{"aes_key=S3cr3t4", "aes_key=***"},
		{"encrypt_key=S3cr3t5", "encrypt_key=***"},
		{"zerossl_eab_hmac_key=S3cr3t6", "zerossl_eab_hmac_key=***"},
		{"telegram_bot_token=S3cr3t7", "telegram_bot_token=***"},
		{"monkey=banana", "monkey=banana"},
		{"passport=1234", "passport=1234"},
		{"keyboard layout", "keyboard layout"},
	}
	for _, c := range cases {
		got := maskServerLogSecretsInText(c.in)
		if got != c.want {
			t.Errorf("mask(%q) = %q, want %q", c.in, got, c.want)
		}
	}

	urlMasked := maskServerLogSecretsInText("postgres://u:SecretUrlPw@db:5432/x")
	if strings.Contains(urlMasked, "SecretUrlPw") ||
		!strings.Contains(urlMasked, "postgres://u:") ||
		!strings.Contains(urlMasked, "@db:5432") {
		t.Errorf("URL credential masking broke shape: %q", urlMasked)
	}
	for _, sec := range []string{"S3cr3t1", "S3cr3t2", "S3cr3t3", "S3cr3t4", "S3cr3t5", "S3cr3t6", "S3cr3t7"} {
		for _, c := range cases {
			if strings.Contains(maskServerLogSecretsInText(c.in), sec) {
				t.Errorf("composite key secret %q leaked in %q", sec, c.in)
			}
		}
	}
	if maskServerLogSecretsInText("request ok status=200") != "request ok status=200" {
		t.Errorf("plain ASCII line changed by secret mask")
	}
}

type testSecretStringer struct{}

func (testSecretStringer) String() string { return "token=SecretStringer99" }

type testSecretStruct struct {
	Host     string `json:"host"`
	Password string `json:"password"`
	Token    string `json:"token"`
}

func TestMaskZapFieldsAnyStringerBinary(t *testing.T) {
	oldLogger := logger
	defer func() { logger = oldLogger }()

	core, logs := observer.New(zapcore.DebugLevel)
	logger = zap.New(core)

	DebugCall("fields test",
		zap.Any("cfg", map[string]interface{}{
			"user":     "bob",
			"password": "SecretMap11",
			"nested":   map[string]string{"token": "SecretMap22"},
		}),
		zap.Any("creds", testSecretStruct{Host: "example.com", Password: "SecretStruct33", Token: "SecretStruct44"}),
		zap.Stringer("stringer", testSecretStringer{}),
		zap.Any("any_stringer", testSecretStringer{}),
		zap.Binary("bin", []byte("password=SecretBin55")),
		zap.Any("raw_bytes", []byte("password=SecretBin66")),
		zap.String("plain", "hello"),
	)

	out := collectObserverOutput(logs)
	for _, sec := range []string{
		"SecretMap11", "SecretMap22", "SecretStruct33", "SecretStruct44",
		"SecretStringer99", "SecretBin55", "SecretBin66",
	} {
		if strings.Contains(out, sec) {
			t.Errorf("secret %q leaked from zap field: %s", sec, out)
		}
	}
	for _, keep := range []string{"bob", "example.com", "***", "hello"} {
		if !strings.Contains(out, keep) {
			t.Errorf("expected marker %q missing in field output: %s", keep, out)
		}
	}
}

func TestEveryExportedLogFuncMasksSecret(t *testing.T) {
	oldLogger := logger
	defer func() { logger = oldLogger }()

	core, logs := observer.New(zapcore.DebugLevel)
	logger = zap.New(core)

	const secret = "AllExportedSecret99"
	Info("info token="+secret, "password", secret)
	InfoCall("infocall token="+secret, zap.String("token", secret))
	Debug("debug token="+secret, "api_key", secret)
	DebugCall("debugcall token="+secret, zap.String("password", secret))
	Warn("warn token="+secret, "secret_key", secret)
	WarnCall("warncall token="+secret, zap.String("access_key", secret))
	WarnFields("warnfields token="+secret, zap.String("encrypt_key", secret))
	Error("error token="+secret, "aes_key", secret)
	ErrorCall("errorcall token="+secret, zap.String("hmac", secret))

	entries := logs.All()
	if len(entries) != 9 {
		t.Fatalf("expected 9 log entries, got %d", len(entries))
	}
	out := collectObserverOutput(logs)
	if strings.Contains(out, secret) {
		t.Fatalf("secret leaked from exported log function:\n%s", out)
	}
	if !strings.Contains(out, "***") {
		t.Errorf("masking marker missing:\n%s", out)
	}
}

func TestDisabledLogLevelSkipsWork(t *testing.T) {
	oldLogger := logger
	defer func() { logger = oldLogger }()

	core, logs := observer.New(zapcore.WarnLevel)
	logger = zap.New(core)

	Debug("debug password=SecretDebug99", "token", "SecretDebugField99")
	if n := len(logs.All()); n != 0 {
		t.Fatalf("Debug wrote %d entries at Warn level", n)
	}
	// Info is also below Warn on this core; must stay silent, not panic.
	Info("info password=SecretInfo99")
	if n := len(logs.All()); n != 0 {
		t.Fatalf("Info wrote %d entries at Warn level", n)
	}

	Warn("warn token=SecretWarn99")
	entries := logs.All()
	if len(entries) != 1 {
		t.Fatalf("expected 1 warn entry, got %d", len(entries))
	}
	if strings.Contains(entries[0].Message, "SecretWarn99") {
		t.Fatalf("warn message leaked secret: %q", entries[0].Message)
	}

	// Enabled Info must still mask.
	coreInfo, logsInfo := observer.New(zapcore.InfoLevel)
	logger = zap.New(coreInfo)
	Info("info password=SecretInfo99")
	infoEntries := logsInfo.All()
	if len(infoEntries) != 1 {
		t.Fatalf("expected 1 info entry, got %d", len(infoEntries))
	}
	if strings.Contains(infoEntries[0].Message, "SecretInfo99") || !strings.Contains(infoEntries[0].Message, "***") {
		t.Errorf("enabled Info did not mask: %q", infoEntries[0].Message)
	}
}

func TestMaskURLCredentialsWithoutUserThroughPublicFunctions(t *testing.T) {
	oldLogger := logger
	defer func() { logger = oldLogger }()

	core, logs := observer.New(zapcore.DebugLevel)
	logger = zap.New(core)

	Info("dial redis://:SecretMsg77@127.0.0.1:6379/0 failed")
	Info("redis connect failed", "dsn", "redis://:SecretPass99@127.0.0.1:6379/0")
	Error("connect failed", errors.New("dial amqp://:pass123@mq:5672 refused"))
	InfoCall("connect failed", zap.String("url", "redis://:SecretCall88@127.0.0.1:6379/0"))

	entries := logs.All()
	if len(entries) != 4 {
		t.Fatalf("expected 4 log entries, got %d", len(entries))
	}
	out := collectObserverOutput(logs)
	for _, sec := range []string{"SecretMsg77", "SecretPass99", "pass123", "SecretCall88"} {
		if strings.Contains(out, sec) {
			t.Errorf("url credential secret %q leaked:\n%s", sec, out)
		}
	}
	for _, want := range []string{
		"dial redis://:***@127.0.0.1:6379/0 failed",
		"redis://:***@127.0.0.1:6379/0",
		"dial amqp://:***@mq:5672 refused",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected masked URL %q missing:\n%s", want, out)
		}
	}
}
