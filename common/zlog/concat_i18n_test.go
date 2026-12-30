package zlog

import (
	"strings"
	"testing"
	"unicode"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func assertNoHanOrUnmapped(t *testing.T, msg string) {
	t.Helper()
	if strings.Contains(msg, "unmapped Chinese template") {
		t.Errorf("message still contains unmapped fallback: %q", msg)
	}
	for _, r := range msg {
		if unicode.Is(unicode.Han, r) {
			t.Errorf("message still contains Han rune %q: %q", r, msg)
			return
		}
	}
}

func TestServerLogConcatTranslationPreservesParams(t *testing.T) {
	oldLogger := logger
	defer func() { logger = oldLogger }()

	core, logs := observer.New(zapcore.DebugLevel)
	logger = zap.New(core)

	Info("log数据库迁移失败详细信息: boom: open /app/data/local_log.db: disk I/O error")
	Warn("[升级] 旧二进制已删除: /app/SamWafLinux64.bak1")
	Info("授权信息还剩余:25天")
	Error("服务端口:8080 客户端IP:10.0.0.1 连接失败: dial tcp 10.0.0.2:5432: timeout after 30s")

	entries := logs.All()
	if len(entries) != 4 {
		t.Fatalf("expected 4 log entries, got %d", len(entries))
	}

	checks := []struct {
		idx  int
		must []string
	}{
		{0, []string{"boom: open /app/data/local_log.db: disk I/O error", "database migration"}},
		{1, []string{"/app/SamWafLinux64.bak1", "upgrade", "deleted"}},
		{2, []string{"25", "remaining", "days"}},
		{3, []string{"8080", "10.0.0.1", "10.0.0.2:5432", "30s"}},
	}
	for _, c := range checks {
		msg := entries[c.idx].Message
		assertNoHanOrUnmapped(t, msg)
		for _, marker := range c.must {
			if !strings.Contains(msg, marker) {
				t.Errorf("entry %d lost %q: %q", c.idx, marker, msg)
			}
		}
	}

	// numbers / IPs must stay in original order
	msg := entries[3].Message
	last := -1
	for _, tok := range []string{"8080", "10.0.0.1", "10.0.0.2:5432", "30s"} {
		idx := strings.Index(msg, tok)
		if idx < 0 || idx <= last {
			t.Errorf("token %q missing or out of order in %q", tok, msg)
			break
		}
		last = idx
	}
}

func TestServerLogMasksBeforeTranslatingHanMessage(t *testing.T) {
	oldLogger := logger
	defer func() { logger = oldLogger }()

	core, logs := observer.New(zapcore.DebugLevel)
	logger = zap.New(core)

	raw := "数据库错误: dial tcp: password=SecretPass123 连接失败"
	Info(raw)

	entries := logs.All()
	if len(entries) != 1 {
		t.Fatalf("expected 1 log entry, got %d", len(entries))
	}
	msg := entries[0].Message
	if strings.Contains(msg, "SecretPass123") {
		t.Fatalf("secret leaked after translation: %q", msg)
	}
	if !strings.Contains(msg, "***") {
		t.Fatalf("masked marker missing: %q", msg)
	}
	if !strings.Contains(msg, "database error") || !strings.Contains(msg, "connection failed") {
		t.Errorf("expected English translation, got %q", msg)
	}
	assertNoHanOrUnmapped(t, msg)

	// Direct pipeline order: mask first, translate second.
	pipelined := localizeServerLog(maskServerLogSecretsInText(raw))
	if strings.Contains(pipelined, "SecretPass123") || !strings.Contains(pipelined, "***") {
		t.Errorf("mask->translate lost masking: %q", pipelined)
	}
}

func TestConcatPhraseDictionaryIsEnglishOnly(t *testing.T) {
	for _, p := range concatPhraseEN {
		if p.zh == "" || strings.TrimSpace(p.en) == "" {
			t.Errorf("empty dictionary entry: %+v", p)
		}
		for _, r := range p.en {
			if unicode.Is(unicode.Han, r) {
				t.Errorf("dictionary value for %q contains Han: %q", p.zh, p.en)
				break
			}
		}
	}
}

func TestTranslateHanPunctuationCollapsesSpaces(t *testing.T) {
	punctCases := map[string]string{
		"，  x":  ", x",
		"。  x":  ". x",
		"：  x":  ": x",
		"；  x":  "; x",
		"、  x":  ", x",
		"！  x":  "! x",
		"？  x":  "? x",
		"，x":    ", x",
		"x，  y": "x, y",
		"x，y":   "x, y",
	}
	for in, want := range punctCases {
		if got := translateHanPunctuation(in); got != want {
			t.Errorf("translateHanPunctuation(%q) = %q, want %q", in, got, want)
		}
	}

	got := localizeServerLog("失败， 连接 err=timeout")
	if got != "failed, connection err=timeout" {
		t.Errorf("localizeServerLog double-space sentence = %q", got)
	}
	if strings.Contains(got, ",  ") {
		t.Errorf("double space after comma remained: %q", got)
	}
	if !strings.Contains(got, "err=timeout") {
		t.Errorf("parameter err=timeout lost: %q", got)
	}
	assertNoHanOrUnmapped(t, got)

	full := localizeServerLog("失败， 连接 err=timeout。  请重试")
	if full != "failed, connection err=timeout. please retry" {
		t.Errorf("localizeServerLog full punctuation sentence = %q", full)
	}
	if strings.Contains(full, ",  ") || strings.Contains(full, ".  ") {
		t.Errorf("double spaces remained after punctuation: %q", full)
	}
}
