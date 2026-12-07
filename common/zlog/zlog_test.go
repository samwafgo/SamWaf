package zlog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"
)

func TestInitZLogNonDebugWritesErrorOnce(t *testing.T) {
	oldLogger := logger
	oldBaseCores := baseCores
	oldFileName := FileName
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	tmpDir, err := os.MkdirTemp("", "samwaf-zlog-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		logger = oldLogger
		baseCores = oldBaseCores
		FileName = oldFileName
		_ = os.Chdir(oldWd)
		_ = os.RemoveAll(tmpDir)
	})

	t.Setenv("SamWafIDE", "1")
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatal(err)
	}
	FileName = "test_nondebug.log"

	InitZLog(false, "json")

	if len(baseCores) != 2 {
		t.Fatalf("expected 2 base cores (stdout + single file core), got %d", len(baseCores))
	}

	Info("zlog-info-unique-marker", "k", "v")
	Error("zlog-error-unique-marker", "k", "v")
	_ = logger.Sync()

	logPath := filepath.Join(tmpDir, "logs", FileName)
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file failed: %v", err)
	}
	content := string(data)

	if got := strings.Count(content, "zlog-info-unique-marker"); got != 1 {
		t.Fatalf("expected info log written once, got %d; content:\n%s", got, content)
	}
	if got := strings.Count(content, "zlog-error-unique-marker"); got != 1 {
		t.Fatalf("expected error log written once (no duplicate core), got %d; content:\n%s", got, content)
	}
	// 释放测试用 logger 引用，避免影响其他用例
	logger = zap.NewNop()
}

type testTypedNilErr struct {
	msg string
}

func (e *testTypedNilErr) Error() string {
	return e.msg
}

func TestErrorAndWarnPreserveErrorMessage(t *testing.T) {
	oldLogger := logger
	oldBaseCores := baseCores
	oldFileName := FileName
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	tmpDir, err := os.MkdirTemp("", "samwaf-zlog-err-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		logger = oldLogger
		baseCores = oldBaseCores
		FileName = oldFileName
		_ = os.Chdir(oldWd)
		_ = os.RemoveAll(tmpDir)
	})

	t.Setenv("SamWafIDE", "1")
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatal(err)
	}
	FileName = "test_error_serialize.log"
	InitZLog(false, "json")

	wrappedErr := fmt.Errorf("Redis连接失败 127.0.0.1:6379 : %w", errors.New("NOAUTH Authentication required"))
	var typedNil *testTypedNilErr
	Error("cache-init-failed", "error", wrappedErr)
	Warn("cache-warn", "error", errors.New("warn-detail"), "nil_err", typedNil)
	_ = logger.Sync()

	logPath := filepath.Join(tmpDir, "logs", FileName)
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file failed: %v", err)
	}
	content := string(data)

	if !strings.Contains(content, "NOAUTH Authentication required") {
		t.Fatalf("expected error text in log output, got:\n%s", content)
	}
	if !strings.Contains(content, "warn-detail") {
		t.Fatalf("expected warn error text in log output, got:\n%s", content)
	}
	if !strings.Contains(content, "<nil>") {
		t.Fatalf("expected typed nil error to format safely as <nil>, got:\n%s", content)
	}
	logger = zap.NewNop()
}
