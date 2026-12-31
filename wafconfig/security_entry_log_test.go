package wafconfig

import (
	"SamWaf/global"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func captureSecurityEntryStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	callErr := fn()
	_ = w.Close()
	os.Stdout = old
	out, readErr := io.ReadAll(r)
	_ = r.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	return string(out), callErr
}

func TestUpdateSecurityEntryDoesNotLogSecretPath(t *testing.T) {
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Cleanup(func() { _ = os.Chdir(oldWd) })
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SamWafIDE", "1")

	priorEnable := global.GWAF_SECURITY_ENTRY_ENABLE
	priorPath := global.GWAF_SECURITY_ENTRY_PATH
	t.Cleanup(func() {
		global.GWAF_SECURITY_ENTRY_ENABLE = priorEnable
		global.GWAF_SECURITY_ENTRY_PATH = priorPath
	})

	out, callErr := captureSecurityEntryStdout(t, func() error {
		return UpdateSecurityEntry(true, "")
	})
	if callErr != nil {
		t.Fatalf("UpdateSecurityEntry(generated): %v", callErr)
	}
	cfg := viper.New()
	cfg.SetConfigFile(filepath.Join(dir, "conf", "config.yml"))
	if err := cfg.ReadInConfig(); err != nil {
		t.Fatalf("read generated config: %v", err)
	}
	generated := cfg.GetString("security.entry_path")
	if generated == "" {
		t.Fatal("generated security.entry_path is empty")
	}
	if strings.Contains(out, generated) {
		t.Fatalf("stdout leaked generated entry_path %q: %q", generated, out)
	}
	if !strings.Contains(out, "Security path entry enabled; access code generated and stored in conf/config.yml security.entry_path") {
		t.Fatalf("stdout missing English generated message: %q", out)
	}
	if strings.Contains(out, "安全路径已启用") {
		t.Fatalf("stdout still contains Chinese path message: %q", out)
	}

	custom := "custom-secret-path-r31"
	out, callErr = captureSecurityEntryStdout(t, func() error {
		return UpdateSecurityEntry(true, custom)
	})
	if callErr != nil {
		t.Fatalf("UpdateSecurityEntry(custom): %v", callErr)
	}
	if strings.Contains(out, custom) {
		t.Fatalf("stdout leaked custom entry_path %q: %q", custom, out)
	}
	if !strings.Contains(out, "security entry config updated: enable=true (path stored in conf/config.yml security.entry_path)") {
		t.Fatalf("stdout missing updated message: %q", out)
	}
}
