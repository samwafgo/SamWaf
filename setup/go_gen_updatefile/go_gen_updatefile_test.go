package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveDescription(t *testing.T) {
	got, err := resolveDescription("fallback desc", "")
	if err != nil || got != "fallback desc" {
		t.Fatalf("unexpected fallback: %q, err=%v", got, err)
	}

	tmp := filepath.Join(t.TempDir(), "notes.md")
	content := "<!-- samwaf-lang:zh:start -->\n中文说明\n<!-- samwaf-lang:zh:end -->\n"
	if err := os.WriteFile(tmp, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	got, err = resolveDescription("ignored", tmp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "<!-- samwaf-lang:zh:start -->\n中文说明\n<!-- samwaf-lang:zh:end -->" {
		t.Fatalf("unexpected file desc: %q", got)
	}

	if _, err := resolveDescription("fallback", filepath.Join(t.TempDir(), "missing.md")); err == nil {
		t.Fatalf("expected error for missing file")
	}
}
