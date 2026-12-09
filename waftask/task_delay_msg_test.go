package waftask

import "testing"

func TestParseUpgradeDelayAttach(t *testing.T) {
	t.Run("standard upgrade message with bilingual markdown", func(t *testing.T) {
		body := "<!-- samwaf-lang:zh:start -->\n### 中文\n<!-- samwaf-lang:zh:end -->\n<!-- samwaf-lang:en:start -->\n### English\n<!-- samwaf-lang:en:end -->"
		raw := "升级成功，当前版本为：v1.3.25-beta.15 版本说明:" + body
		got := parseUpgradeDelayAttach(raw)
		if got == nil {
			t.Fatalf("expected non-nil attach")
		}
		if got["version"] != "v1.3.25-beta.15" {
			t.Fatalf("unexpected version: %q", got["version"])
		}
		if got["release_notes"] != body {
			t.Fatalf("unexpected release_notes: %q", got["release_notes"])
		}
	})

	t.Run("upgrade message without desc separator", func(t *testing.T) {
		got := parseUpgradeDelayAttach("升级成功，当前版本为：v1.3.26")
		if got == nil || got["version"] != "v1.3.26" || got["release_notes"] != "" {
			t.Fatalf("unexpected result: %#v", got)
		}
	})

	t.Run("non-upgrade message returns nil", func(t *testing.T) {
		if got := parseUpgradeDelayAttach("普通系统通知"); got != nil {
			t.Fatalf("expected nil, got %#v", got)
		}
	})
}
