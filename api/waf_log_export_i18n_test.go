package api

import (
	"strings"
	"testing"
)

func TestLocalizeLogExportAndImportMessages(t *testing.T) {
	for zh := range logExportMessageENRU {
		if got := LocalizeLogExportMessage("zh_CN", zh); got != zh {
			t.Fatalf("zh changed: %q -> %q", zh, got)
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := LocalizeLogExportMessage(lang, zh)
			if got == "" || hasHanInExtraTest(got) {
				t.Errorf("%s still has Han or empty for %q: %q", lang, zh, got)
			}
		}
	}
	enCfg := LocalizeLogExportMessage("en_US", "请在 conf/config.yml 中设置 export_download: true 并重启")
	if !strings.Contains(enCfg, "conf/config.yml") || !strings.Contains(enCfg, "export_download: true") {
		t.Errorf("config hint lost technical identifiers: %q", enCfg)
	}
}
