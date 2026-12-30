package waf_service

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/wafupgradenotice"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

var upgradeNoticeHanRe = regexp.MustCompile(`[\x{3400}-\x{4DBF}\x{4E00}-\x{9FFF}]`)

func TestUpgradeNoticeToItemRussianJSON(t *testing.T) {
	notes := wafupgradenotice.All()
	if len(notes) == 0 {
		t.Fatal("expected non-empty built-in upgrade notices")
	}
	var sample wafupgradenotice.Note
	for _, n := range notes {
		if n.ZH.EffectOn != "" && n.ZH.Revert != "" {
			sample = n
			break
		}
	}
	if sample.Id == "" {
		sample = notes[0]
	}
	bean := model.UpgradeNoticeRecord{
		NoticeId: sample.Id,
		Version:  sample.Version,
		Kind:     sample.Kind,
		Level:    sample.Level,
		Status:   model.UpgradeNoticeStatusPending,
	}

	ruItem, ok := toItem(bean, "ru_RU")
	if !ok {
		t.Fatal("toItem(ru_RU) failed")
	}
	wantRu := sample.Text("ru_RU")
	if ruItem.Title != wantRu.Title || ruItem.Detail != wantRu.Detail ||
		ruItem.EffectOn != wantRu.EffectOn || ruItem.EffectOff != wantRu.EffectOff || ruItem.Revert != wantRu.Revert {
		t.Fatalf("toItem(ru_RU) mismatch: %+v vs %+v", ruItem, wantRu)
	}

	buf, err := json.Marshal(ruItem)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(buf, &m); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	for _, key := range []string{"title", "detail", "effect_on", "effect_off", "revert"} {
		if _, exists := m[key]; !exists {
			t.Fatalf("expected JSON key %q in %s", key, string(buf))
		}
	}
	if m["title"] != wantRu.Title {
		t.Fatalf("JSON title = %v, want %s", m["title"], wantRu.Title)
	}
	if ruItem.Title == sample.ZH.Title || upgradeNoticeHanRe.MatchString(ruItem.Title+ruItem.Detail+ruItem.EffectOn+ruItem.EffectOff+ruItem.Revert) {
		t.Fatalf("ru item unexpectedly contains zh text or Han: %+v", ruItem)
	}

	zhItem, _ := toItem(bean, "zh_CN")
	if zhItem.Title != sample.ZH.Title || zhItem.Detail != sample.ZH.Detail {
		t.Fatal("zh_CN item changed")
	}
	enItem, _ := toItem(bean, "en_US")
	if enItem.Title != sample.EN.Title || enItem.Detail != sample.EN.Detail {
		t.Fatal("en_US item changed")
	}
}

func TestUpgradeNoticeDowngradeMessageAndSummaryLang(t *testing.T) {
	zh := downgradeMessageForLang("zh_CN", "v1.3.26", "v1.3.25")
	if !strings.HasPrefix(zh, "检测到降级运行：数据库记录曾经运行过的最高版本是 v1.3.26") {
		t.Fatalf("zh downgrade text changed: %s", zh)
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		msg := downgradeMessageForLang(lang, "v1.3.26", "v1.3.25")
		if !strings.Contains(msg, "v1.3.26") || !strings.Contains(msg, "v1.3.25") || upgradeNoticeHanRe.MatchString(msg) {
			t.Fatalf("downgrade %s invalid: %s", lang, msg)
		}
	}

	upgradeStateMu.Lock()
	oldMsg, oldMax, oldCur := downgradeMessage, downgradeMaxSeen, downgradeCurrentVersion
	downgradeMessage = downgradeMessageForLang("zh_CN", "v1.3.26", "v1.3.25")
	downgradeMaxSeen = "v1.3.26"
	downgradeCurrentVersion = "v1.3.25"
	upgradeStateMu.Unlock()

	oldDB := global.GWAF_LOCAL_DB
	global.GWAF_LOCAL_DB = nil
	defer func() {
		global.GWAF_LOCAL_DB = oldDB
		upgradeStateMu.Lock()
		downgradeMessage, downgradeMaxSeen, downgradeCurrentVersion = oldMsg, oldMax, oldCur
		upgradeStateMu.Unlock()
	}()

	sumRu := WafUpgradeNoticeServiceApp.GetSummary("ru_RU")
	if !sumRu.Downgrade || !strings.Contains(sumRu.DowngradeMsg, "Откат") && !strings.Contains(sumRu.DowngradeMsg, "откат") {
		t.Fatalf("expected ru downgrade message in summary, got: %+v", sumRu)
	}
	if upgradeNoticeHanRe.MatchString(sumRu.DowngradeMsg) {
		t.Fatalf("summary ru downgrade message has Han: %s", sumRu.DowngradeMsg)
	}
	sumZh := WafUpgradeNoticeServiceApp.GetSummary("zh_CN")
	if sumZh.DowngradeMsg != zh {
		t.Fatalf("summary zh downgrade message changed: %s", sumZh.DowngradeMsg)
	}
}
