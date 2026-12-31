package wafupgradenotice

import (
	"regexp"
	"strings"
	"testing"
)

var hanRuneRe = regexp.MustCompile(`[\x{3400}-\x{4DBF}\x{4E00}-\x{9FFF}]`)

func TestUpgradeNotesRussianAll(t *testing.T) {
	notes, err := ParseAll()
	if err != nil {
		t.Fatalf("ParseAll failed: %v", err)
	}
	if len(notes) < 83 {
		t.Fatalf("expected at least 83 notes in YAML, got %d", len(notes))
	}
	if got := len(All()); got != len(notes) {
		t.Fatalf("expected All() to keep all %d valid notes, got %d (LoadError=%v)", len(notes), got, LoadError())
	}

	fields := func(txt Text) map[string]string {
		return map[string]string{
			"title":      txt.Title,
			"detail":     txt.Detail,
			"effect_on":  txt.EffectOn,
			"effect_off": txt.EffectOff,
			"revert":     txt.Revert,
		}
	}

	for _, n := range notes {
		enFields := fields(n.EN)
		zhFields := fields(n.ZH)
		for k, v := range enFields {
			if hanRuneRe.MatchString(v) {
				t.Errorf("[%s] en.%s contains Han characters", n.Id, k)
			}
		}

		// zh_CN and en_US remain unchanged
		if got := n.Text("zh_CN"); got != n.ZH {
			t.Errorf("[%s] Text(zh_CN) != ZH", n.Id)
		}
		if got := n.Text("zh"); got != n.ZH {
			t.Errorf("[%s] Text(zh) != ZH", n.Id)
		}
		if got := n.Text("en_US"); got != n.EN {
			t.Errorf("[%s] Text(en_US) != EN", n.Id)
		}

		// 强制护栏：每条升级须知都必须同步补齐 i18n.ru，防止发版遗漏俄语导致三语不同步
		ru, hasRu := n.I18n["ru"]
		if !hasRu {
			t.Errorf("[%s] missing i18n.ru (all upgrade notes must include zh/en/i18n.ru)", n.Id)
			continue
		}
		ruFields := fields(ru)
		for k, v := range ruFields {
			if hanRuneRe.MatchString(v) {
				t.Errorf("[%s] ru.%s contains Han characters", n.Id, k)
			}
			if (strings.TrimSpace(enFields[k]) != "" || strings.TrimSpace(zhFields[k]) != "") && strings.TrimSpace(v) == "" {
				t.Errorf("[%s] ru.%s must not be empty", n.Id, k)
			}
		}

		// ru / ru_RU / ru-RU,ru;q=0.9 must return exact Russian without Han or Chinese fallback
		for _, lang := range []string{"ru", "ru_RU", "ru-RU", "ru-RU,ru;q=0.9"} {
			got := n.Text(lang)
			if got != ru {
				t.Errorf("[%s] Text(%s) mismatch: got %+v, want %+v", n.Id, lang, got, ru)
			}
			gotFields := fields(got)
			for k, v := range gotFields {
				if hanRuneRe.MatchString(v) {
					t.Errorf("[%s] Text(%s).%s contains Han", n.Id, lang, k)
				}
			}
			if strings.TrimSpace(n.ZH.Title) != "" && got.Title == n.ZH.Title {
				t.Errorf("[%s] Text(%s) returned zh title", n.Id, lang)
			}
		}
	}
}

func TestNoteTextRussianNeverFallsBackToChinese(t *testing.T) {
	n := Note{
		ZH: Text{Title: "中文标题", Detail: "中文详情"},
		EN: Text{Title: "English title", Detail: "English detail text"},
		I18n: map[string]Text{
			"ru": {Title: "Русский заголовок"},
		},
	}
	// ru без detail откатывается на en detail, а не на zh detail
	got := n.Text("ru_RU")
	if got.Title != "Русский заголовок" || got.Detail != "English detail text" {
		t.Fatalf("unexpected ru fallback: %+v", got)
	}
	// неизвестный язык тоже не должен отдавать китайский
	gotFr := n.Text("fr")
	if gotFr.Title != "English title" || gotFr.Detail != "English detail text" {
		t.Fatalf("unexpected fr fallback: %+v", gotFr)
	}
}
