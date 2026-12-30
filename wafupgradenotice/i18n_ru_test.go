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
	if len(notes) != 83 {
		t.Fatalf("expected 82 notes in YAML, got %d", len(notes))
	}
	if got := len(All()); got != 83 {
		t.Fatalf("expected All() to keep 82 valid notes, got %d (LoadError=%v)", got, LoadError())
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
		ru, ok := n.I18n["ru"]
		if !ok {
			t.Errorf("[%s] missing i18n.ru", n.Id)
			continue
		}
		ruFields := fields(ru)
		enFields := fields(n.EN)
		zhFields := fields(n.ZH)
		for k, v := range enFields {
			if hanRuneRe.MatchString(v) {
				t.Errorf("[%s] en.%s contains Han characters", n.Id, k)
			}
		}
		for k, v := range ruFields {
			if hanRuneRe.MatchString(v) {
				t.Errorf("[%s] ru.%s contains Han characters", n.Id, k)
			}
			if (strings.TrimSpace(enFields[k]) != "" || strings.TrimSpace(zhFields[k]) != "") && strings.TrimSpace(v) == "" {
				t.Errorf("[%s] ru.%s must not be empty", n.Id, k)
			}
		}

		// zh_CN и en_US не меняются
		if got := n.Text("zh_CN"); got != n.ZH {
			t.Errorf("[%s] Text(zh_CN) != ZH", n.Id)
		}
		if got := n.Text("zh"); got != n.ZH {
			t.Errorf("[%s] Text(zh) != ZH", n.Id)
		}
		if got := n.Text("en_US"); got != n.EN {
			t.Errorf("[%s] Text(en_US) != EN", n.Id)
		}

		// ru / ru_RU / ru-RU,ru;q=0.9 возвращают русский без Han и без fallback на китайский
		for _, lang := range []string{"ru", "ru_RU", "ru-RU", "ru-RU,ru;q=0.9"} {
			got := n.Text(lang)
			if got != ru {
				t.Errorf("[%s] Text(%s) did not return exact ru text", n.Id, lang)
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
