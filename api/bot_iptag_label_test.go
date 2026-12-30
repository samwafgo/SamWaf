package api

import (
	"SamWaf/model"
	"SamWaf/utils"
	"reflect"
	"strings"
	"testing"
)

func TestLocalizeAllIPTagsBotFakeName(t *testing.T) {
	all := []model.AllIPTag{{Label: "伪装Google爬虫 (6)", Value: "伪装Google爬虫", Count: 6}}

	ru := LocalizeAllIPTagsForAPI(utils.LangRU, all)
	if ru[0].Value != "伪装Google爬虫" {
		t.Fatalf("value must stay raw: %+v", ru[0])
	}
	assertNoHanDeep(t, "ru alliptag label", ru[0].Label)
	if ru[0].Label != "Поддельный Googlebot (6)" {
		t.Fatalf("ru label = %q, want %q", ru[0].Label, "Поддельный Googlebot (6)")
	}

	en := LocalizeAllIPTagsForAPI(utils.LangEN, all)
	if en[0].Value != "伪装Google爬虫" {
		t.Fatalf("value must stay raw: %+v", en[0])
	}
	assertNoHanDeep(t, "en alliptag label", en[0].Label)
	if !strings.HasPrefix(en[0].Label, "Fake Googlebot") || !strings.HasSuffix(en[0].Label, " (6)") {
		t.Fatalf("en label = %q", en[0].Label)
	}

	zh := LocalizeAllIPTagsForAPI(utils.LangZH, all)
	if !reflect.DeepEqual(zh, all) {
		t.Fatalf("zh tags changed: %+v", zh)
	}
}
