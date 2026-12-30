package api

import (
	"SamWaf/common/i18n"
	"SamWaf/model"
	"SamWaf/model/request"
	"strings"
	"testing"
)

func TestLocalizeDataFilesCacheRawAlwaysLocalizes(t *testing.T) {
	w := &WafFileApi{}
	cases := []struct{ name, rel string }{
		{"local.db", "local.db"},
		{"local_stats.db", "local_stats.db"},
		{"local_log.db", "local_log.db"},
		{"local_log_202612.db", "local_log_202612.db"},
		{"b.db", "backup/b.db"},
		{"owasp.json", "owasp/owasp.json"},
		{"cap.html", "captcha/cap.html"},
		{"a.crt", "ssl/a.crt"},
		{"h.conf", "vhost/h.conf"},
		{"a.log", "a.log"},
		{"a.cache", "a.cache"},
		{"a.tmp", "a.tmp"},
		{"ip.xdb", "ip.xdb"},
		{"geo.mmdb", "geo.mmdb"},
		{"other.bin", "other.bin"},
	}
	rawFiles := make([]FileInfo, 0, len(cases))
	rawDescriptions := make([]string, 0, len(cases))
	for _, c := range cases {
		desc := w.getFileDescription(c.name, c.rel)
		rawDescriptions = append(rawDescriptions, desc)
		rawFiles = append(rawFiles, FileInfo{Name: c.name, Description: desc})
	}
	rawCache := dataFilesCache{Files: rawFiles, Total: len(rawFiles)}

	// zh должен получить исходные строки байт-в-байт независимо от порядка обращений.
	zh := localizeDataFilesCache("zh_CN", rawCache)
	for i := range zh.Files {
		if zh.Files[i].Description != rawDescriptions[i] {
			t.Fatalf("zh description changed: got %q want %q", zh.Files[i].Description, rawDescriptions[i])
		}
	}

	// en и ru получают свой язык на исходном кэше (не зависит от того, какой язык наполнил кэш).
	en := localizeDataFilesCache("en_US", rawCache)
	ru := localizeDataFilesCache("ru_RU", rawCache)
	for i := range en.Files {
		if strings.Contains(en.Files[i].Description, "文件") || containsHan(en.Files[i].Description) {
			t.Fatalf("en description still Chinese for %s: %q", en.Files[i].Name, en.Files[i].Description)
		}
		if containsHan(ru.Files[i].Description) {
			t.Fatalf("ru description contains Han for %s: %q", ru.Files[i].Name, ru.Files[i].Description)
		}
	}

	// Смоделировать старый «грязный» кэш с локализованными строками: проверяем, что наш контракт кэша — только raw.
	// Для этого убеждаемся, что GetDataFilesApi кладёт в кэш исходные описания (код пишет rawCache).
	for _, d := range rawDescriptions {
		if _, ok := fileDescriptionTranslations[d]; !ok {
			t.Fatalf("raw description %q missing in fileDescriptionTranslations", d)
		}
	}
}

func TestPreserveSystemConfigMetaPreventsLocalizedOverwrite(t *testing.T) {
	origItem := "test_i18n_meta_preserve_item"
	origRemarks := "上次成功启动的程序版本，用于计算升级须知的版本区间，请勿手工修改"
	origOptions := "all|全部,abnormal|非正常"
	orig := model.SystemConfig{
		Item:      origItem,
		ItemClass: "system",
		ItemType:  "string",
		Value:     "all",
		Remarks:   origRemarks,
		Options:   origOptions,
	}
	orig.Id = "cfg-1"

	// Пользователь ru_RU открыл диалог (получил переведённые Remarks и Options) и сохранил, меняя только Value.
	ruRemark := i18n.SystemConfigRemarkText("ru_RU", origItem, origRemarks)
	ruOptions := i18n.SystemConfigOptions("ru_RU", origOptions)
	if ruRemark == origRemarks || ruOptions == origOptions {
		t.Fatalf("expected localized demo values to differ from raw: ruRemark=%q ruOptions=%q", ruRemark, ruOptions)
	}
	reqRu := request.WafSystemConfigEditReq{
		Id: orig.Id, Item: origItem, Value: "abnormal",
		Remarks: ruRemark, Options: ruOptions,
	}
	preserveSystemConfigMeta(&reqRu, orig)
	if reqRu.Remarks != origRemarks {
		t.Fatalf("ru localized Remarks overwritten to %q, want raw %q", reqRu.Remarks, origRemarks)
	}
	if reqRu.Options != origOptions {
		t.Fatalf("Options overwritten to %q, want raw %q", reqRu.Options, origOptions)
	}
	if reqRu.Value != "abnormal" {
		t.Fatalf("Value must remain user-edited, got %q", reqRu.Value)
	}

	// Пользователь ru_RU реально написал свой новый комментарий — сохраняется.
	reqCustom := request.WafSystemConfigEditReq{
		Id: orig.Id, Item: origItem, Value: "all",
		Remarks: "Пользовательская заметка администратора", Options: ruOptions,
	}
	preserveSystemConfigMeta(&reqCustom, orig)
	if reqCustom.Remarks != "Пользовательская заметка администратора" {
		t.Fatalf("custom admin remark must be preserved, got %q", reqCustom.Remarks)
	}

	// Несуществующий id — не меняем вход.
	reqUnknown := request.WafSystemConfigEditReq{Id: "missing", Item: "x", Remarks: "custom"}
	preserveSystemConfigMeta(&reqUnknown, model.SystemConfig{})
	if reqUnknown.Remarks != "custom" {
		t.Fatalf("unknown id must leave req untouched")
	}
}
