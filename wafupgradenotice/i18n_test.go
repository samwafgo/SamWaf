package wafupgradenotice

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestNoteTextI18nMapAndFallback(t *testing.T) {
	raw := `
id: test_i18n_note
version: v1.3.30
kind: notice
level: normal
zh:
  title: 中文标题
  detail: 中文详情
en:
  title: English Title
  detail: English Detail
i18n:
  ru:
    title: Русский заголовок
`
	var n Note
	if err := yaml.Unmarshal([]byte(raw), &n); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	// zh 取中文
	if got := n.Text("zh_CN"); got.Title != "中文标题" || got.Detail != "中文详情" {
		t.Fatalf("zh_CN mismatch: %+v", got)
	}
	// en 取英文
	if got := n.Text("en_US"); got.Title != "English Title" || got.Detail != "English Detail" {
		t.Fatalf("en_US mismatch: %+v", got)
	}
	// ru 命中 title，未填的 detail 自动回退 en
	if got := n.Text("ru_RU"); got.Title != "Русский заголовок" || got.Detail != "English Detail" {
		t.Fatalf("ru_RU mismatch: %+v", got)
	}
	// 未知社区语言 fr 自动回退 en
	if got := n.Text("fr"); got.Title != "English Title" || got.Detail != "English Detail" {
		t.Fatalf("fr fallback mismatch: %+v", got)
	}
}
