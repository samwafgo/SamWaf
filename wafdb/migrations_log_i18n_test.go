package wafdb

import (
	"SamWaf/innerbean"
	"path/filepath"
	"testing"

	sqlite "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
)

func TestAddWebLogI18nColumnsOnLegacyShard(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "legacy-log.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if sqlDB, err := db.DB(); err == nil {
		t.Cleanup(func() { _ = sqlDB.Close() })
	}

	// Старый шард: таблица без COUNTRY_CODE/ACTION_CODE/RULE_CODE.
	if err := db.Exec(`CREATE TABLE web_logs (
		id text primary key,
		rule text,
		action text,
		country text
	)`).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO web_logs (id, rule, action, country) VALUES
		('r1', '目录穿越漏洞', '放行', '俄罗斯'),
		('r2', 'SQL注入', '阻止', 'Russia')`).Error; err != nil {
		t.Fatal(err)
	}

	if err := db.Transaction(func(tx *gorm.DB) error { return addWebLogI18nColumns(tx) }); err != nil {
		t.Fatalf("addWebLogI18nColumns: %v", err)
	}
	for _, field := range []string{"COUNTRY_CODE", "ACTION_CODE", "RULE_CODE"} {
		if !db.Migrator().HasColumn(&innerbean.WebLog{}, field) {
			t.Fatalf("column %s not added", field)
		}
	}

	var count int64
	if err := db.Table("web_logs").Where("rule = ? and action = ? and country = ?", "目录穿越漏洞", "放行", "俄罗斯").Count(&count).Error; err != nil {
		t.Fatalf("query legacy row: %v", err)
	}
	if count != 1 {
		t.Fatalf("legacy row count = %d, want 1", count)
	}
	// Повторный запуск идемпотентен.
	if err := db.Transaction(func(tx *gorm.DB) error { return addWebLogI18nColumns(tx) }); err != nil {
		t.Fatalf("idempotent addWebLogI18nColumns: %v", err)
	}
}
