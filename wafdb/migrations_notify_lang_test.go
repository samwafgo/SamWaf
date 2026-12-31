package wafdb

import (
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"path/filepath"
	"testing"

	sqlite "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
)

// legacyNotifyChannel 模拟加 lang 列之前的旧表结构。
type legacyNotifyChannel struct {
	baseorm.BaseOrm
	Name        string `gorm:"size:255"`
	Type        string `gorm:"size:50"`
	WebhookURL  string `gorm:"size:500"`
	Secret      string `gorm:"size:255"`
	AccessToken string `gorm:"size:500"`
	ConfigJSON  string `gorm:"type:text"`
	Status      int
	Remarks     string `gorm:"size:500"`
}

func (legacyNotifyChannel) TableName() string { return "notify_channels" }

func TestAddNotifyChannelLangColumnMigration(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "notify-channel-lang.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if sqlDB, err := db.DB(); err == nil {
		t.Cleanup(func() { _ = sqlDB.Close() })
	}

	if err := db.AutoMigrate(&legacyNotifyChannel{}); err != nil {
		t.Fatalf("create legacy table failed: %v", err)
	}
	seed := legacyNotifyChannel{
		BaseOrm:    baseorm.BaseOrm{Id: "ch-legacy", USER_CODE: "userA", Tenant_ID: "tenantA"},
		Name:       "旧渠道",
		Type:       "webhook",
		WebhookURL: "https://example.com/hook",
		Status:     1,
		Remarks:    "keep me",
	}
	if err := db.Create(&seed).Error; err != nil {
		t.Fatalf("seed legacy channel failed: %v", err)
	}
	if db.Migrator().HasColumn(&model.NotifyChannel{}, "lang") {
		t.Fatal("legacy table unexpectedly already has lang column")
	}

	// 幂等执行迁移两次
	for i := 0; i < 2; i++ {
		if err := addNotifyChannelLangColumn(db); err != nil {
			t.Fatalf("migration run %d failed: %v", i+1, err)
		}
	}
	if !db.Migrator().HasColumn(&model.NotifyChannel{}, "lang") {
		t.Fatal("lang column was not added")
	}

	var gotName, gotType, gotLang string
	row := db.Raw("SELECT name, type, IFNULL(lang, '<null>') FROM notify_channels WHERE id = ?", "ch-legacy").Row()
	if err := row.Scan(&gotName, &gotType, &gotLang); err != nil {
		t.Fatalf("scan migrated row failed: %v", err)
	}
	if gotName != seed.Name || gotType != seed.Type || gotLang != "" {
		t.Fatalf("legacy data after migration = name:%q type:%q lang:%q, want name:%q type:%q lang empty", gotName, gotType, gotLang, seed.Name, seed.Type)
	}

	var migrated model.NotifyChannel
	if err := db.Where("id = ?", "ch-legacy").First(&migrated).Error; err != nil {
		t.Fatalf("read migrated channel via model failed: %v", err)
	}
	if migrated.Name != seed.Name || migrated.Remarks != seed.Remarks || migrated.Lang != "" {
		t.Fatalf("migrated channel unexpected: %+v", migrated)
	}
	migrated.Lang = "ru_RU"
	if err := db.Save(&migrated).Error; err != nil {
		t.Fatalf("save channel lang failed: %v", err)
	}
	var reloaded model.NotifyChannel
	if err := db.Where("id = ?", "ch-legacy").First(&reloaded).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.Lang != "ru_RU" {
		t.Fatalf("lang roundtrip = %q, want ru_RU", reloaded.Lang)
	}

	// 常规 AutoMigrate 也不应破坏已有列/数据
	if err := db.AutoMigrate(&model.NotifyChannel{}); err != nil {
		t.Fatalf("AutoMigrate NotifyChannel failed: %v", err)
	}
	if err := db.Where("id = ?", "ch-legacy").First(&reloaded).Error; err != nil || reloaded.Lang != "ru_RU" {
		t.Fatalf("after AutoMigrate channel=%+v err=%v", reloaded, err)
	}
}
