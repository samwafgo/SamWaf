package api

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"path/filepath"
	"testing"

	sqlitedriver "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
)

func TestValidatePrivateInfoInput(t *testing.T) {
	db, err := gorm.Open(sqlitedriver.Open(filepath.Join(t.TempDir(), "privateinfo_api.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if sqlDB, err := db.DB(); err == nil {
		t.Cleanup(func() { _ = sqlDB.Close() })
	}
	if err := db.AutoMigrate(&model.PrivateGroup{}); err != nil {
		t.Fatal(err)
	}
	prevDB := global.GWAF_LOCAL_DB
	global.GWAF_LOCAL_DB = db
	t.Cleanup(func() { global.GWAF_LOCAL_DB = prevDB })

	if err := db.Create(&model.PrivateGroup{
		BaseOrm:                 baseorm.BaseOrm{Id: "g1"},
		PrivateGroupName:        "default",
		PrivateGroupBelongCloud: "alidns",
	}).Error; err != nil {
		t.Fatal(err)
	}

	if err := validatePrivateInfoInput("alidns", "default", "ALICLOUD_ACCESS_KEY"); err != nil {
		t.Fatalf("expected valid input to pass, got %v", err)
	}
	if err := validatePrivateInfoInput("unknown", "default", "ALICLOUD_ACCESS_KEY"); err == nil {
		t.Fatal("expected unsupported cloud to fail")
	}
	if err := validatePrivateInfoInput("alidns", "default", "11111111111"); err == nil {
		t.Fatal("expected non-whitelisted key to fail")
	}
	if err := validatePrivateInfoInput("alidns", "not-exist", "ALICLOUD_ACCESS_KEY"); err == nil {
		t.Fatal("expected nonexistent group to fail")
	}
}
