package wafdb

import (
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"path/filepath"
	"testing"

	sqlite "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
)

func openMigrationTestSQLite(t *testing.T, name string) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), name)), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if sqlDB, err := db.DB(); err == nil {
		t.Cleanup(func() { _ = sqlDB.Close() })
	}
	return db
}

func TestLiveIncidentPolicyBWMigration_PreservesData(t *testing.T) {
	db := openMigrationTestSQLite(t, "live-policy-migration.db")

	// 模拟 v1.3.26-beta.2 建表结构：无 gorm:"column:bw_min_abs_mbps" 标签时 GORM 推导为 bw_min_abs_m_bps
	type legacyLiveIncidentPolicy struct {
		baseorm.BaseOrm
		Preset       string `gorm:"size:32"`
		BWMultiplier float64
		BWMinAbsMBps float64
	}
	table := db.Table(model.LiveIncidentPolicy{}.TableName())
	if err := table.AutoMigrate(&legacyLiveIncidentPolicy{}); err != nil {
		t.Fatal(err)
	}
	if !db.Migrator().HasColumn(&model.LiveIncidentPolicy{}, "bw_min_abs_m_bps") {
		t.Fatalf("expected legacy column bw_min_abs_m_bps to exist before migration")
	}

	if err := table.Create(&legacyLiveIncidentPolicy{
		BaseOrm:      baseorm.BaseOrm{Id: "policy-1", Tenant_ID: "t1", USER_CODE: "u1"},
		Preset:       "custom",
		BWMultiplier: 4.5,
		BWMinAbsMBps: 7.25,
	}).Error; err != nil {
		t.Fatal(err)
	}

	// 连续运行两次验证幂等性
	for range 2 {
		if err := migrateLiveIncidentPolicyBWColumn(db); err != nil {
			t.Fatalf("migrateLiveIncidentPolicyBWColumn failed: %v", err)
		}
	}

	if db.Migrator().HasColumn(&model.LiveIncidentPolicy{}, "bw_min_abs_m_bps") {
		t.Fatalf("legacy column bw_min_abs_m_bps should have been renamed")
	}
	if !db.Migrator().HasColumn(&model.LiveIncidentPolicy{}, "bw_min_abs_mbps") {
		t.Fatalf("expected new column bw_min_abs_mbps to exist after migration")
	}

	var got model.LiveIncidentPolicy
	if err := db.Where("id = ?", "policy-1").Take(&got).Error; err != nil {
		t.Fatalf("query migrated policy failed: %v", err)
	}
	if got.Preset != "custom" || got.BWMultiplier != 4.5 || got.BWMinAbsMBps != 7.25 {
		t.Fatalf("migrated data mismatch: got %+v", got)
	}

	// 模拟管理后台二次保存（SavePolicy 的 Updates(map) 路径）
	if err := db.Model(&model.LiveIncidentPolicy{}).
		Where("id = ? AND tenant_id = ? AND user_code = ?", "policy-1", "t1", "u1").
		Updates(map[string]any{"bw_min_abs_mbps": 9.5}).Error; err != nil {
		t.Fatalf("Updates bw_min_abs_mbps failed: %v", err)
	}
	if err := db.Where("id = ?", "policy-1").Take(&got).Error; err != nil {
		t.Fatal(err)
	}
	if got.BWMinAbsMBps != 9.5 {
		t.Fatalf("expected updated bw_min_abs_mbps=9.5, got %v", got.BWMinAbsMBps)
	}
}

func TestLiveIncidentPolicyBWMigration_DualColumnsBackfill(t *testing.T) {
	db := openMigrationTestSQLite(t, "live-policy-dual.db")

	type dualColPolicy struct {
		baseorm.BaseOrm
		BWMinAbsLegacy float64 `gorm:"column:bw_min_abs_m_bps"`
		BWMinAbsNew    float64 `gorm:"column:bw_min_abs_mbps"`
	}
	table := db.Table(model.LiveIncidentPolicy{}.TableName())
	if err := table.AutoMigrate(&dualColPolicy{}); err != nil {
		t.Fatal(err)
	}
	if err := table.Create(&dualColPolicy{
		BaseOrm:        baseorm.BaseOrm{Id: "p-backfill"},
		BWMinAbsLegacy: 6.5,
		BWMinAbsNew:    0,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := table.Create(&dualColPolicy{
		BaseOrm:        baseorm.BaseOrm{Id: "p-keep-new"},
		BWMinAbsLegacy: 3.0,
		BWMinAbsNew:    11.0,
	}).Error; err != nil {
		t.Fatal(err)
	}

	if err := migrateLiveIncidentPolicyBWColumn(db); err != nil {
		t.Fatalf("migrateLiveIncidentPolicyBWColumn dual-col failed: %v", err)
	}

	var p1, p2 model.LiveIncidentPolicy
	if err := db.Where("id = ?", "p-backfill").Take(&p1).Error; err != nil {
		t.Fatal(err)
	}
	if p1.BWMinAbsMBps != 6.5 {
		t.Fatalf("expected p-backfill to backfill 6.5, got %v", p1.BWMinAbsMBps)
	}
	if err := db.Where("id = ?", "p-keep-new").Take(&p2).Error; err != nil {
		t.Fatal(err)
	}
	if p2.BWMinAbsMBps != 11.0 {
		t.Fatalf("expected p-keep-new to keep 11.0, got %v", p2.BWMinAbsMBps)
	}
}

func TestLiveIncidentBWMigration_PreservesData(t *testing.T) {
	db := openMigrationTestSQLite(t, "live-incident-migration.db")

	type legacyLiveIncident struct {
		baseorm.BaseOrm
		EventKey       string `gorm:"size:255"`
		BWCurrentMBps  float64
		BWBaselineMBps float64
		BWPeakMBps     float64
	}
	table := db.Table(model.LiveIncident{}.TableName())
	if err := table.AutoMigrate(&legacyLiveIncident{}); err != nil {
		t.Fatal(err)
	}
	for _, oldCol := range []string{"bw_current_m_bps", "bw_baseline_m_bps", "bw_peak_m_bps"} {
		if !db.Migrator().HasColumn(&model.LiveIncident{}, oldCol) {
			t.Fatalf("expected legacy column %s to exist before migration", oldCol)
		}
	}

	if err := table.Create(&legacyLiveIncident{
		BaseOrm:        baseorm.BaseOrm{Id: "inc-1", Tenant_ID: "t1", USER_CODE: "u1"},
		EventKey:       "spike:host-1",
		BWCurrentMBps:  12.5,
		BWBaselineMBps: 3.2,
		BWPeakMBps:     18.8,
	}).Error; err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if err := migrateLiveIncidentBWColumns(db); err != nil {
			t.Fatalf("migrateLiveIncidentBWColumns failed: %v", err)
		}
	}

	for _, oldCol := range []string{"bw_current_m_bps", "bw_baseline_m_bps", "bw_peak_m_bps"} {
		if db.Migrator().HasColumn(&model.LiveIncident{}, oldCol) {
			t.Fatalf("legacy column %s should have been renamed", oldCol)
		}
	}
	for _, newCol := range []string{"bw_current_mbps", "bw_baseline_mbps", "bw_peak_mbps"} {
		if !db.Migrator().HasColumn(&model.LiveIncident{}, newCol) {
			t.Fatalf("expected new column %s to exist after migration", newCol)
		}
	}

	var got model.LiveIncident
	if err := db.Where("id = ?", "inc-1").Take(&got).Error; err != nil {
		t.Fatalf("query migrated incident failed: %v", err)
	}
	if got.BWCurrentMBps != 12.5 || got.BWBaselineMBps != 3.2 || got.BWPeakMBps != 18.8 {
		t.Fatalf("migrated incident data mismatch: got %+v", got)
	}

	// 模拟 waflive defaultPersist 的 Updates(map) 路径
	if err := db.Model(&model.LiveIncident{}).
		Where("id = ? AND tenant_id = ? AND user_code = ?", "inc-1", "t1", "u1").
		Updates(map[string]any{
			"bw_current_mbps": 20.1,
			"bw_peak_mbps":    25.6,
		}).Error; err != nil {
		t.Fatalf("Updates bw_*_mbps failed: %v", err)
	}
	if err := db.Where("id = ?", "inc-1").Take(&got).Error; err != nil {
		t.Fatal(err)
	}
	if got.BWCurrentMBps != 20.1 || got.BWPeakMBps != 25.6 || got.BWBaselineMBps != 3.2 {
		t.Fatalf("updated incident data mismatch: got %+v", got)
	}
}

func TestBotProviderOverrideExtraCIDRsMigration_PreservesData(t *testing.T) {
	db := openMigrationTestSQLite(t, "bot-override-migration.db")

	type legacyBotProviderOverride struct {
		baseorm.BaseOrm
		Code       string `gorm:"size:64"`
		Name       string `gorm:"size:128"`
		ExtraCIDRs string `gorm:"type:text"`
	}
	table := db.Table(model.BotProviderOverride{}.TableName())
	if err := table.AutoMigrate(&legacyBotProviderOverride{}); err != nil {
		t.Fatal(err)
	}
	if !db.Migrator().HasColumn(&model.BotProviderOverride{}, "extra_c_id_rs") {
		t.Fatalf("expected legacy column extra_c_id_rs to exist before migration")
	}

	if err := table.Create(&legacyBotProviderOverride{
		BaseOrm:    baseorm.BaseOrm{Id: "bot-1", Tenant_ID: "t1", USER_CODE: "u1"},
		Code:       "bing",
		Name:       "BingBot",
		ExtraCIDRs: "203.0.113.0/24\n198.51.100.0/24",
	}).Error; err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if err := migrateBotProviderOverrideExtraCIDRsColumn(db); err != nil {
			t.Fatalf("migrateBotProviderOverrideExtraCIDRsColumn failed: %v", err)
		}
	}

	if db.Migrator().HasColumn(&model.BotProviderOverride{}, "extra_c_id_rs") {
		t.Fatalf("legacy column extra_c_id_rs should have been renamed")
	}
	if !db.Migrator().HasColumn(&model.BotProviderOverride{}, "extra_cidrs") {
		t.Fatalf("expected new column extra_cidrs to exist after migration")
	}

	var got model.BotProviderOverride
	if err := db.Where("id = ?", "bot-1").Take(&got).Error; err != nil {
		t.Fatal(err)
	}
	if got.ExtraCIDRs != "203.0.113.0/24\n198.51.100.0/24" {
		t.Fatalf("migrated extra_cidrs mismatch: got %q", got.ExtraCIDRs)
	}

	// 模拟 WafBotPackService.Save 二次编辑 Updates(map)
	if err := db.Model(&model.BotProviderOverride{}).
		Where("id = ? AND tenant_id = ? AND user_code = ?", "bot-1", "t1", "u1").
		Updates(map[string]any{"extra_cidrs": "192.0.2.0/24"}).Error; err != nil {
		t.Fatalf("Updates extra_cidrs failed: %v", err)
	}
	if err := db.Where("id = ?", "bot-1").Take(&got).Error; err != nil {
		t.Fatal(err)
	}
	if got.ExtraCIDRs != "192.0.2.0/24" {
		t.Fatalf("expected updated extra_cidrs=192.0.2.0/24, got %q", got.ExtraCIDRs)
	}
}
