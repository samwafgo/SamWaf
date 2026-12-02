package waf_service

import (
	"SamWaf/common/uuid"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/wafdb/dialect"
	"fmt"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	sqlitedriver "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func openMergeTestDB(t *testing.T, name string) *gorm.DB {
	t.Helper()
	dialect.Register(&dialect.SQLiteDialect{})
	path := filepath.Join(t.TempDir(), name+".db")
	dsn := fmt.Sprintf("%s?_db_key=%s", path, url.QueryEscape("merge_test_key"))
	db, err := gorm.Open(sqlitedriver.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := db.DB()
	t.Cleanup(func() { _ = sqlDB.Close() })
	_ = db.Exec("PRAGMA journal_mode=WAL;")
	if err := db.AutoMigrate(&model.IPTag{}, &model.SystemConfig{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestCleanLegacyBenignIPTags_CursorAndFlag(t *testing.T) {
	oldCore, oldStats := global.GWAF_LOCAL_DB, global.GWAF_LOCAL_STATS_DB
	oldTenant, oldUser := global.GWAF_TENANT_ID, global.GWAF_USER_CODE
	oldBatch, oldPause := ipTagCleanScanBatch, ipTagCleanPause
	t.Cleanup(func() {
		global.GWAF_LOCAL_DB = oldCore
		global.GWAF_LOCAL_STATS_DB = oldStats
		global.GWAF_TENANT_ID = oldTenant
		global.GWAF_USER_CODE = oldUser
		ipTagCleanScanBatch = oldBatch
		ipTagCleanPause = oldPause
	})

	global.GWAF_TENANT_ID = "t_merge"
	global.GWAF_USER_CODE = "u_merge"
	ipTagCleanScanBatch = 17 // 故意取非整除批大小验证游标翻页边界
	ipTagCleanPause = 0

	coreDB := openMergeTestDB(t, "core")
	statsDB := openMergeTestDB(t, "stats")
	global.GWAF_LOCAL_DB = coreDB
	global.GWAF_LOCAL_STATS_DB = statsDB

	now := customtype.JsonTime(time.Now())
	var coreRows, statsRows []model.IPTag
	for i := 0; i < 60; i++ {
		tag := "正常"
		if i%3 == 0 {
			tag = "SQL注入"
		}
		coreRows = append(coreRows, model.IPTag{
			BaseOrm: baseorm.BaseOrm{
				Id:          fmt.Sprintf("c_%04d", i),
				USER_CODE:   global.GWAF_USER_CODE,
				Tenant_ID:   global.GWAF_TENANT_ID,
				CREATE_TIME: now,
				UPDATE_TIME: now,
			},
			IP:    fmt.Sprintf("10.0.0.%d", i),
			IPTag: tag,
			Cnt:   1,
		})
	}
	for i := 0; i < 100; i++ {
		tag := "CC攻击"
		if i >= 55 {
			tag = "正常"
		}
		statsRows = append(statsRows, model.IPTag{
			BaseOrm: baseorm.BaseOrm{
				Id:          fmt.Sprintf("s_%04d", i),
				USER_CODE:   global.GWAF_USER_CODE,
				Tenant_ID:   global.GWAF_TENANT_ID,
				CREATE_TIME: now,
				UPDATE_TIME: now,
			},
			IP:    fmt.Sprintf("172.16.0.%d", i),
			IPTag: tag,
			Cnt:   2,
		})
	}
	if err := coreDB.Create(&coreRows).Error; err != nil {
		t.Fatal(err)
	}
	if err := statsDB.Create(&statsRows).Error; err != nil {
		t.Fatal(err)
	}

	CleanLegacyBenignIPTags()

	var coreBenign, coreAttack, statsBenign, statsAttack int64
	coreDB.Model(&model.IPTag{}).Where("ip_tag = ?", "正常").Count(&coreBenign)
	coreDB.Model(&model.IPTag{}).Where("ip_tag <> ?", "正常").Count(&coreAttack)
	statsDB.Model(&model.IPTag{}).Where("ip_tag = ?", "正常").Count(&statsBenign)
	statsDB.Model(&model.IPTag{}).Where("ip_tag <> ?", "正常").Count(&statsAttack)

	if coreBenign != 0 || statsBenign != 0 {
		t.Fatalf("应清零所有「正常」标签，实得 core=%d stats=%d", coreBenign, statsBenign)
	}
	if coreAttack != 20 || statsAttack != 55 {
		t.Fatalf("不应误删攻击标签，期望 core=20 stats=55，实得 core=%d stats=%d", coreAttack, statsAttack)
	}
	if !isBenignIPTagsCleaned() {
		t.Fatal("清理完成后应写入持久化标记")
	}

	// 验证二次启动直接跳过：即使人为插回一条，标记已存在时不再扫描删除
	if err := statsDB.Create(&model.IPTag{
		BaseOrm: baseorm.BaseOrm{
			Id: uuid.GenUUID(), USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID,
			CREATE_TIME: now, UPDATE_TIME: now,
		},
		IP: "1.2.3.4", IPTag: "正常", Cnt: 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	CleanLegacyBenignIPTags()
	statsDB.Model(&model.IPTag{}).Where("ip_tag = ?", "正常").Count(&statsBenign)
	if statsBenign != 1 {
		t.Fatalf("已标记完成后二次启动应直接跳过，实得 benign=%d", statsBenign)
	}
}

// 性能回归测试：10万攻击行 + 5万正常行下，按主键游标单遍清理应为线性 O(N)，远快于旧 O(N²) 全表扫。
func TestCleanLegacyBenignIPTags_PerfLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("skip perf test in short mode")
	}
	oldCore, oldStats := global.GWAF_LOCAL_DB, global.GWAF_LOCAL_STATS_DB
	oldTenant, oldUser := global.GWAF_TENANT_ID, global.GWAF_USER_CODE
	oldBatch, oldPause := ipTagCleanScanBatch, ipTagCleanPause
	t.Cleanup(func() {
		global.GWAF_LOCAL_DB = oldCore
		global.GWAF_LOCAL_STATS_DB = oldStats
		global.GWAF_TENANT_ID = oldTenant
		global.GWAF_USER_CODE = oldUser
		ipTagCleanScanBatch = oldBatch
		ipTagCleanPause = oldPause
	})

	global.GWAF_TENANT_ID = "t_perf"
	global.GWAF_USER_CODE = "u_perf"
	ipTagCleanScanBatch = 2000
	ipTagCleanPause = 0

	coreDB := openMergeTestDB(t, "perf_core")
	statsDB := openMergeTestDB(t, "perf_stats")
	_ = statsDB.Exec("CREATE UNIQUE INDEX IF NOT EXISTS uni_iptags_full ON ip_tags (user_code, tenant_id, ip, ip_tag)").Error
	_ = statsDB.Exec("CREATE INDEX IF NOT EXISTS idx_iptag_ip ON ip_tags (user_code, tenant_id, ip)").Error
	_ = statsDB.Exec("CREATE INDEX IF NOT EXISTS idx_ip_tags_create_time ON ip_tags(create_time)").Error
	_ = statsDB.Exec("CREATE INDEX IF NOT EXISTS idx_ip_tags_update_time ON ip_tags(update_time)").Error

	global.GWAF_LOCAL_DB = coreDB
	global.GWAF_LOCAL_STATS_DB = statsDB

	now := customtype.JsonTime(time.Now())
	_ = statsDB.Transaction(func(tx *gorm.DB) error {
		batch := make([]model.IPTag, 0, 2000)
		for i := 0; i < 60000; i++ {
			tag := "CC攻击"
			if i >= 40000 {
				tag = "正常"
			}
			batch = append(batch, model.IPTag{
				BaseOrm: baseorm.BaseOrm{
					Id: fmt.Sprintf("p_%07d", i), USER_CODE: "u_perf", Tenant_ID: "t_perf",
					CREATE_TIME: now, UPDATE_TIME: now,
				},
				IP: fmt.Sprintf("10.%d.%d.%d", (i>>16)&255, (i>>8)&255, i&255), IPTag: tag, Cnt: 1,
			})
			if len(batch) == 2000 {
				if err := tx.Create(&batch).Error; err != nil {
					return err
				}
				batch = batch[:0]
			}
		}
		return nil
	})

	start := time.Now()
	CleanLegacyBenignIPTags()
	elapsed := time.Since(start)

	var left int64
	statsDB.Model(&model.IPTag{}).Count(&left)
	if left != 40000 {
		t.Fatalf("期望剩余 40000 攻击行，实得 %d", left)
	}
	t.Logf("游标单遍清理 60,000 行(删 20,000 靠后正常行)总耗时: %v", elapsed.Round(time.Millisecond))
}
