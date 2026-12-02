package waftask

import (
	"SamWaf/common/uuid"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/wafdb/dialect"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sqlitedriver "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func openCompactTestDBs(t *testing.T) (coreDB, statsDB *gorm.DB, statsPath string) {
	t.Helper()
	dialect.Register(&dialect.SQLiteDialect{})
	dir := t.TempDir()

	corePath := filepath.Join(dir, "local.db")
	statsPath = filepath.Join(dir, "local_stats.db")

	openOne := func(p string) *gorm.DB {
		dsn := fmt.Sprintf("%s?_db_key=%s", p, url.QueryEscape("compact_test_key"))
		db, err := gorm.Open(sqlitedriver.Open(dsn), &gorm.Config{
			Logger: logger.Default.LogMode(logger.Silent),
		})
		if err != nil {
			t.Fatal(err)
		}
		sqlDB, _ := db.DB()
		t.Cleanup(func() { _ = sqlDB.Close() })
		_ = db.Exec("PRAGMA journal_mode=WAL;")
		_ = db.Exec("PRAGMA synchronous=NORMAL;")
		return db
	}

	coreDB = openOne(corePath)
	statsDB = openOne(statsPath)

	if err := coreDB.AutoMigrate(&model.DataRetentionPolicy{}); err != nil {
		t.Fatal(err)
	}
	if err := statsDB.AutoMigrate(
		&model.StatsDay{},
		&model.StatsIPDay{},
		&model.StatsIPCityDay{},
		&model.StatsSiteDay{},
		&model.StatsSiteHour{},
		&model.IPTag{},
	); err != nil {
		t.Fatal(err)
	}
	return coreDB, statsDB, statsPath
}

func TestStatsCompact_ReclaimsDiskSpaceAndLowDiskGuard(t *testing.T) {
	oldCore, oldStats := global.GWAF_LOCAL_DB, global.GWAF_LOCAL_STATS_DB
	oldTenant, oldUser := global.GWAF_TENANT_ID, global.GWAF_USER_CODE
	oldDiskFn := statsDiskFreeBytesFn
	t.Cleanup(func() {
		global.GWAF_LOCAL_DB = oldCore
		global.GWAF_LOCAL_STATS_DB = oldStats
		global.GWAF_TENANT_ID = oldTenant
		global.GWAF_USER_CODE = oldUser
		statsDiskFreeBytesFn = oldDiskFn
	})

	global.GWAF_TENANT_ID = "t_cmp"
	global.GWAF_USER_CODE = "u_cmp"
	coreDB, statsDB, statsPath := openCompactTestDBs(t)
	global.GWAF_LOCAL_DB = coreDB
	global.GWAF_LOCAL_STATS_DB = statsDB

	now := customtype.JsonTime(time.Now())
	if err := coreDB.Create(&model.DataRetentionPolicy{
		BaseOrm: baseorm.BaseOrm{
			Id: uuid.GenUUID(), USER_CODE: "u_cmp", Tenant_ID: "t_cmp", CREATE_TIME: now, UPDATE_TIME: now,
		},
		TableName: "stats_ip_days", DbType: "stats", RetainDays: 30, RetainRows: 0,
		DayField: "day", DayFieldType: "int_day", RowOrderField: "day", RowOrderDir: "DESC",
		CleanEnabled: 0, // 默认关闭，验证单表手动清理仍可运行
	}).Error; err != nil {
		t.Fatal(err)
	}

	// 插入 25,000 条过期数据 + 1,000 条近期数据
	_ = statsDB.Transaction(func(tx *gorm.DB) error {
		batch := make([]model.StatsIPDay, 0, 2000)
		for i := 0; i < 26000; i++ {
			day := 20200101
			if i >= 25000 {
				day = dateToInt(time.Now())
			}
			batch = append(batch, model.StatsIPDay{
				BaseOrm: baseorm.BaseOrm{
					Id: uuid.GenUUID(), USER_CODE: "u_cmp", Tenant_ID: "t_cmp", CREATE_TIME: now, UPDATE_TIME: now,
				},
				HostCode: "h1", Day: day, Host: "xxxx.com", Type: "阻止", Count: 1,
				IP: fmt.Sprintf("10.%d.%d.%d", (i>>16)&255, (i>>8)&255, i&255),
			})
			if len(batch) == 2000 {
				if err := tx.Create(&batch).Error; err != nil {
					return err
				}
				batch = batch[:0]
			}
		}
		if len(batch) > 0 {
			return tx.Create(&batch).Error
		}
		return nil
	})
	_ = statsDB.Exec("PRAGMA wal_checkpoint(TRUNCATE);").Error

	stBefore, err := GetStatsDBStatus(statsPath)
	if err != nil {
		t.Fatal(err)
	}
	if stBefore.FileSizeMB <= 0 {
		t.Fatalf("期望写入后文件体积 > 0，实得 %+v", stBefore)
	}

	// 1. 非白名单表必须被拒绝
	if _, err := RunStatsDataCleanup("hosts", false); err == nil {
		t.Fatal("非白名单表应被拒绝")
	}

	// 2. 单表手动清理（即使 clean_enabled=0）
	cleanRes, err := RunStatsDataCleanup("stats_ip_days", false)
	if err != nil {
		t.Fatalf("单表清理失败: %v", err)
	}
	if cleanRes.TotalDeleted != 25000 {
		t.Fatalf("期望删除 25000 行，实得 %d", cleanRes.TotalDeleted)
	}

	// 3. 磁盘余量不足保护：注入极小可用空间，必须拒绝 VACUUM
	statsDiskFreeBytesFn = func(dir string) (uint64, error) { return 1024, nil }
	if _, err := CompactStatsDB(statsPath); err == nil || !strings.Contains(err.Error(), "可用磁盘空间不足") {
		t.Fatalf("磁盘余量不足时应安全拒绝 VACUUM，实得 err=%v", err)
	}

	// 4. 恢复充足磁盘余量，执行 VACUUM，验证体积真实收缩
	statsDiskFreeBytesFn = oldDiskFn
	vacRes, err := CompactStatsDB(statsPath)
	if err != nil {
		t.Fatalf("CompactStatsDB 失败: %v", err)
	}
	if vacRes.ReclaimedMB <= 0 || vacRes.AfterMB >= vacRes.BeforeMB {
		t.Fatalf("VACUUM 后体积应显著收缩: before=%.2fMB after=%.2fMB reclaimed=%.2fMB",
			vacRes.BeforeMB, vacRes.AfterMB, vacRes.ReclaimedMB)
	}
	t.Logf("清理 25,000 行并 VACUUM: %.2f MB -> %.2f MB (实收 %.2f MB)",
		vacRes.BeforeMB, vacRes.AfterMB, vacRes.ReclaimedMB)
}

func TestCollectStatsFromLogs_TxBatch(t *testing.T) {
	oldCore, oldStats := global.GWAF_LOCAL_DB, global.GWAF_LOCAL_STATS_DB
	oldTenant, oldUser := global.GWAF_TENANT_ID, global.GWAF_USER_CODE
	oldTagDB := global.GDATA_IP_TAG_DB
	t.Cleanup(func() {
		global.GWAF_LOCAL_DB = oldCore
		global.GWAF_LOCAL_STATS_DB = oldStats
		global.GWAF_TENANT_ID = oldTenant
		global.GWAF_USER_CODE = oldUser
		global.GDATA_IP_TAG_DB = oldTagDB
	})

	global.GWAF_TENANT_ID = "t_tx"
	global.GWAF_USER_CODE = "u_tx"
	global.GDATA_IP_TAG_DB = 1
	coreDB, statsDB, _ := openCompactTestDBs(t)
	_ = statsDB.Exec("CREATE UNIQUE INDEX IF NOT EXISTS uni_iptags_full ON ip_tags (user_code, tenant_id, ip, ip_tag)").Error
	global.GWAF_LOCAL_DB = coreDB
	global.GWAF_LOCAL_STATS_DB = statsDB

	ts := time.Now()
	day := dateToInt(ts)
	logs := make([]*innerbean.WebLog, 0, 500)
	for i := 0; i < 500; i++ {
		logs = append(logs, &innerbean.WebLog{
			USER_CODE: "u_tx", TenantId: "t_tx", HOST_CODE: "h_tx", HOST: "xxxx.com",
			Day: day, SRC_IP: fmt.Sprintf("198.51.%d.%d", i/256, i%256),
			ACTION: "阻止", RULE: "CC攻击", COUNTRY: "中国", PROVINCE: "广东", CITY: "深圳",
			UNIX_ADD_TIME: ts.UnixMilli(), TimeSpent: 5,
		})
	}

	start := time.Now()
	CollectStatsFromLogs(logs)
	elapsed := time.Since(start)

	var ipCnt int64
	statsDB.Model(&model.StatsIPDay{}).Where("host_code = ?", "h_tx").Count(&ipCnt)
	if ipCnt != 500 {
		t.Fatalf("期望 500 条 StatsIPDay，实得 %d", ipCnt)
	}
	t.Logf("单事务 CollectStatsFromLogs(500 独立 IP) 耗时: %v", elapsed.Round(time.Millisecond))
}
