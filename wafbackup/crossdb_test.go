//go:build crossdb

// 配置备份与跨机迁移三库交叉回归（SQLite / MySQL / PostgreSQL）。
// 跑法：go test -tags crossdb -v ./wafbackup/ -run TestBackupRestoreCrossEngine
package wafbackup

import (
	"SamWaf/customtype"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/wafdb"
	"SamWaf/wafdb/dialect"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sqlitedriver "github.com/samwafgo/sqlitedriver"
	mysqldriver "gorm.io/driver/mysql"
	pgdriver "gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const xtestBackupDB = "samwaf_xtest_backup"

var backupSilentCfg = &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}

func TestBackupRestoreCrossEngine(t *testing.T) {
	withFastKDF(t)
	engines := map[string]func(*testing.T) (*gorm.DB, func()){
		"sqlite":   setupBackupCoreSQLite,
		"mysql":    setupBackupCoreMySQL,
		"postgres": setupBackupCorePostgres,
	}
	for name, setup := range engines {
		t.Run(name, func(t *testing.T) {
			db, done := setup(t)
			if db == nil {
				t.Skip("引擎不可用，跳过")
			}
			defer done()
			runBackupCrossEngineAssertions(t, db)
		})
	}
}

func runBackupCrossEngineAssertions(t *testing.T, db *gorm.DB) {
	t.Helper()
	encA, decA := makeMockDEK(t)
	encB, decB := makeMockDEK(t)

	now := customtype.JsonTime(time.Now().Truncate(time.Second))
	baseA := func(id string) baseorm.BaseOrm {
		return baseorm.BaseOrm{Id: id, USER_CODE: "xuser-A", Tenant_ID: "xtenant-A", CREATE_TIME: now, UPDATE_TIME: now}
	}

	gptEncA, _ := encA("crossdb-secret-token")
	mustCreate(t, db, &model.Hosts{
		BaseOrm: baseA("gh-a"), Code: "x-global-A", Host: "全局网站", GLOBAL_HOST: 1, DEFENSE_JSON: `{"sqli":1}`,
	})
	mustCreate(t, db, &model.Hosts{
		BaseOrm: baseA("h-1"), Code: "x-site-1", Host: "cross.xxxx.com", Port: 80, GUARD_STATUS: 1, START_STATUS: 0,
	})
	mustCreate(t, db, &model.IPBlockList{
		BaseOrm: baseA("ipb-0"), HostCode: "x-global-A", Ip: "198.51.100.88", IsEnable: 0, Remarks: "zero-check",
	})
	mustCreate(t, db, &model.Tunnel{
		BaseOrm: baseA("tun-1"), Code: "xtun-1", Name: "t1", Port: "2200", Protocol: "tcp",
		RegionProtection: `{"enabled":true,"mode":"allow","countries":["CN"]}`,
		DDNSProtection:   `{"enabled":false}`,
	})
	mustCreate(t, db, &model.SystemConfig{
		BaseOrm: baseA("sc-1"), ItemClass: "ai", Item: "gpt_token", Value: gptEncA,
	})
	mustCreate(t, db, &model.SslConfig{
		BaseOrm: baseA("ssl-1"), Domains: "cross.xxxx.com", CertContent: "C1", KeyContent: "K1",
	})

	// 1. 导出 tenant-A / user-A
	useMockDEK(t, encA, decA)
	exp, err := ExportArchive(db, ExportRequest{
		Modules:        []string{"hosts", "ip_block_lists", "tunnels", "system_configs", "ssl_configs"},
		IncludeSecrets: true,
		Passphrase:     "CrossDB#2026",
		SamWafVersion:  "v1.3.26",
		TenantID:       "xtenant-A",
		UserCode:       "xuser-A",
	})
	if err != nil {
		t.Fatalf("导出失败: %v", err)
	}

	// 清理租户 A 刚才用于导出的主键冲突行，另留一条不同 ID 的租户 A 哨兵行验证覆盖租户 B 时不会误删其他租户数据。
	for _, tbl := range []string{"hosts", "ip_block_lists", "tunnels", "system_configs", "ssl_configs"} {
		db.Table(tbl).Where("tenant_id = ? AND user_code = ?", "xtenant-A", "xuser-A").Delete(nil)
	}
	mustCreate(t, db, &model.Hosts{
		BaseOrm: baseA("sentinel-a-only"), Code: "sentinel-code-A", Host: "keep-a.xxxx.com", Port: 8080,
	})

	// 2. 模拟新设备 B（独立 tenant-B / user-B、独立全局网站 UUID 与 DEK-B）
	baseB := baseorm.BaseOrm{Id: "gh-b", USER_CODE: "xuser-B", Tenant_ID: "xtenant-B", CREATE_TIME: now, UPDATE_TIME: now}
	mustCreate(t, db, &model.Hosts{
		BaseOrm: baseB, Code: "x-global-B", Host: "全局网站", GLOBAL_HOST: 1,
	})

	m, p, err := DecodeArchive(exp.ArchiveBytes, "CrossDB#2026")
	if err != nil {
		t.Fatalf("解包失败: %v", err)
	}
	// 注入新版本未知列，验证三库均安全忽略
	p.Tables["hosts"][1]["future_unknown_col"] = "ignored"

	useMockDEK(t, encB, decB)
	applyRes, err := ApplyImport(db, m, p, ImportOptions{
		Mode:          ImportModeReplace,
		TenantID:      "xtenant-B",
		UserCode:      "xuser-B",
		TargetVersion: "v1.3.26",
	})
	if err != nil {
		t.Fatalf("导入失败: %v", err)
	}
	if applyRes.TotalInserted == 0 {
		t.Fatalf("导入行数为 0: %+v", applyRes)
	}

	// 验证租户 A 哨兵行未被租户 B 覆盖清理误删
	var cntA int64
	db.Model(&model.Hosts{}).Where("tenant_id = ? AND user_code = ? AND id = ?", "xtenant-A", "xuser-A", "sentinel-a-only").Count(&cntA)
	if cntA != 1 {
		t.Fatalf("覆盖租户 B 时不应删除租户 A 哨兵行，实际 cntA=%d", cntA)
	}

	// 验证租户 B 零值 IsEnable=0 与全局 UUID 重映射
	var ipb model.IPBlockList
	if err := db.Where("tenant_id = ? AND user_code = ? AND ip = ?", "xtenant-B", "xuser-B", "198.51.100.88").First(&ipb).Error; err != nil {
		t.Fatalf("查询租户 B IP黑名单失败: %v", err)
	}
	if ipb.IsEnable != 0 || ipb.HostCode != "x-global-B" {
		t.Fatalf("三库零值或全局 UUID 重映射异常: %+v", ipb)
	}

	// 验证租户 B DEK-B 重加密
	var sc model.SystemConfig
	if err := db.Where("tenant_id = ? AND user_code = ? AND item = ?", "xtenant-B", "xuser-B", "gpt_token").First(&sc).Error; err != nil {
		t.Fatalf("查询租户 B system_configs 失败: %v", err)
	}
	if plain, err := decB(sc.Value, nil); err != nil || plain != "crossdb-secret-token" {
		t.Fatalf("三库 DEK-B 重加密验证失败: plain=%q err=%v", plain, err)
	}

	// 验证 Tunnel json:"-" 字段
	var tun model.Tunnel
	if err := db.Where("tenant_id = ? AND user_code = ? AND code = ?", "xtenant-B", "xuser-B", "xtun-1").First(&tun).Error; err != nil {
		t.Fatalf("查询租户 B tunnel 失败: %v", err)
	}
	if !strings.Contains(tun.RegionProtection, `"CN"`) {
		t.Fatalf("三库 Tunnel RegionProtection 丢失: %q", tun.RegionProtection)
	}
}

func setupBackupCoreSQLite(t *testing.T) (*gorm.DB, func()) {
	dialect.Register(&dialect.SQLiteDialect{})
	dsn := filepath.Join(t.TempDir(), "core.db") + "?_db_key=" + url.QueryEscape("kcore")
	db, err := gorm.Open(sqlitedriver.Open(dsn), backupSilentCfg)
	if err != nil {
		t.Logf("sqlite 打开失败（跳过）: %v", err)
		return nil, nil
	}
	if err := wafdb.RunCoreDBMigrations(db); err != nil {
		t.Fatalf("sqlite core 迁移失败: %v", err)
	}
	return db, func() {
		if s, e := db.DB(); e == nil {
			_ = s.Close()
		}
	}
}

func setupBackupCoreMySQL(t *testing.T) (*gorm.DB, func()) {
	base := os.Getenv("SAMWAF_TEST_MYSQL_DSN")
	if base == "" {
		base = "root:canteen1@tcp(127.0.0.1:3306)/"
	}
	root, err := gorm.Open(mysqldriver.Open(base+"?parseTime=true"), backupSilentCfg)
	if err != nil {
		t.Logf("mysql 连接失败（跳过）: %v", err)
		return nil, nil
	}
	root.Exec("DROP DATABASE IF EXISTS " + xtestBackupDB)
	if err := root.Exec("CREATE DATABASE " + xtestBackupDB + " CHARACTER SET utf8mb4").Error; err != nil {
		t.Logf("mysql 建库失败（跳过）: %v", err)
		return nil, nil
	}
	dialect.Register(&dialect.MySQLDialect{})
	db, err := gorm.Open(mysqldriver.Open(base+xtestBackupDB+"?charset=utf8mb4&parseTime=True&loc=Local"), backupSilentCfg)
	if err != nil {
		t.Fatalf("mysql 打开失败: %v", err)
	}
	if err := wafdb.RunCoreDBMigrations(db); err != nil {
		t.Fatalf("mysql core 迁移失败: %v", err)
	}
	return db, func() {
		if s, e := db.DB(); e == nil {
			_ = s.Close()
		}
		root.Exec("DROP DATABASE IF EXISTS " + xtestBackupDB)
		if s, e := root.DB(); e == nil {
			_ = s.Close()
		}
	}
}

func setupBackupCorePostgres(t *testing.T) (*gorm.DB, func()) {
	base := os.Getenv("SAMWAF_TEST_PG_DSN")
	if base == "" {
		base = "postgres://postgres:postgres@127.0.0.1:5432/"
	}
	root, err := gorm.Open(pgdriver.Open(base+"postgres?sslmode=disable"), backupSilentCfg)
	if err != nil {
		t.Logf("postgres 连接失败（跳过）: %v", err)
		return nil, nil
	}
	root.Exec("DROP DATABASE IF EXISTS " + xtestBackupDB)
	if err := root.Exec("CREATE DATABASE " + xtestBackupDB + " ENCODING 'UTF8'").Error; err != nil {
		t.Logf("postgres 建库失败（跳过）: %v", err)
		return nil, nil
	}
	dialect.Register(&dialect.PostgresDialect{})
	db, err := gorm.Open(pgdriver.Open(base+xtestBackupDB+"?sslmode=disable&TimeZone=Asia/Shanghai"), backupSilentCfg)
	if err != nil {
		t.Fatalf("postgres 打开失败: %v", err)
	}
	if err := wafdb.RunCoreDBMigrations(db); err != nil {
		t.Fatalf("postgres core 迁移失败: %v", err)
	}
	return db, func() {
		if s, e := db.DB(); e == nil {
			_ = s.Close()
		}
		root.Exec("DROP DATABASE IF EXISTS " + xtestBackupDB)
		if s, e := root.DB(); e == nil {
			_ = s.Close()
		}
	}
}
