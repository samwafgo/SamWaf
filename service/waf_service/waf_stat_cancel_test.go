package waf_service

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/request"
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"

	sqlite "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func openEncryptedStatTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	path := t.TempDir() + "/stats_enc.db"
	dsn := fmt.Sprintf("%s?_db_key=%s&_journal_mode=WAL&_busy_timeout=5000&_synchronous=NORMAL&_cache_size=-8192",
		path, url.QueryEscape("stat_cancel_test_key"))
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("打开加密统计测试库失败: %v", err)
	}
	if err := db.AutoMigrate(&model.StatsDay{}, &model.StatsIPDay{}, &model.StatsSiteHour{}, &model.StatsSiteDay{}, &model.IPTag{}); err != nil {
		t.Fatalf("迁移统计表失败: %v", err)
	}
	t.Cleanup(func() {
		if s, err := db.DB(); err == nil {
			_ = s.Close()
		}
	})
	return db
}

func TestWafStatContextCanceledImmediateReturn(t *testing.T) {
	db := openEncryptedStatTestDB(t)
	origStats := global.GWAF_LOCAL_STATS_DB
	origCore := global.GWAF_LOCAL_DB
	origTenant := global.GWAF_TENANT_ID
	origUser := global.GWAF_USER_CODE
	global.GWAF_LOCAL_STATS_DB = db
	global.GWAF_LOCAL_DB = db
	global.GWAF_TENANT_ID = "t1"
	global.GWAF_USER_CODE = "u1"
	t.Cleanup(func() {
		global.GWAF_LOCAL_STATS_DB = origStats
		global.GWAF_LOCAL_DB = origCore
		global.GWAF_TENANT_ID = origTenant
		global.GWAF_USER_CODE = origUser
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := WafStatServiceApp.StatHomeSumDayApiWithContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("StatHomeSumDayApiWithContext 应返回 context.Canceled, got=%v", err)
	}
	if _, err := WafStatServiceApp.StatHomeSumDayTopIPRangeApiWithContext(ctx, request.WafStatsDayRangeReq{
		StartDay: "20261210", EndDay: "20261216",
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("StatHomeSumDayTopIPRangeApiWithContext 应返回 context.Canceled, got=%v", err)
	}
}

func TestStatHomeSumDayTopIPRangeBatchIPTags(t *testing.T) {
	db := openEncryptedStatTestDB(t)
	origStats := global.GWAF_LOCAL_STATS_DB
	origCore := global.GWAF_LOCAL_DB
	origTenant := global.GWAF_TENANT_ID
	origUser := global.GWAF_USER_CODE
	global.GWAF_LOCAL_STATS_DB = db
	global.GWAF_LOCAL_DB = db
	global.GWAF_TENANT_ID = "t1"
	global.GWAF_USER_CODE = "u1"
	t.Cleanup(func() {
		global.GWAF_LOCAL_STATS_DB = origStats
		global.GWAF_LOCAL_DB = origCore
		global.GWAF_TENANT_ID = origTenant
		global.GWAF_USER_CODE = origUser
	})

	base := baseorm.BaseOrm{USER_CODE: "u1", Tenant_ID: "t1"}
	seedIPs := []model.StatsIPDay{
		{BaseOrm: baseorm.BaseOrm{Id: "1", USER_CODE: "u1", Tenant_ID: "t1"}, Day: 20261216, Type: "阻止", IP: "203.0.113.1", Count: 500},
		{BaseOrm: baseorm.BaseOrm{Id: "2", USER_CODE: "u1", Tenant_ID: "t1"}, Day: 20261216, Type: "阻止", IP: "203.0.113.2", Count: 200},
		{BaseOrm: baseorm.BaseOrm{Id: "3", USER_CODE: "u1", Tenant_ID: "t1"}, Day: 20261216, Type: "放行", IP: "198.51.100.1", Count: 300},
	}
	if err := db.Create(&seedIPs).Error; err != nil {
		t.Fatalf("写入 StatsIPDay 失败: %v", err)
	}
	_ = base
	seedTags := []model.IPTag{
		{BaseOrm: baseorm.BaseOrm{Id: "t1", USER_CODE: "u1", Tenant_ID: "t1"}, IP: "203.0.113.1", IPTag: "目录穿越漏洞", Cnt: 300},
		{BaseOrm: baseorm.BaseOrm{Id: "t2", USER_CODE: "u1", Tenant_ID: "t1"}, IP: "203.0.113.1", IPTag: "SQL注入", Cnt: 200},
		{BaseOrm: baseorm.BaseOrm{Id: "t3", USER_CODE: "u1", Tenant_ID: "t1"}, IP: "198.51.100.1", IPTag: "扫描敏感路径", Cnt: 10},
	}
	if err := db.Create(&seedTags).Error; err != nil {
		t.Fatalf("写入 IPTag 失败: %v", err)
	}

	res, err := WafStatServiceApp.StatHomeSumDayTopIPRangeApiWithContext(context.Background(), request.WafStatsDayRangeReq{
		StartDay: "20261216", EndDay: "20261216",
	})
	if err != nil {
		t.Fatalf("查询 TopIP 失败: %v", err)
	}
	if len(res.AttackIPOfRange) != 2 || res.AttackIPOfRange[0].IP != "203.0.113.1" || len(res.AttackIPOfRange[0].IPTag) != 2 {
		t.Fatalf("攻击 TopIP 或批量标签不匹配: %+v", res.AttackIPOfRange)
	}
	if len(res.NormalIPOfRange) != 1 || res.NormalIPOfRange[0].IP != "198.51.100.1" || len(res.NormalIPOfRange[0].IPTag) != 1 {
		t.Fatalf("正常 TopIP 或批量标签不匹配: %+v", res.NormalIPOfRange)
	}
}
