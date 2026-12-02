//go:build crossdb

package waftask

import (
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/wafdb/dialect"
	"errors"
	"fmt"
	"testing"
	"time"

	"gorm.io/gorm"
)

// TestCrossEngine_StatsP0_Tasks 跨 SQLite / MySQL / PostgreSQL 三库验证：
// 1. CollectStatsFromLogs 单事务批量聚合；
// 2. RunStatsDataCleanup 单表手动清理（即使 clean_enabled=0）；
// 3. GetStatsDBStatus 与 CompactStatsDB 三引擎适配。
func TestCrossEngine_StatsP0_Tasks(t *testing.T) {
	engines := map[string]func(*testing.T) (*gorm.DB, func()){
		"sqlite":   setupAnalysisSQLite,
		"mysql":    setupAnalysisMySQL,
		"postgres": setupAnalysisPostgres,
	}
	for name, setup := range engines {
		name, setup := name, setup
		t.Run(name, func(t *testing.T) {
			db, done := setup(t)
			if db == nil {
				t.Skip("引擎不可用，跳过")
			}
			defer done()

			oldCore, oldStats := global.GWAF_LOCAL_DB, global.GWAF_LOCAL_STATS_DB
			oldTenant, oldUser := global.GWAF_TENANT_ID, global.GWAF_USER_CODE
			oldTagDB := global.GDATA_IP_TAG_DB
			defer func() {
				global.GWAF_LOCAL_DB = oldCore
				global.GWAF_LOCAL_STATS_DB = oldStats
				global.GWAF_TENANT_ID = oldTenant
				global.GWAF_USER_CODE = oldUser
				global.GDATA_IP_TAG_DB = oldTagDB
			}()

			global.GWAF_TENANT_ID = "xtest_tenant"
			global.GWAF_USER_CODE = "xtest_user"
			global.GDATA_IP_TAG_DB = 1
			global.GWAF_LOCAL_DB = db
			global.GWAF_LOCAL_STATS_DB = db

			if err := db.AutoMigrate(&model.DataRetentionPolicy{}); err != nil {
				t.Fatalf("[%s] migrate policy: %v", name, err)
			}
			now := customtype.JsonTime(time.Now())
			db.Where("table_name = ?", "stats_ip_days").Delete(&model.DataRetentionPolicy{})
			if err := db.Create(&model.DataRetentionPolicy{
				BaseOrm: baseorm.BaseOrm{
					Id: fmt.Sprintf("pol_%s", name), USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID,
					CREATE_TIME: now, UPDATE_TIME: now,
				},
				TableName: "stats_ip_days", DbType: "stats", RetainDays: 30, RetainRows: 0,
				DayField: "day", DayFieldType: "int_day", RowOrderField: "day", RowOrderDir: "DESC",
				CleanEnabled: 0,
			}).Error; err != nil {
				t.Fatalf("[%s] seed policy: %v", name, err)
			}

			// 1. CollectStatsFromLogs 单事务批量聚合
			ts := time.Now()
			day := int(ts.Year()*10000 + int(ts.Month())*100 + ts.Day())
			CollectStatsFromLogs([]*innerbean.WebLog{
				{
					USER_CODE: global.GWAF_USER_CODE, TenantId: global.GWAF_TENANT_ID,
					HOST_CODE: "h_p0", HOST: "xxxx.com", Day: day,
					SRC_IP: "198.51.100.1", ACTION: "阻止", RULE: "SQL注入",
					COUNTRY: "中国", PROVINCE: "广东", CITY: "深圳",
					UNIX_ADD_TIME: ts.UnixMilli(), TimeSpent: 12,
				},
				{
					USER_CODE: global.GWAF_USER_CODE, TenantId: global.GWAF_TENANT_ID,
					HOST_CODE: "h_p0", HOST: "xxxx.com", Day: day,
					SRC_IP: "198.51.100.2", ACTION: "放行", RULE: "",
					COUNTRY: "中国", PROVINCE: "广东", CITY: "深圳",
					UNIX_ADD_TIME: ts.UnixMilli(), TimeSpent: 6,
				},
			})

			var dayCnt, ipDayCnt, siteDayCnt int64
			db.Model(&model.StatsDay{}).Where("host_code = ?", "h_p0").Count(&dayCnt)
			db.Model(&model.StatsIPDay{}).Where("host_code = ?", "h_p0").Count(&ipDayCnt)
			db.Model(&model.StatsSiteDay{}).Where("host_code = ?", "h_p0").Count(&siteDayCnt)
			if dayCnt != 2 || ipDayCnt != 2 || siteDayCnt != 1 {
				t.Fatalf("[%s] 聚合结果异常: day=%d ipDay=%d siteDay=%d", name, dayCnt, ipDayCnt, siteDayCnt)
			}

			// 2. 单表手动清理（即使 clean_enabled=0）
			if err := db.Create(&model.StatsIPDay{
				BaseOrm: baseorm.BaseOrm{
					Id: fmt.Sprintf("old_ip_%s", name), USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID,
					CREATE_TIME: now, UPDATE_TIME: now,
				},
				HostCode: "h_old", Day: 20200101, Host: "xxxx.com", Type: "阻止", Count: 1, IP: "203.0.113.9",
			}).Error; err != nil {
				t.Fatalf("[%s] seed old stats_ip_days: %v", name, err)
			}
			cleanRes, err := RunStatsDataCleanup("stats_ip_days", false)
			if err != nil {
				t.Fatalf("[%s] 单表清理失败: %v", name, err)
			}
			if cleanRes.PoliciesRun != 1 || cleanRes.TotalDeleted < 1 {
				t.Fatalf("[%s] 期望清理>=1行，实得 %+v", name, cleanRes)
			}

			// 3. GetStatsDBStatus 与 CompactStatsDB 三引擎适配
			st, err := GetStatsDBStatus("")
			if err != nil {
				t.Fatalf("[%s] GetStatsDBStatus 失败: %v", name, err)
			}
			if st.DbEngine != dialect.Get().Name() {
				t.Fatalf("引擎不匹配: got %s want %s", st.DbEngine, dialect.Get().Name())
			}

			_, err = CompactStatsDB("")
			switch name {
			case "mysql":
				if !errors.Is(err, ErrStatsVacuumUnsupported) {
					t.Fatalf("[mysql] 期望返回 ErrStatsVacuumUnsupported，实得 %v", err)
				}
			case "sqlite", "postgres":
				if err != nil {
					t.Fatalf("[%s] CompactStatsDB 失败: %v", name, err)
				}
			}
		})
	}
}
