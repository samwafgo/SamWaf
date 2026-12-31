//go:build crossdb

// 报告任务表与队列去重的三库兼容回归。
// 复现路径：迁移已建表但旧实例缺 security_report_tasks/security_report_settings，
// 升级迁移必须补列建表，且任务唯一键、租户回调、队列过滤在三种引擎下行为一致。
package waf_service

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/wafdb"
	"SamWaf/wafreport"
	"context"
	"testing"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func runReportCases(t *testing.T, db *gorm.DB) {
	t.Run("ReportTablesAndUniqueKey", func(t *testing.T) {
		if !db.Migrator().HasTable(&model.SecurityReportSettings{}) {
			t.Fatal("security_report_settings 表不存在")
		}
		if !db.Migrator().HasTable(&model.SecurityReportTask{}) {
			t.Fatal("security_report_tasks 表不存在")
		}

		now := time.Now().Unix()
		cfg, err := encodeReportConfig(wafreport.DefaultConfig())
		if err != nil {
			t.Fatalf("encode config: %v", err)
		}
		row := model.SecurityReportSettings{TenantID: global.GWAF_TENANT_ID, UserCode: global.GWAF_USER_CODE, SettingsCipher: cfg, StartedAt: now, Revision: 1}
		must(t, db.Exec("DELETE FROM security_report_settings WHERE tenant_id = ?", global.GWAF_TENANT_ID).Error)
		must(t, db.Create(&row).Error)

		must(t, db.Exec("DELETE FROM security_report_tasks WHERE tenant_id = ?", global.GWAF_TENANT_ID).Error)
		dedup := "dedup-report-0123456789abcdef"
		t1 := model.SecurityReportTask{ID: "report-task-0123456789abcdef", TenantID: global.GWAF_TENANT_ID, UserCode: global.GWAF_USER_CODE, DedupKey: dedup,
			Kind: "daily", RangeStart: now - 86400, RangeEnd: now, CreatedAt: now, Status: "queued", Source: "schedule", ConfigCipher: cfg}
		must(t, db.Create(&t1).Error)

		// OnConflict(DoNothing) 与唯一索引配合：重复 dedup 不产生第二行。
		t2 := t1
		t2.ID = "report-task-fedcba9876543210"
		res := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&t2)
		must(t, res.Error)
		var count int64
		must(t, db.Raw("SELECT COUNT(*) FROM security_report_tasks WHERE tenant_id = ? AND dedup_key = ?", global.GWAF_TENANT_ID, dedup).Scan(&count).Error)
		if count != 1 {
			t.Fatalf("唯一键约束未生效，重复行被写入 count=%d", count)
		}

		// 队列过滤：queued/running 计数只统计当前租户。
		must(t, db.Raw("SELECT COUNT(*) FROM security_report_tasks WHERE tenant_id = ? AND status IN ?", global.GWAF_TENANT_ID, []string{"queued", "running"}).Scan(&count).Error)
		if count != 1 {
			t.Fatalf("队列计数=%d want 1", count)
		}
		var ids []string
		must(t, db.Raw("SELECT id FROM security_report_tasks WHERE tenant_id = ? AND status = ? ORDER BY created_at ASC, id ASC", global.GWAF_TENANT_ID, "queued").Scan(&ids).Error)
		if len(ids) != 1 || ids[0] != t1.ID {
			t.Fatalf("队列行数=%d want 1 id=%v", len(ids), ids)
		}
	})

	t.Run("ReportSchemaColumnTypes", func(t *testing.T) {
		for _, col := range []struct{ table, column string }{
			{"security_report_settings", "settings_cipher"},
			{"security_report_tasks", "config_cipher"},
			{"security_report_tasks", "artifact_key"},
			{"security_report_tasks", "error_message"},
			{"security_report_tasks", "size_bytes"},
			{"security_report_tasks", "completed_at"},
		} {
			if !db.Migrator().HasColumn(&model.SecurityReportTask{}, col.column) && !db.Migrator().HasColumn(&model.SecurityReportSettings{}, col.column) {
				t.Fatalf("列不存在: %s.%s", col.table, col.column)
			}
		}
	})
}

// 直接调用迁移的表结构检查，避免依赖具体迁移文件名。
func runReportMigrationCases(t *testing.T, db *gorm.DB) {
	t.Run("ReportMigrationCreatesTables", func(t *testing.T) {
		must(t, wafdb.RunCoreDBMigrations(db))
		if !db.Migrator().HasTable(&model.SecurityReportSettings{}) || !db.Migrator().HasTable(&model.SecurityReportTask{}) {
			t.Fatal("安全报告迁移未创建表")
		}
	})
}

// 报告指标采集三库兼容回归（覆盖 MySQL 8.0+ 保留字与各引擎聚合语法）。
func runReportCollectCases(t *testing.T, x *xdb) {
	t.Run("CollectPeriodsAndOverview", func(t *testing.T) {
		must(t, x.stats.Exec("DELETE FROM stats_site_days WHERE tenant_id = ?", global.GWAF_TENANT_ID).Error)
		must(t, x.stats.Exec("DELETE FROM stats_ip_days WHERE tenant_id = ?", global.GWAF_TENANT_ID).Error)
		must(t, x.stats.Exec("DELETE FROM stats_days WHERE tenant_id = ?", global.GWAF_TENANT_ID).Error)

		must(t, x.stats.Create(&model.StatsSiteDay{
			BaseOrm: newBase("rc-site-cur-1"), HostCode: "h1", Day: 20261230,
			TotalCount: 100, AttackCount: 15, NormalCount: 85,
			TrafficIn: 1024, TrafficOut: 2048, TotalTimeSpent: 500,
		}).Error)
		must(t, x.stats.Create(&model.StatsSiteDay{
			BaseOrm: newBase("rc-site-prev-1"), HostCode: "h1", Day: 20261229,
			TotalCount: 50, AttackCount: 5, NormalCount: 45,
			TrafficIn: 512, TrafficOut: 1024, TotalTimeSpent: 250,
		}).Error)

		for _, row := range []model.StatsIPDay{
			{BaseOrm: newBase("rc-ip-cur-1"), HostCode: "h1", Day: 20261230, IP: "192.0.2.10", Type: "阻止", Count: 10},
			{BaseOrm: newBase("rc-ip-cur-2"), HostCode: "h1", Day: 20261230, IP: "192.0.2.11", Type: "放行", Count: 85},
			{BaseOrm: newBase("rc-ip-prev-1"), HostCode: "h1", Day: 20261229, IP: "192.0.2.12", Type: "阻止", Count: 5},
		} {
			must(t, x.stats.Create(&row).Error)
		}

		for _, row := range []model.StatsDay{
			{BaseOrm: newBase("rc-act-cur-1"), HostCode: "h1", Day: 20261230, Type: "阻止", Count: 15},
			{BaseOrm: newBase("rc-act-cur-2"), HostCode: "h1", Day: 20261230, Type: "放行", Count: 85},
		} {
			must(t, x.stats.Create(&row).Error)
		}

		rng, err := wafreport.NewRange(wafreport.Daily, time.Date(2026, 12, 30, 12, 0, 0, 0, time.Local))
		must(t, err)
		collector := &ReportCollector{
			StatsDB:       x.stats,
			LogDB:         x.logdb,
			CoreDB:        x.core,
			Version:       "test-v1",
			WebVersion:    "test-web",
			AccessLogMode: "db",
		}
		req := wafreport.Request{
			ID:          "crossdb-report-collect",
			Kind:        wafreport.Daily,
			Range:       rng,
			Locale:      "zh-CN",
			TopN:        10,
			GeneratedAt: time.Date(2026, 12, 31, 0, 30, 0, 0, time.Local),
		}
		report, err := collector.Collect(context.Background(), req)
		fatalIf(t, err)

		if report.Current.Summary.State != wafreport.OK || report.Current.Summary.Data.Requests != 100 || report.Current.Summary.Data.Blocked != 15 {
			t.Fatalf("Current.Summary 异常: %+v", report.Current.Summary)
		}
		if report.Previous.Summary.State != wafreport.OK || report.Previous.Summary.Data.Requests != 50 || report.Previous.Summary.Data.Blocked != 5 {
			t.Fatalf("Previous.Summary 异常: %+v", report.Previous.Summary)
		}
		if report.Current.IPs.State != wafreport.OK || report.Current.IPs.Data.Distinct != 2 || report.Current.IPs.Data.BlockedDistinct != 1 {
			t.Fatalf("Current.IPs 异常: %+v", report.Current.IPs)
		}
		if report.Previous.IPs.State != wafreport.OK || report.Previous.IPs.Data.Distinct != 1 || report.Previous.IPs.Data.BlockedDistinct != 1 {
			t.Fatalf("Previous.IPs 异常: %+v", report.Previous.IPs)
		}
		if report.Current.Actions.State != wafreport.OK || len(report.Current.Actions.Data) != 2 {
			t.Fatalf("Current.Actions 异常: %+v", report.Current.Actions)
		}
	})
}
