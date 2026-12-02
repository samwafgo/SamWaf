//go:build crossdb

package waf_service

import (
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/wafdb"
	"testing"
	"time"
)

// TestCrossEngine_StatsP0_BenignClean 跨 SQLite / MySQL / PostgreSQL 三库验证：
// 1. CleanLegacyBenignIPTags 主键游标清理（仅删「正常」、保留攻击标签）与完成标记持久化；
// 2. RunIPTagBackfill 空表安全退出。
func TestCrossEngine_StatsP0_BenignClean(t *testing.T) {
	oldCore, oldStats := global.GWAF_LOCAL_DB, global.GWAF_LOCAL_STATS_DB
	oldTenant, oldUser := global.GWAF_TENANT_ID, global.GWAF_USER_CODE
	oldPause := ipTagCleanPause
	t.Cleanup(func() {
		global.GWAF_LOCAL_DB = oldCore
		global.GWAF_LOCAL_STATS_DB = oldStats
		global.GWAF_TENANT_ID = oldTenant
		global.GWAF_USER_CODE = oldUser
		ipTagCleanPause = oldPause
	})
	global.GWAF_TENANT_ID = xtestTenant
	global.GWAF_USER_CODE = xtestUser
	ipTagCleanPause = 0

	for _, eng := range xengines() {
		eng := eng
		t.Run(eng.name, func(t *testing.T) {
			x, cleanup := eng.setup(t)
			if x == nil {
				t.Skipf("%s 未就绪，跳过", eng.name)
			}
			defer cleanup()
			global.GWAF_LOCAL_DB = x.core
			global.GWAF_LOCAL_STATS_DB = x.stats

			now := customtype.JsonTime(time.Now())
			x.core.Where("item = ?", benignCleanedConfigItem).Delete(&model.SystemConfig{})
			x.stats.Where("1 = 1").Delete(&model.IPTag{})

			seed := []model.IPTag{
				{BaseOrm: baseorm.BaseOrm{Id: "x_001", USER_CODE: xtestUser, Tenant_ID: xtestTenant, CREATE_TIME: now, UPDATE_TIME: now}, IP: "1.1.1.1", IPTag: "SQL注入", Cnt: 3},
				{BaseOrm: baseorm.BaseOrm{Id: "x_002", USER_CODE: xtestUser, Tenant_ID: xtestTenant, CREATE_TIME: now, UPDATE_TIME: now}, IP: "1.1.1.2", IPTag: "正常", Cnt: 10},
				{BaseOrm: baseorm.BaseOrm{Id: "x_003", USER_CODE: xtestUser, Tenant_ID: xtestTenant, CREATE_TIME: now, UPDATE_TIME: now}, IP: "1.1.1.3", IPTag: "正常", Cnt: 5},
				{BaseOrm: baseorm.BaseOrm{Id: "x_004", USER_CODE: xtestUser, Tenant_ID: xtestTenant, CREATE_TIME: now, UPDATE_TIME: now}, IP: "1.1.1.4", IPTag: "CC攻击", Cnt: 2},
			}
			if err := x.stats.Create(&seed).Error; err != nil {
				t.Fatalf("seed ip_tags: %v", err)
			}

			CleanLegacyBenignIPTags()

			var benignCnt, attackCnt int64
			x.stats.Model(&model.IPTag{}).Where("ip_tag = ?", "正常").Count(&benignCnt)
			x.stats.Model(&model.IPTag{}).Where("ip_tag <> ?", "正常").Count(&attackCnt)
			if benignCnt != 0 || attackCnt != 2 {
				t.Fatalf("[%s] 期望 benign=0 attack=2，实得 benign=%d attack=%d", eng.name, benignCnt, attackCnt)
			}
			if !isBenignIPTagsCleaned() {
				t.Fatalf("[%s] 应已写入完成标记", eng.name)
			}

			wafdb.RunIPTagBackfill()
		})
	}
}
