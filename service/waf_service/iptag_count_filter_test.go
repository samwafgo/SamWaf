package waf_service

import (
	"SamWaf/common/i18n"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	crequest "SamWaf/model/common/request"
	"SamWaf/model/request"
	"SamWaf/wafdb/dialect"
	"path/filepath"
	"testing"

	sqlitedriver "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
)

func TestGetAttackIpListCountMatchesLocalizedFilter(t *testing.T) {
	dialect.Register(&dialect.SQLiteDialect{})
	db, err := gorm.Open(sqlitedriver.Open(filepath.Join(t.TempDir(), "iptag.db")), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&model.IPTag{}, &model.StatsIPDay{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	oldDB, oldStatsDB, oldMode := global.GWAF_LOCAL_DB, global.GWAF_LOCAL_STATS_DB, global.GDATA_IP_TAG_DB
	t.Cleanup(func() {
		global.GWAF_LOCAL_DB, global.GWAF_LOCAL_STATS_DB, global.GDATA_IP_TAG_DB = oldDB, oldStatsDB, oldMode
	})
	global.GWAF_LOCAL_DB = db
	global.GWAF_LOCAL_STATS_DB = db
	global.GDATA_IP_TAG_DB = 0

	seed := func(ip, tag string, cnt int64) {
		b := baseorm.BaseOrm{Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE}
		b.Id = ip + "_" + tag
		if err := db.Create(&model.IPTag{BaseOrm: b, IP: ip, IPTag: tag, Cnt: cnt}).Error; err != nil {
			t.Fatalf("seed %s: %v", ip, err)
		}
	}
	seed("1.1.1.1", "SQL注入", 10)
	seed("2.2.2.2", "SQL注入", 3)
	seed("3.3.3.3", "目录穿越漏洞", 4)

	for _, tc := range []struct {
		lang  string
		input string
	}{
		{"zh_CN", "SQL注入"},
		{"en_US", i18n.RuleLabel("en_US", "SQL注入")},
		{"ru_RU", i18n.RuleLabel("ru_RU", "SQL注入")},
	} {
		rows, total, err := (&WafLogService{}).GetAttackIpListApi(request.WafAttackIpTagSearch{
			Rule:     tc.input,
			PageInfo: crequest.PageInfo{PageIndex: 1, PageSize: 20},
		})
		if err != nil {
			t.Fatalf("%s query %q error: %v", tc.lang, tc.input, err)
		}
		if total != 2 || len(rows) != 2 || total != int64(len(rows)) {
			t.Fatalf("%s filter %q: total=%d len(rows)=%d, want both 2", tc.lang, tc.input, total, len(rows))
		}
	}
}
