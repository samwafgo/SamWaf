package waf_service

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"SamWaf/common/uuid"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	commonreq "SamWaf/model/common/request"
	"SamWaf/model/request"
	"SamWaf/wafdb/dialect"

	sqlite "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestBuildAttackIPOrderBy(t *testing.T) {
	cases := []struct {
		name           string
		sortBy         string
		sortDescending string
		want           string
	}{
		{"empty_default", "", "", "latest_time DESC, ip ASC"},
		{"empty_with_asc_still_default", "", "asc", "latest_time DESC, ip ASC"},
		{"deny_num_desc", "deny_num", "desc", "deny_num DESC, latest_time DESC, ip ASC"},
		{"deny_num_default_desc", "deny_num", "", "deny_num DESC, latest_time DESC, ip ASC"},
		{"deny_num_asc_mixed_case", " DENY_NUM ", " ASC ", "deny_num ASC, latest_time DESC, ip ASC"},
		{"first_time_desc", "first_time", "desc", "first_time DESC, ip ASC"},
		{"first_time_asc", "first_time", "asc", "first_time ASC, ip ASC"},
		{"latest_time_desc", "latest_time", "desc", "latest_time DESC, ip ASC"},
		{"latest_time_asc", "latest_time", "asc", "latest_time ASC, ip ASC"},
		{"pass_num_not_allowed", "pass_num", "desc", "latest_time DESC, ip ASC"},
		{"ip_not_allowed", "ip", "asc", "latest_time DESC, ip ASC"},
		{"sql_injection_fallback", "deny_num DESC; DROP TABLE ip_tags --", "asc", "latest_time DESC, ip ASC"},
		{"invalid_dir_defaults_desc", "deny_num", "asc; DROP TABLE ip_tags", "deny_num DESC, latest_time DESC, ip ASC"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildAttackIPOrderBy(tc.sortBy, tc.sortDescending)
			if got != tc.want {
				t.Fatalf("buildAttackIPOrderBy(%q, %q) = %q, want %q", tc.sortBy, tc.sortDescending, got, tc.want)
			}
		})
	}
}

func setupIPTagSortTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(
		sqlite.Open(filepath.Join(t.TempDir(), "iptag_sort_test.db")),
		&gorm.Config{Logger: logger.Default.LogMode(logger.Silent)},
	)
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	if err := db.AutoMigrate(&model.IPTag{}, &model.StatsIPDay{}); err != nil {
		t.Fatalf("AutoMigrate 失败: %v", err)
	}

	oldDB, oldStatsDB := global.GWAF_LOCAL_DB, global.GWAF_LOCAL_STATS_DB
	oldTenant, oldUser := global.GWAF_TENANT_ID, global.GWAF_USER_CODE
	oldTagDB := global.GDATA_IP_TAG_DB
	oldExclude := global.GCONFIG_ATTACK_TAG_EXCLUDE

	global.GWAF_LOCAL_DB = db
	global.GWAF_LOCAL_STATS_DB = db
	global.GDATA_IP_TAG_DB = 0
	global.GWAF_TENANT_ID, global.GWAF_USER_CODE = "SamWafCom", "user-uuid-iptag-sort"
	global.GCONFIG_ATTACK_TAG_EXCLUDE = "ACME证书校验"
	dialect.Register(&dialect.SQLiteDialect{})

	t.Cleanup(func() {
		global.GWAF_LOCAL_DB = oldDB
		global.GWAF_LOCAL_STATS_DB = oldStatsDB
		global.GDATA_IP_TAG_DB = oldTagDB
		global.GWAF_TENANT_ID, global.GWAF_USER_CODE = oldTenant, oldUser
		global.GCONFIG_ATTACK_TAG_EXCLUDE = oldExclude
		if sqlDB, e := db.DB(); e == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func insertIPTagAt(t *testing.T, db *gorm.DB, ip, tag string, cnt int64, at time.Time) {
	t.Helper()
	jt := customtype.JsonTime(at)
	rec := model.IPTag{
		BaseOrm: baseorm.BaseOrm{
			Id:          uuid.GenUUID(),
			USER_CODE:   global.GWAF_USER_CODE,
			Tenant_ID:   global.GWAF_TENANT_ID,
			CREATE_TIME: jt,
			UPDATE_TIME: jt,
		},
		IP:    ip,
		IPTag: tag,
		Cnt:   cnt,
	}
	if err := db.Create(&rec).Error; err != nil {
		t.Fatalf("写入 ip_tags 失败: %v", err)
	}
}

func extractIPs(list []model.AttackIPTag) []string {
	out := make([]string, 0, len(list))
	for _, item := range list {
		out = append(out, item.IP)
	}
	return out
}

func assertIPOrder(t *testing.T, label string, got []model.AttackIPTag, want []string) {
	t.Helper()
	gotIPs := extractIPs(got)
	if strings.Join(gotIPs, ",") != strings.Join(want, ",") {
		t.Fatalf("%s 排序不符: got=%v, want=%v", label, gotIPs, want)
	}
}

func TestGetAttackIpListApi_Sorting(t *testing.T) {
	db := setupIPTagSortTestDB(t)
	svc := WafLogService{}

	base := time.Date(2026, 11, 20, 10, 0, 0, 0, time.Local)
	// IP A (10.0.0.1): deny_num=50 (SQLi 30 @+1m, XSS 20 @+2m), first=+1m, latest=+2m
	//   额外写入一条时间最新的 benign 标签 (@+90m)，用于验证不干扰 latest_time 排序
	insertIPTagAt(t, db, "10.0.0.1", "SQL注入", 30, base.Add(1*time.Minute))
	insertIPTagAt(t, db, "10.0.0.1", "XSS跨站注入", 20, base.Add(2*time.Minute))
	insertIPTagAt(t, db, "10.0.0.1", "ACME证书校验", 999, base.Add(90*time.Minute))

	// IP B (10.0.0.2): deny_num=10 (SQLi 10 @+30m), first=+30m, latest=+30m
	insertIPTagAt(t, db, "10.0.0.2", "SQL注入", 10, base.Add(30*time.Minute))

	// IP C (10.0.0.3): deny_num=10 (SQLi 4 @+5m, RCE 6 @+20m), first=+5m, latest=+20m
	//   与 IP B 同为 deny_num=10，验证 tie-breaker: latest_time DESC（B 排在 C 前）
	insertIPTagAt(t, db, "10.0.0.3", "SQL注入", 4, base.Add(5*time.Minute))
	insertIPTagAt(t, db, "10.0.0.3", "RCE命令注入", 6, base.Add(20*time.Minute))

	// IP D (10.0.0.4): deny_num=10 (RCE 10 @+20m), first=+20m, latest=+20m
	//   与 IP C 同 deny_num=10 且同 latest_time=+20m，验证 ip ASC（C 排在 D 前）
	insertIPTagAt(t, db, "10.0.0.4", "RCE命令注入", 10, base.Add(20*time.Minute))

	pageAll := commonreq.PageInfo{PageIndex: 1, PageSize: 20}

	t.Run("default_latest_time_desc_ignores_benign", func(t *testing.T) {
		list, total, err := svc.GetAttackIpListApi(request.WafAttackIpTagSearch{PageInfo: pageAll})
		if err != nil {
			t.Fatalf("查询失败: %v", err)
		}
		if total != 4 {
			t.Fatalf("total=%d, want 4", total)
		}
		// latest_time: B(+30m) > C(+20m) = D(+20m, ip ASC) > A(+2m, benign +90m 被忽略)
		assertIPOrder(t, "default", list, []string{"10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.1"})
	})

	t.Run("deny_num_desc_and_tiebreaker", func(t *testing.T) {
		list, _, err := svc.GetAttackIpListApi(request.WafAttackIpTagSearch{
			SortBy: "deny_num", SortDescending: "desc", PageInfo: pageAll,
		})
		if err != nil {
			t.Fatalf("查询失败: %v", err)
		}
		// deny_num: A(50) > B(10,+30m) > C(10,+20m,10.0.0.3) > D(10,+20m,10.0.0.4)
		assertIPOrder(t, "deny_num desc", list, []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"})
	})

	t.Run("deny_num_asc", func(t *testing.T) {
		list, _, err := svc.GetAttackIpListApi(request.WafAttackIpTagSearch{
			SortBy: "deny_num", SortDescending: "asc", PageInfo: pageAll,
		})
		if err != nil {
			t.Fatalf("查询失败: %v", err)
		}
		// deny_num ASC 同样按 latest_time DESC, ip ASC 破平: B(10) C(10) D(10) A(50)
		assertIPOrder(t, "deny_num asc", list, []string{"10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.1"})
	})

	t.Run("first_time_asc_and_desc", func(t *testing.T) {
		ascList, _, err := svc.GetAttackIpListApi(request.WafAttackIpTagSearch{
			SortBy: "first_time", SortDescending: "asc", PageInfo: pageAll,
		})
		if err != nil {
			t.Fatalf("查询失败: %v", err)
		}
		// first_time: A(+1m) < C(+5m) < D(+20m) < B(+30m)
		assertIPOrder(t, "first_time asc", ascList, []string{"10.0.0.1", "10.0.0.3", "10.0.0.4", "10.0.0.2"})

		descList, _, err := svc.GetAttackIpListApi(request.WafAttackIpTagSearch{
			SortBy: "first_time", SortDescending: "desc", PageInfo: pageAll,
		})
		if err != nil {
			t.Fatalf("查询失败: %v", err)
		}
		assertIPOrder(t, "first_time desc", descList, []string{"10.0.0.2", "10.0.0.4", "10.0.0.3", "10.0.0.1"})
	})

	t.Run("latest_time_asc", func(t *testing.T) {
		list, _, err := svc.GetAttackIpListApi(request.WafAttackIpTagSearch{
			SortBy: "latest_time", SortDescending: "asc", PageInfo: pageAll,
		})
		if err != nil {
			t.Fatalf("查询失败: %v", err)
		}
		// latest_time ASC: A(+2m) < C(+20m) = D(+20m, ip ASC) < B(+30m)
		assertIPOrder(t, "latest_time asc", list, []string{"10.0.0.1", "10.0.0.3", "10.0.0.4", "10.0.0.2"})
	})

	t.Run("rule_filter_with_deny_num_desc", func(t *testing.T) {
		list, total, err := svc.GetAttackIpListApi(request.WafAttackIpTagSearch{
			Rule: "SQL注入", SortBy: "deny_num", SortDescending: "desc", PageInfo: pageAll,
		})
		if err != nil {
			t.Fatalf("查询失败: %v", err)
		}
		if total != 3 {
			t.Fatalf("total=%d, want 3", total)
		}
		// SQL注入 cnt: A(30) > B(10) > C(4)
		assertIPOrder(t, "rule+deny_num desc", list, []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"})
	})

	t.Run("pagination_stable_under_ties", func(t *testing.T) {
		p1, _, err := svc.GetAttackIpListApi(request.WafAttackIpTagSearch{
			SortBy: "deny_num", SortDescending: "desc",
			PageInfo: commonreq.PageInfo{PageIndex: 1, PageSize: 2},
		})
		if err != nil {
			t.Fatalf("第1页查询失败: %v", err)
		}
		p2, _, err := svc.GetAttackIpListApi(request.WafAttackIpTagSearch{
			SortBy: "deny_num", SortDescending: "desc",
			PageInfo: commonreq.PageInfo{PageIndex: 2, PageSize: 2},
		})
		if err != nil {
			t.Fatalf("第2页查询失败: %v", err)
		}
		assertIPOrder(t, "page 1", p1, []string{"10.0.0.1", "10.0.0.2"})
		assertIPOrder(t, "page 2", p2, []string{"10.0.0.3", "10.0.0.4"})
	})

	t.Run("malicious_sort_by_falls_back_safely", func(t *testing.T) {
		list, total, err := svc.GetAttackIpListApi(request.WafAttackIpTagSearch{
			SortBy: "deny_num DESC; DROP TABLE ip_tags --", SortDescending: "asc",
			PageInfo: pageAll,
		})
		if err != nil {
			t.Fatalf("非法排序字段不应报错，实际: %v", err)
		}
		if total != 4 {
			t.Fatalf("total=%d, want 4", total)
		}
		assertIPOrder(t, "malicious fallback", list, []string{"10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.1"})
	})
}
