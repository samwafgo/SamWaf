package waf_service

import (
	"SamWaf/common/i18n"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/request"
	"SamWaf/utils"
	"SamWaf/wafdb"
	"os"
	"path/filepath"
	"testing"
	"time"

	sqlite "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestGetListApiLocalizedFilters(t *testing.T) {
	_, live, _ := setupLogLookupTest(t)
	at := time.Date(2026, 12, 30, 10, 0, 0, 0, time.Local)
	common := model.LogNarrow{
		TenantId: global.GWAF_TENANT_ID, UserCode: global.GWAF_USER_CODE,
		HostCode: "i18n-host", Method: "GET", SRC_IP: "203.0.113.10",
		CREATE_TIME: at.Format("2006-01-02 15:04:05"), UNIX_ADD_TIME: at.UnixMilli(), Day: 20261230,
	}
	r1 := common
	r1.ReqUUID, r1.RULE, r1.ACTION, r1.COUNTRY = "req_i18n_1", "目录穿越漏洞", "阻止", "俄罗斯"
	r2 := common
	r2.ReqUUID, r2.RULE, r2.ACTION, r2.COUNTRY = "req_i18n_2", "SQL注入", "放行", "Russia"
	for _, row := range []model.AccessLog{{LogNarrow: r1}, {LogNarrow: r2}} {
		if err := live.Create(&row).Error; err != nil {
			t.Fatal(err)
		}
	}
	base := request.WafAttackLogSearch{
		CurrrentDbName: wafdb.LiveLogName(), ViewType: "access",
		UnixAddTimeBegin: "0", UnixAddTimeEnd: "4102444800000",
		SortBy: "unix_add_time", SortDescending: "desc",
	}
	base.PageIndex, base.PageSize = 1, 20

	cases := []struct {
		name    string
		mutate  func(*request.WafAttackLogSearch)
		wantIDs []string
	}{
		{"rule localized ru", func(r *request.WafAttackLogSearch) { r.Rule = i18n.RuleLabel(utils.LangRU, "目录穿越漏洞") }, []string{"req_i18n_1"}},
		{"rule localized en", func(r *request.WafAttackLogSearch) { r.Rule = i18n.RuleLabel(utils.LangEN, "SQL注入") }, []string{"req_i18n_2"}},
		{"action code block", func(r *request.WafAttackLogSearch) { r.Action = "block" }, []string{"req_i18n_1"}},
		{"action localized ru", func(r *request.WafAttackLogSearch) { r.Action = i18n.ActionLabel(utils.LangRU, "阻止") }, []string{"req_i18n_1"}},
		{"action zh", func(r *request.WafAttackLogSearch) { r.Action = "阻止" }, []string{"req_i18n_1"}},
		{"action code pass", func(r *request.WafAttackLogSearch) { r.ActionCode = "pass" }, []string{"req_i18n_2"}},
		{"country ru", func(r *request.WafAttackLogSearch) { r.Country = "Россия" }, []string{"req_i18n_1", "req_i18n_2"}},
		{"country en", func(r *request.WafAttackLogSearch) { r.Country = "Russia" }, []string{"req_i18n_1", "req_i18n_2"}},
		{"country_code RU", func(r *request.WafAttackLogSearch) { r.CountryCode = "RU" }, []string{"req_i18n_1", "req_i18n_2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := base
			tc.mutate(&req)
			rows, total, _, err := WafLogServiceApp.GetListApiWithMeta(req)
			if err != nil {
				t.Fatalf("query: %v", err)
			}
			if int(total) != len(tc.wantIDs) || len(rows) != len(tc.wantIDs) {
				t.Fatalf("total=%d len=%d rows=%+v, want %d", total, len(rows), rows, len(tc.wantIDs))
			}
			got := map[string]bool{}
			for _, r := range rows {
				got[r.REQ_UUID] = true
			}
			for _, id := range tc.wantIDs {
				if !got[id] {
					t.Fatalf("missing row %s in %+v", id, rows)
				}
			}
		})
	}
}

func TestLegacyShardWithoutI18nColumnsFilter(t *testing.T) {
	core, _, root := setupLogLookupTest(t)
	const archiveName = "local_log_202001.db"
	if err := os.MkdirAll(filepath.Join(root, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	archive, err := gorm.Open(sqlite.Open(filepath.Join(root, "data", archiveName)), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	archiveSQL, _ := archive.DB()
	t.Cleanup(func() { _ = archiveSQL.Close() })
	// Старый шард: без COUNTRY_CODE/ACTION_CODE/RULE_CODE.
	if err := archive.Exec(`CREATE TABLE web_logs (
		req_uuid text primary key, tenant_id text, user_code text, host_code text,
		rule text, action text, country text, unix_add_time integer, create_time text
	)`).Error; err != nil {
		t.Fatal(err)
	}
	at := time.Date(2020, 1, 10, 12, 0, 0, 0, time.Local)
	if err := archive.Exec(`INSERT INTO web_logs
		(req_uuid, tenant_id, user_code, host_code, rule, action, country, unix_add_time, create_time)
		VALUES ('req_legacy_i18n', ?, ?, 'legacy-host', 'SQL注入', '放行', '俄罗斯', ?, ?)`,
		global.GWAF_TENANT_ID, global.GWAF_USER_CODE, at.UnixMilli(), at.Format("2006-01-02 15:04:05")).Error; err != nil {
		t.Fatal(err)
	}
	if err := core.Create(&model.ShareDb{
		BaseOrm:     baseorm.BaseOrm{Id: "legacy-i18n", Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE},
		DbLogicType: "log", FileName: archiveName, Cnt: 1,
		StartTime: customtype.JsonTime(at.Add(-time.Hour)), EndTime: customtype.JsonTime(at.Add(time.Hour)),
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := wafdb.InitManaulLogDb(root, archiveName); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wafdb.CloseManualLogDb(archiveName) })

	req := request.WafAttackLogSearch{
		CurrrentDbName: archiveName, ViewType: "access",
		Rule:    i18n.RuleLabel(utils.LangEN, "SQL注入"),
		Country: "Россия", Action: "pass",
		UnixAddTimeBegin: "0", UnixAddTimeEnd: "4102444800000",
		SortBy: "unix_add_time", SortDescending: "desc",
	}
	req.PageIndex, req.PageSize = 1, 20
	rows, total, _, err := WafLogServiceApp.GetListApiWithMeta(req)
	if err != nil {
		t.Fatalf("legacy shard query failed: %v", err)
	}
	if total != 1 || len(rows) != 1 || rows[0].REQ_UUID != "req_legacy_i18n" {
		t.Fatalf("legacy row not found: total=%d rows=%+v", total, rows)
	}
}
