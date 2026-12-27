package waf_service

import (
	"SamWaf/cache"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/request"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sqlitedriver "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// setupDelHostTxTestDB 打开隔离的临时 SQLite，建齐 DelHostApi 触及的表并接管全局依赖。
func setupDelHostTxTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlitedriver.Open(filepath.Join(t.TempDir(), "delhost_tx_test.db")),
		&gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	if err := db.AutoMigrate(
		&model.Hosts{}, &model.Rules{}, &model.AntiCC{}, &model.AntiCCRule{},
		&model.IPBlockList{}, &model.URLBlockList{}, &model.LDPUrl{},
		&model.IPAllowList{}, &model.URLAllowList{}, &model.HttpAuthBase{},
		&model.LoadBalance{}, &model.CacheRule{}, &model.HostPathRule{},
		&model.TamperRule{}, &model.BlockingPage{},
		&model.HttpAuthSession{}, &model.AccessConfig{}, &model.AccessSession{},
		&model.AccessToken{}, &model.AccessAccount{},
	); err != nil {
		t.Fatalf("AutoMigrate 失败: %v", err)
	}
	oldDB, oldCache := global.GWAF_LOCAL_DB, global.GCACHE_WAFCACHE
	oldUser, oldTenant := global.GWAF_USER_CODE, global.GWAF_TENANT_ID
	global.GWAF_LOCAL_DB = db
	global.GCACHE_WAFCACHE = cache.InitWafCache()
	global.GWAF_USER_CODE, global.GWAF_TENANT_ID = "pr3_user", "pr3_tenant"
	t.Cleanup(func() {
		global.GWAF_LOCAL_DB = oldDB
		global.GCACHE_WAFCACHE = oldCache
		global.GWAF_USER_CODE, global.GWAF_TENANT_ID = oldUser, oldTenant
		if sqlDB, e := db.DB(); e == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func delHostTxBase(id string) baseorm.BaseOrm {
	now := customtype.JsonTime(time.Now())
	return baseorm.BaseOrm{
		Id: id, USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID,
		CREATE_TIME: now, UPDATE_TIME: now,
	}
}

// seedDelHostCascade 为每个站点在全部级联表插入 1 行，并准备会受 post-delete 影响的会话/账号。
func seedDelHostCascade(t *testing.T, db *gorm.DB, code string, prefix string) {
	t.Helper()
	now := customtype.JsonTime(time.Now())
	rows := []interface{}{
		&model.Hosts{BaseOrm: delHostTxBase(prefix + "-host"), Code: code, Host: code + ".example.com"},
		&model.Rules{BaseOrm: delHostTxBase(prefix + "-rule"), HostCode: code, RuleCode: prefix + "-rc", RuleName: "r"},
		&model.AntiCC{BaseOrm: delHostTxBase(prefix + "-cc"), HostCode: code, Rate: 1, Limit: 1, LimitMode: "window"},
		&model.AntiCCRule{BaseOrm: delHostTxBase(prefix + "-ccrule"), HostCode: code, RuleCode: prefix + "-ccrc", RuleName: "ccr"},
		&model.IPBlockList{BaseOrm: delHostTxBase(prefix + "-ipb"), HostCode: code, Ip: "10.0.0.1"},
		&model.URLBlockList{BaseOrm: delHostTxBase(prefix + "-urlb"), HostCode: code, Url: "/blocked"},
		&model.LDPUrl{BaseOrm: delHostTxBase(prefix + "-ldp"), HostCode: code, Url: "/private"},
		&model.IPAllowList{BaseOrm: delHostTxBase(prefix + "-ipa"), HostCode: code, Ip: "10.0.0.2"},
		&model.URLAllowList{BaseOrm: delHostTxBase(prefix + "-urla"), HostCode: code, Url: "/allowed"},
		&model.HttpAuthBase{BaseOrm: delHostTxBase(prefix + "-hab"), HostCode: code, UserName: "u_" + prefix, Password: "p"},
		&model.LoadBalance{BaseOrm: delHostTxBase(prefix + "-lb"), HostCode: code, Remote_ip: "127.0.0.1", Remote_port: 8080},
		&model.CacheRule{BaseOrm: delHostTxBase(prefix + "-cr"), HostCode: code, RuleName: "cr", RuleContent: "/static"},
		&model.HostPathRule{BaseOrm: delHostTxBase(prefix + "-hpr"), HostCode: code, RuleName: "hpr", Path: "/api"},
		&model.TamperRule{BaseOrm: delHostTxBase(prefix + "-tr"), HostCode: code, RuleName: "tr", Url: "/index.html"},
		&model.BlockingPage{BaseOrm: delHostTxBase(prefix + "-bp"), HostCode: code, BlockingPageName: "bp"},
		&model.HttpAuthSession{
			BaseOrm: delHostTxBase(prefix + "-has"), HostCode: code, TokenCode: prefix + "-htok",
			AuthType: model.HttpAuthTypeCustom, Status: model.HttpAuthStatusValid, ExpireTime: now,
		},
	}
	for _, r := range rows {
		if err := db.Create(r).Error; err != nil {
			t.Fatalf("造数失败(%T): %v", r, err)
		}
	}
}

func seedDelHostAccess(t *testing.T, db *gorm.DB, target, other string) {
	t.Helper()
	for _, item := range []struct {
		prefix, code, account string
	}{
		{"target", target, "acc-target"},
		{"other", other, "acc-other"},
	} {
		acct := &model.AccessAccount{
			BaseOrm: delHostTxBase(item.account), AccountName: item.account, Status: model.AccessAccountStatusEnable,
			AllowHostCodes: item.code,
		}
		if err := db.Create(acct).Error; err != nil {
			t.Fatalf("造账号失败: %v", err)
		}
		sess := &model.AccessSession{
			BaseOrm: delHostTxBase("sess-" + item.prefix), SessionCode: "sess-" + item.prefix, AccountCode: acct.Id,
			AccountName: item.account, Status: model.AccessStatusValid,
		}
		if err := db.Create(sess).Error; err != nil {
			t.Fatalf("造会话失败: %v", err)
		}
		tok := &model.AccessToken{
			BaseOrm: delHostTxBase("tok-" + item.prefix), TokenCode: "tc-" + item.prefix, SessionCode: sess.SessionCode,
			HostCode: item.code, Status: model.AccessStatusValid,
		}
		if err := db.Create(tok).Error; err != nil {
			t.Fatalf("造令牌失败: %v", err)
		}
	}
}

func delHostChildCount(t *testing.T, db *gorm.DB, m interface{}, code string) int64 {
	t.Helper()
	var n int64
	if err := db.Model(m).Where("host_code = ?", code).Count(&n).Error; err != nil {
		t.Fatalf("计数失败(%T): %v", m, err)
	}
	return n
}

type delHostChildTable struct {
	name  string
	model interface{}
}

func delHostChildTables() []delHostChildTable {
	return []delHostChildTable{
		{"Rules", &model.Rules{}},
		{"AntiCC", &model.AntiCC{}},
		{"AntiCCRule", &model.AntiCCRule{}},
		{"IPBlockList", &model.IPBlockList{}},
		{"URLBlockList", &model.URLBlockList{}},
		{"LDPUrl", &model.LDPUrl{}},
		{"IPAllowList", &model.IPAllowList{}},
		{"URLAllowList", &model.URLAllowList{}},
		{"HttpAuthBase", &model.HttpAuthBase{}},
		{"LoadBalance", &model.LoadBalance{}},
		{"CacheRule", &model.CacheRule{}},
		{"HostPathRule", &model.HostPathRule{}},
		{"TamperRule", &model.TamperRule{}},
		{"BlockingPage", &model.BlockingPage{}},
	}
}

// TestDelHostApiTransactionalSuccess 验证成功删除时 10 张表级联清空、其它站点不受影响，且 post-delete 生效。
func TestDelHostApiTransactionalSuccess(t *testing.T) {
	db := setupDelHostTxTestDB(t)
	const target, other = "host-del-t1", "host-other-t1"
	seedDelHostCascade(t, db, target, "t")
	seedDelHostCascade(t, db, other, "o")
	seedDelHostAccess(t, db, target, other)

	webhost, err := WafHostServiceApp.DelHostApi(request.WafHostDelReq{CODE: target})
	if err != nil {
		t.Fatalf("删除应成功，实际 err=%v", err)
	}
	if webhost.Code != target {
		t.Fatalf("返回站点码=%q 期望 %q", webhost.Code, target)
	}

	var hostCnt int64
	db.Model(&model.Hosts{}).Where("code = ?", target).Count(&hostCnt)
	if hostCnt != 0 {
		t.Fatalf("目标站点应已删除，仍剩 %d", hostCnt)
	}
	db.Model(&model.Hosts{}).Where("code = ?", other).Count(&hostCnt)
	if hostCnt != 1 {
		t.Fatalf("其它站点不应受影响，剩余 %d", hostCnt)
	}
	for _, tbl := range delHostChildTables() {
		if n := delHostChildCount(t, db, tbl.model, target); n != 0 {
			t.Fatalf("%s 目标站点记录应清空，仍剩 %d", tbl.name, n)
		}
		if n := delHostChildCount(t, db, tbl.model, other); n != 1 {
			t.Fatalf("%s 其它站点记录应保留 1 条，实际 %d", tbl.name, n)
		}
	}

	var has model.HttpAuthSession
	if err := db.Where("host_code = ?", target).First(&has).Error; err != nil {
		t.Fatalf("读回 HttpAuthSession 失败: %v", err)
	}
	if has.Status != model.HttpAuthStatusRevoked {
		t.Fatalf("目标站点 HttpAuthSession 应被撤销，status=%d", has.Status)
	}
	var tokTarget, tokOther model.AccessToken
	db.Where("token_code = ?", "tc-target").First(&tokTarget)
	db.Where("token_code = ?", "tc-other").First(&tokOther)
	if tokTarget.Status != model.AccessStatusRevoked {
		t.Fatalf("目标站点 AccessToken 应被撤销，status=%d", tokTarget.Status)
	}
	if tokOther.Status != model.AccessStatusValid {
		t.Fatalf("其它站点 AccessToken 不应被撤销，status=%d", tokOther.Status)
	}
	var acctTarget, acctOther model.AccessAccount
	db.Where("id = ?", "acc-target").First(&acctTarget)
	db.Where("id = ?", "acc-other").First(&acctOther)
	if acctTarget.AllowHostCodes != "" {
		t.Fatalf("目标站点账号授权列表应摘空: %q", acctTarget.AllowHostCodes)
	}
	if acctTarget.Status != model.AccessAccountStatusDisable {
		t.Fatalf("仅授权目标站点的账号应被禁用，status=%d", acctTarget.Status)
	}
	if acctOther.AllowHostCodes != other || acctOther.Status != model.AccessAccountStatusEnable {
		t.Fatalf("其它站点账号不应受影响: %+v", acctOther)
	}
}

// TestDelHostApiRollbackOnMidCascadeError 在 rules 删除注入失败：
// 必须返回错误、回滚已删的 Hosts/子表，并且不执行 post-delete（会话/令牌/账号不变）。
func TestDelHostApiRollbackOnMidCascadeError(t *testing.T) {
	db := setupDelHostTxTestDB(t)
	const target, other = "host-del-t1", "host-other-t1"
	seedDelHostCascade(t, db, target, "t")
	seedDelHostCascade(t, db, other, "o")
	seedDelHostAccess(t, db, target, other)

	stmt := &gorm.Statement{DB: db}
	if err := stmt.Parse(&model.Rules{}); err != nil {
		t.Fatalf("解析 Rules 表名失败: %v", err)
	}
	trigger := fmt.Sprintf(
		"CREATE TRIGGER fail_rules_del BEFORE DELETE ON %s WHEN OLD.host_code = '%s' BEGIN SELECT RAISE(ABORT, 'injected rules delete failure'); END",
		stmt.Schema.Table, target)
	if err := db.Exec(trigger).Error; err != nil {
		t.Fatalf("创建注入触发器失败: %v", err)
	}

	_, err := WafHostServiceApp.DelHostApi(request.WafHostDelReq{CODE: target})
	if err == nil {
		t.Fatal("规则删除失败时 DelHostApi 必须返回错误（旧实现被最后一次 delete 覆盖成 nil）")
	}
	if !strings.Contains(err.Error(), "injected") {
		t.Fatalf("错误应来自注入的触发器，实际: %v", err)
	}

	var cnt int64
	db.Model(&model.Hosts{}).Where("code = ?", target).Count(&cnt)
	if cnt != 1 {
		t.Fatalf("事务应已回滚：目标 Hosts 仍应有 1 条，实际 %d", cnt)
	}
	for _, tbl := range delHostChildTables() {
		if n := delHostChildCount(t, db, tbl.model, target); n != 1 {
			t.Fatalf("事务应已回滚：%s 目标站点应保留 1 条，实际 %d", tbl.name, n)
		}
	}

	var has model.HttpAuthSession
	db.Where("host_code = ?", target).First(&has)
	if has.Status != model.HttpAuthStatusValid {
		t.Fatalf("删除失败时不应撤销 HttpAuthSession，status=%d", has.Status)
	}
	var tok model.AccessToken
	db.Where("token_code = ?", "tc-target").First(&tok)
	if tok.Status != model.AccessStatusValid {
		t.Fatalf("删除失败时不应撤销 AccessToken，status=%d", tok.Status)
	}
	var acct model.AccessAccount
	db.Where("id = ?", "acc-target").First(&acct)
	if acct.AllowHostCodes != target || acct.Status != model.AccessAccountStatusEnable {
		t.Fatalf("删除失败时不应改写账号授权列表/状态: %+v", acct)
	}
}

// TestDelHostApiGuardsPreserved 保护：全局站点与不存在的站点都不得删除。
func TestDelHostApiGuardsPreserved(t *testing.T) {
	db := setupDelHostTxTestDB(t)
	if err := db.Create(&model.Hosts{
		BaseOrm: delHostTxBase("global-host"), Code: "host-global-t1", Host: "global.example.com", GLOBAL_HOST: 1,
	}).Error; err != nil {
		t.Fatalf("造全局站点失败: %v", err)
	}

	_, err := WafHostServiceApp.DelHostApi(request.WafHostDelReq{CODE: "host-global-t1"})
	if err == nil || !strings.Contains(err.Error(), "全局网站不允许单独删除") {
		t.Fatalf("全局站点删除应被拒绝，实际 err=%v", err)
	}
	var cnt int64
	db.Model(&model.Hosts{}).Where("code = ?", "host-global-t1").Count(&cnt)
	if cnt != 1 {
		t.Fatalf("全局站点不应被删除，剩余 %d", cnt)
	}

	_, err = WafHostServiceApp.DelHostApi(request.WafHostDelReq{CODE: "host-missing-t1"})
	if err == nil {
		t.Fatal("不存在的站点应返回错误")
	}
}
