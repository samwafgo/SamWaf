package waf_service

import (
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/request"
	"SamWaf/utils"
	"path/filepath"
	"strings"
	"testing"

	sqlite "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func setupQuickAllowTestDB(t *testing.T) func() {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "quick_allow_core.db")
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("open sqlite failed: %v", err)
	}
	if err := db.AutoMigrate(&model.Hosts{}, &model.Rules{}, &model.SystemConfig{}); err != nil {
		t.Fatalf("automigrate failed: %v", err)
	}

	oldDB := global.GWAF_LOCAL_DB
	oldTenant := global.GWAF_TENANT_ID
	oldUser := global.GWAF_USER_CODE
	global.GWAF_LOCAL_DB = db
	global.GWAF_TENANT_ID = "tenant-qa"
	global.GWAF_USER_CODE = "user-qa"

	host := &model.Hosts{
		BaseOrm: baseorm.BaseOrm{
			Id:        "host-id-1",
			Tenant_ID: global.GWAF_TENANT_ID,
			USER_CODE: global.GWAF_USER_CODE,
		},
		Code: "host-code-1",
		Host: "xxxx.com",
		Port: 80,
	}
	if err := db.Create(host).Error; err != nil {
		t.Fatalf("seed host failed: %v", err)
	}

	return func() {
		global.GWAF_LOCAL_DB = oldDB
		global.GWAF_TENANT_ID = oldTenant
		global.GWAF_USER_CODE = oldUser
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	}
}

func TestQuickAllowField_CreateMergeNoopAndRuntimeMatch(t *testing.T) {
	cleanup := setupQuickAllowTestDB(t)
	defer cleanup()

	// 1. DryRun 预览：应为 create，不落库
	dryResp, err := WafRuleServiceApp.QuickAllowField(request.WafQuickAllowFieldReq{
		HostCode:  "host-code-1",
		MatchMode: "exact",
		URLPath:   "/admin/goods/update",
		Module:    "SQLI",
		Fields:    []string{"Goods[specification]"},
		DryRun:    true,
	})
	if err != nil {
		t.Fatalf("dry_run failed: %v", err)
	}
	if dryResp.Mode != QuickAllowModeCreate || !strings.Contains(dryResp.GrlPreview, `RF.AllowField("SQLI", "Goods[specification]")`) {
		t.Fatalf("dry_run 响应不符: %+v", dryResp)
	}
	var cnt int64
	global.GWAF_LOCAL_DB.Model(&model.Rules{}).Count(&cnt)
	if cnt != 0 {
		t.Fatalf("dry_run 不得写库，实际 count=%d", cnt)
	}

	// 2. 实际创建
	createResp, err := WafRuleServiceApp.QuickAllowField(request.WafQuickAllowFieldReq{
		HostCode:  "host-code-1",
		MatchMode: "exact",
		URLPath:   "/admin/goods/update",
		Module:    "SQLI",
		Fields:    []string{"Goods[specification]"},
		DryRun:    false,
	})
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if createResp.Mode != QuickAllowModeCreate {
		t.Fatalf("期望 mode=create，实际 %s", createResp.Mode)
	}

	// 验证精确路径 GRL 运行时匹配：兼容 /admin/goods/update 与 /admin/goods/update?id=2，不误匹配 /admin/goods/update_all
	rh := &utils.RuleHelper{}
	rh.InitRuleEngine()
	if err := rh.LoadRuleString(createResp.GrlPreview); err != nil {
		t.Fatalf("加载生成的 GRL 失败: %v", err)
	}
	for _, u := range []string{"/admin/goods/update", "/admin/goods/update?id=2"} {
		m, err := rh.Match("MF", &innerbean.WebLog{URL: u})
		if err != nil || len(m) != 1 {
			t.Fatalf("精确路径规则应匹配 %q，实际 len=%d err=%v", u, len(m), err)
		}
	}
	if m, _ := rh.Match("MF", &innerbean.WebLog{URL: "/admin/goods/update_all"}); len(m) != 0 {
		t.Fatalf("精确路径规则不得误匹配 /admin/goods/update_all")
	}

	// 3. 重复提交同字段（大小写不同）：应返回 noop
	noopResp, err := WafRuleServiceApp.QuickAllowField(request.WafQuickAllowFieldReq{
		HostCode:  "host-code-1",
		MatchMode: "exact",
		URLPath:   "/admin/goods/update",
		Module:    "SQLI",
		Fields:    []string{"goods[specification]"},
		DryRun:    false,
	})
	if err != nil {
		t.Fatalf("noop failed: %v", err)
	}
	if noopResp.Mode != QuickAllowModeNoop || !noopResp.AlreadyCovered || noopResp.RuleCode != createResp.RuleCode {
		t.Fatalf("重复字段应返回 noop 且复用原规则码: %+v", noopResp)
	}

	// 4. 同路径同模块新增第二个字段：应自动合并到同一条规则
	mergeResp, err := WafRuleServiceApp.QuickAllowField(request.WafQuickAllowFieldReq{
		HostCode:  "host-code-1",
		MatchMode: "exact",
		URLPath:   "/admin/goods/update",
		Module:    "SQLI",
		Fields:    []string{"Goods[remark]"},
		DryRun:    false,
	})
	if err != nil {
		t.Fatalf("merge failed: %v", err)
	}
	if mergeResp.Mode != QuickAllowModeMerge || mergeResp.RuleCode != createResp.RuleCode {
		t.Fatalf("应合并到原规则: %+v", mergeResp)
	}
	if len(mergeResp.MergedFields) != 2 {
		t.Fatalf("合并后应有 2 个字段，实际 %+v", mergeResp.MergedFields)
	}
	global.GWAF_LOCAL_DB.Model(&model.Rules{}).Count(&cnt)
	if cnt != 1 {
		t.Fatalf("合并后库中仍应只有 1 条规则，实际 %d", cnt)
	}
}

func TestQuickAllowField_SecurityGuardrails(t *testing.T) {
	cleanup := setupQuickAllowTestDB(t)
	defer cleanup()

	badCases := []struct {
		name string
		req  request.WafQuickAllowFieldReq
	}{
		{
			name: "RejectRootSlash",
			req:  request.WafQuickAllowFieldReq{HostCode: "host-code-1", MatchMode: "exact", URLPath: "/", Module: "SQLI", Fields: []string{"a"}},
		},
		{
			name: "RejectQueryInPath",
			req:  request.WafQuickAllowFieldReq{HostCode: "host-code-1", MatchMode: "exact", URLPath: "/admin/goods?id=1", Module: "SQLI", Fields: []string{"a"}},
		},
		{
			name: "RejectUnknownModule",
			req:  request.WafQuickAllowFieldReq{HostCode: "host-code-1", MatchMode: "exact", URLPath: "/admin/goods", Module: "ALL", Fields: []string{"a"}},
		},
		{
			name: "RejectGlobalHost",
			req:  request.WafQuickAllowFieldReq{HostCode: "0", MatchMode: "exact", URLPath: "/admin/goods", Module: "SQLI", Fields: []string{"a"}},
		},
		{
			name: "RejectUnknownHost",
			req:  request.WafQuickAllowFieldReq{HostCode: "other-tenant-host", MatchMode: "exact", URLPath: "/admin/goods", Module: "SQLI", Fields: []string{"a"}},
		},
		{
			name: "RejectControlCharInField",
			req:  request.WafQuickAllowFieldReq{HostCode: "host-code-1", MatchMode: "exact", URLPath: "/admin/goods", Module: "SQLI", Fields: []string{"a\nRF.AllowAll();"}},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := WafRuleServiceApp.QuickAllowField(tc.req); err == nil {
				t.Fatalf("%s 期望被拒绝，但实际成功", tc.name)
			}
		})
	}

	// 引号注入尝试：即使字段名含双引号与分号，经安全转义后只能生成单条 AllowField 动作，绝不会逃逸成 AllowAll
	t.Run("QuoteInjectionStaysEscapedSingleAllowField", func(t *testing.T) {
		resp, err := WafRuleServiceApp.QuickAllowField(request.WafQuickAllowFieldReq{
			HostCode:  "host-code-1",
			MatchMode: "exact",
			URLPath:   `/admin/goods`,
			Module:    "SQLI",
			Fields:    []string{`a"); RF.AllowAll(); //`},
			DryRun:    true,
		})
		if err != nil {
			// 被严格校验拒绝同样安全
			return
		}
		act, actErr := utils.ExtractRuleActionForCheck(resp.GrlPreview)
		if actErr != nil || act.SkipAll() || len(act.SkipModules) > 0 || len(act.SkipFields) != 1 {
			t.Fatalf("动作解析发生逃逸: act=%+v err=%v grl=%s", act, actErr, resp.GrlPreview)
		}
	})
}

func TestQuickAllowField_EnableRulePriorityOption(t *testing.T) {
	cleanup := setupQuickAllowTestDB(t)
	defer cleanup()

	oldMode := global.GCONFIG_RULE_CHAIN_MODE
	global.GCONFIG_RULE_CHAIN_MODE = 0
	t.Cleanup(func() { global.GCONFIG_RULE_CHAIN_MODE = oldMode })

	cfg := &model.SystemConfig{
		BaseOrm: baseorm.BaseOrm{
			Id:        "cfg-rcm-1",
			Tenant_ID: global.GWAF_TENANT_ID,
			USER_CODE: global.GWAF_USER_CODE,
		},
		ItemClass: "system",
		Item:      "rule_chain_mode",
		Value:     "0",
	}
	if err := global.GWAF_LOCAL_DB.Create(cfg).Error; err != nil {
		t.Fatalf("seed system_config failed: %v", err)
	}

	// dry_run=true 时返回当前 rule_chain_mode=0 且不修改配置
	dryResp, err := WafRuleServiceApp.QuickAllowField(request.WafQuickAllowFieldReq{
		HostCode:           "host-code-1",
		MatchMode:          "exact",
		URLPath:            "/admin/goods/update",
		Module:             "SQLI",
		Fields:             []string{"Goods[specification]"},
		DryRun:             true,
		EnableRulePriority: true,
	})
	if err != nil {
		t.Fatalf("dry_run failed: %v", err)
	}
	if dryResp.RuleChainMode != 0 || dryResp.SwitchedRuleChainMode || global.GCONFIG_RULE_CHAIN_MODE != 0 {
		t.Fatalf("dry_run 不得切换 rule_chain_mode: resp=%+v global=%d", dryResp, global.GCONFIG_RULE_CHAIN_MODE)
	}

	// 正式提交并勾选 EnableRulePriority=true：落库并同步内存切换为 1
	resp, err := WafRuleServiceApp.QuickAllowField(request.WafQuickAllowFieldReq{
		HostCode:           "host-code-1",
		MatchMode:          "exact",
		URLPath:            "/admin/goods/update",
		Module:             "SQLI",
		Fields:             []string{"Goods[specification]"},
		DryRun:             false,
		EnableRulePriority: true,
	})
	if err != nil {
		t.Fatalf("commit failed: %v", err)
	}
	if resp.RuleChainMode != 1 || !resp.SwitchedRuleChainMode || global.GCONFIG_RULE_CHAIN_MODE != 1 {
		t.Fatalf("期望切换到 rule_chain_mode=1: resp=%+v global=%d", resp, global.GCONFIG_RULE_CHAIN_MODE)
	}
	var got model.SystemConfig
	if err := global.GWAF_LOCAL_DB.Where("item = ?", "rule_chain_mode").First(&got).Error; err != nil || got.Value != "1" {
		t.Fatalf("DB 中 rule_chain_mode 未更新为 1: got=%+v err=%v", got, err)
	}
}
