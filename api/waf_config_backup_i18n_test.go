package api

import (
	"strings"
	"testing"
	"unicode"

	"SamWaf/service/waf_service"
	"SamWaf/wafbackup"
)

func hasHanRune(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestLocalizeConfigBackupSummary(t *testing.T) {
	const (
		groupZh    = "A. 网站与流量入口"
		moduleZh   = "网站列表（含全局网站）"
		exclTitle  = "1. 管理端账号、双因素认证与开放平台 Key"
		exclSum    = "管理员账号密码、密码历史、2FA(OTP) 密钥、登录令牌、开放平台 API Key"
		exclReason = "新设备应保留自身管理员登录凭据，防止导入旧机账号导致自锁或引入未知 API Key。"
	)
	res := &waf_service.ConfigBackupSummaryResp{InstanceSummary: &wafbackup.InstanceSummary{
		Groups:             []wafbackup.GroupMeta{{ID: "A", Title: groupZh}},
		Modules:            []wafbackup.ModuleSummary{{Key: "hosts", Name: moduleZh}},
		ExcludedCategories: []wafbackup.ExcludedCategory{{Title: exclTitle, Summary: exclSum, Reason: exclReason}},
	}}
	for _, lang := range []string{"en_US", "ru_RU"} {
		got := localizeConfigBackupSummary(lang, res)
		if got == res {
			t.Fatalf("%s: expected copy", lang)
		}
		if got.Groups[0].ID != "A" || got.Groups[0].Title == groupZh || hasHanRune(got.Groups[0].Title) {
			t.Errorf("%s group: %+v", lang, got.Groups[0])
		}
		if got.Modules[0].Key != "hosts" || got.Modules[0].Name == moduleZh || hasHanRune(got.Modules[0].Name) {
			t.Errorf("%s module: %+v", lang, got.Modules[0])
		}
		cat := got.ExcludedCategories[0]
		if cat.Title == exclTitle || cat.Summary == exclSum || cat.Reason == exclReason {
			t.Errorf("%s excluded not translated: %+v", lang, cat)
		}
		if hasHanRune(cat.Title) || hasHanRune(cat.Summary) || hasHanRune(cat.Reason) {
			t.Errorf("%s excluded still Han: %+v", lang, cat)
		}
		// Исходный ответ сервиса не мутирован.
		if res.Groups[0].Title != groupZh || res.Modules[0].Name != moduleZh || res.ExcludedCategories[0].Title != exclTitle {
			t.Errorf("%s: source response mutated", lang)
		}
	}
	if got := localizeConfigBackupSummary("en_US", nil); got != nil {
		t.Errorf("nil summary: got %v", got)
	}
}

func TestLocalizeConfigBackupPreviewAndApply(t *testing.T) {
	preview := &waf_service.ConfigBackupPreviewResp{
		PreviewToken: "tok-123",
		Preview: &wafbackup.PreviewResult{
			Modules: []wafbackup.ModulePreview{{Key: "tasks", Name: "定时任务配置", ConflictCount: 2}},
		},
	}
	gotPreview := localizeConfigBackupPreview("ru_RU", preview)
	if gotPreview.PreviewToken != "tok-123" || gotPreview.Preview.Modules[0].Key != "tasks" || gotPreview.Preview.Modules[0].ConflictCount != 2 {
		t.Errorf("preview metadata changed: %+v", gotPreview)
	}
	if gotPreview.Preview.Modules[0].Name == "定时任务配置" || hasHanRune(gotPreview.Preview.Modules[0].Name) || strings.TrimSpace(gotPreview.Preview.Modules[0].Name) == "" {
		t.Errorf("preview module not localized: %q", gotPreview.Preview.Modules[0].Name)
	}
	if preview.Preview.Modules[0].Name != "定时任务配置" {
		t.Errorf("preview source mutated: %q", preview.Preview.Modules[0].Name)
	}
	if got := localizeConfigBackupPreview("en_US", &waf_service.ConfigBackupPreviewResp{PreviewToken: "t"}); got == nil || got.Preview != nil {
		t.Errorf("nil preview changed: %+v", got)
	}

	apply := &waf_service.ConfigBackupApplyResp{
		SnapshotFile: "snap.zip",
		Apply: &wafbackup.ApplyResult{
			ModuleStats: []wafbackup.ModuleApplyStats{{Key: "tasks", Name: "定时任务配置", Inserted: 3}},
		},
		ReloadResults: []waf_service.ReloadItemResult{
			{Key: "system_configs", Name: "系统参数与全局开关（TaskLoadSetting）", Status: "ok", Detail: "已热生效"},
		},
	}
	gotApply := localizeConfigBackupApply("en_US", apply)
	if gotApply.SnapshotFile != "snap.zip" || gotApply.Apply.ModuleStats[0].Key != "tasks" || gotApply.Apply.ModuleStats[0].Inserted != 3 {
		t.Errorf("apply metadata changed: %+v", gotApply)
	}
	if gotApply.Apply.ModuleStats[0].Name == "定时任务配置" || hasHanRune(gotApply.Apply.ModuleStats[0].Name) {
		t.Errorf("apply module not localized: %q", gotApply.Apply.ModuleStats[0].Name)
	}
	rr := gotApply.ReloadResults[0]
	if rr.Key != "system_configs" || rr.Status != "ok" {
		t.Errorf("reload metadata changed: %+v", rr)
	}
	if rr.Name == "系统参数与全局开关（TaskLoadSetting）" || hasHanRune(rr.Name) || rr.Detail == "已热生效" || hasHanRune(rr.Detail) || rr.Detail == "" {
		t.Errorf("reload text not localized: %+v", rr)
	}
	if apply.ReloadResults[0].Name != "系统参数与全局开关（TaskLoadSetting）" || apply.ReloadResults[0].Detail != "已热生效" {
		t.Errorf("apply source mutated: %+v", apply.ReloadResults[0])
	}
	if got := localizeConfigBackupApply("ru_RU", nil); got != nil {
		t.Errorf("nil apply: got %v", got)
	}
}

func TestLocalizeConfigBackupWarningsAndVersionWarning(t *testing.T) {
	const (
		versionZh   = "备份来源版本（2.1.0）高于当前设备版本（2.0.0），通用行引擎将自动按本机表结构取列交集，高版本新增列会被安全忽略。"
		staticZh    = `网站 example.com 的静态目录 "/srv/site" 不在本机允许目录内，导入时已自动关闭静态伺服开关（请核对 conf/config.yml 后手工开启）`
		grlZh       = `自定义规则「bad-rule」GRL 语法/安全校验未通过，已跳过: unexpected token`
		routeZh     = `路径路由「/api」静态目录 "/srv/api" 不在本机允许目录内，已跳过导入`
		webhookZh   = `通知渠道「hook-1」的 Webhook 地址未通过本机外联守卫，已跳过: blocked by policy`
		missingZh   = "目标库缺少表 task_queue，将跳过该表"
		ignoredZh   = `模块「tasks」包含高版本新增列（added_col），当前版本将自动安全忽略`
		applyMissZh = "目标库缺少表 task_queue，已跳过"
		applyRmZh   = `批量任务「job-1」远端地址未通过本机外联守卫，已跳过: blocked by policy`
	)
	preview := &waf_service.ConfigBackupPreviewResp{
		PreviewToken: "tok-9",
		Preview: &wafbackup.PreviewResult{
			VersionWarning: versionZh,
			Warnings:       []string{staticZh, grlZh, routeZh, webhookZh, missingZh, ignoredZh},
			Modules: []wafbackup.ModulePreview{{
				Key: "tasks", Name: "定时任务配置",
				Warnings: []string{staticZh},
			}},
		},
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		got := localizeConfigBackupPreview(lang, preview)
		if got.PreviewToken != "tok-9" {
			t.Errorf("%s: preview token changed", lang)
		}
		if got.Preview.VersionWarning == versionZh || hasHanRune(got.Preview.VersionWarning) ||
			!strings.Contains(got.Preview.VersionWarning, "2.1.0") ||
			!strings.Contains(got.Preview.VersionWarning, "2.0.0") {
			t.Errorf("%s: version warning not localized: %q", lang, got.Preview.VersionWarning)
		}
		wantParams := [][]string{
			{"example.com", "/srv/site"},
			{"bad-rule", "unexpected token"},
			{"/api", "/srv/api"},
			{"hook-1", "blocked by policy"},
			{"task_queue"},
			{"tasks", "added_col"},
		}
		if len(got.Preview.Warnings) != len(wantParams) {
			t.Errorf("%s: warnings len = %d, want %d", lang, len(got.Preview.Warnings), len(wantParams))
		}
		for i, w := range got.Preview.Warnings {
			if hasHanRune(w) {
				t.Errorf("%s: warning[%d] still Han: %q", lang, i, w)
			}
			if i < len(wantParams) {
				for _, param := range wantParams[i] {
					if !strings.Contains(w, param) {
						t.Errorf("%s: warning[%d] lost param %q: %q", lang, i, param, w)
					}
				}
			}
		}
		if len(got.Preview.Modules) != 1 || hasHanRune(got.Preview.Modules[0].Name) ||
			len(got.Preview.Modules[0].Warnings) != 1 || hasHanRune(got.Preview.Modules[0].Warnings[0]) ||
			!strings.Contains(got.Preview.Modules[0].Warnings[0], "/srv/site") {
			t.Errorf("%s: module warnings not localized: %+v", lang, got.Preview.Modules)
		}
		if preview.Preview.VersionWarning != versionZh ||
			preview.Preview.Warnings[0] != staticZh ||
			preview.Preview.Warnings[5] != ignoredZh ||
			preview.Preview.Modules[0].Warnings[0] != staticZh {
			t.Errorf("%s: preview source mutated", lang)
		}
	}

	apply := &waf_service.ConfigBackupApplyResp{
		SnapshotFile: "snap.zip",
		Apply: &wafbackup.ApplyResult{
			Warnings: []string{applyMissZh, applyRmZh, staticZh},
			ModuleStats: []wafbackup.ModuleApplyStats{{
				Key: "tasks", Name: "定时任务配置",
				Warnings: []string{grlZh, missingZh},
			}},
		},
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		got := localizeConfigBackupApply(lang, apply)
		if got.SnapshotFile != "snap.zip" || got.Apply.ModuleStats[0].Key != "tasks" {
			t.Errorf("%s: apply metadata changed", lang)
		}
		for i, w := range got.Apply.Warnings {
			if hasHanRune(w) {
				t.Errorf("%s: apply warning[%d] still Han: %q", lang, i, w)
			}
		}
		if !strings.Contains(got.Apply.Warnings[0], "task_queue") ||
			!strings.Contains(got.Apply.Warnings[1], "job-1") ||
			!strings.Contains(got.Apply.Warnings[1], "blocked by policy") ||
			!strings.Contains(got.Apply.Warnings[2], "/srv/site") {
			t.Errorf("%s: apply warnings lost params: %+v", lang, got.Apply.Warnings)
		}
		for i, w := range got.Apply.ModuleStats[0].Warnings {
			if hasHanRune(w) {
				t.Errorf("%s: module apply warning[%d] still Han: %q", lang, i, w)
			}
		}
		if !strings.Contains(got.Apply.ModuleStats[0].Warnings[0], "bad-rule") ||
			!strings.Contains(got.Apply.ModuleStats[0].Warnings[1], "task_queue") {
			t.Errorf("%s: module apply warnings lost params: %+v", lang, got.Apply.ModuleStats[0].Warnings)
		}
		if apply.Apply.Warnings[0] != applyMissZh || apply.Apply.ModuleStats[0].Warnings[0] != grlZh {
			t.Errorf("%s: apply source mutated", lang)
		}
	}

	// zh_CN возвращает исходные строки без изменений.
	if got := localizeConfigBackupPreview("zh_CN", preview); got != preview {
		t.Errorf("zh preview should be untouched")
	}
	if got := localizeConfigBackupApply("zh_CN", apply); got != apply {
		t.Errorf("zh apply should be untouched")
	}
}
