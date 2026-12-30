package api

import (
	"SamWaf/model"
	"SamWaf/model/response"
	"SamWaf/service/waf_service"
	"SamWaf/wafhostguard"
	"strings"
	"testing"
	"unicode"
)

func hasHanInExtraTest(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestLocalizeRetentionPolicy(t *testing.T) {
	zh := model.DataRetentionPolicy{TableName: "stats_ip_days", Remarks: "IP日统计-按day字段判断天数,保留day值最大(最新)的行"}
	for raw := range builtinRetentionRemarks {
		if got := localizeRetentionRemark("zh_CN", raw); got != raw {
			t.Fatalf("zh must be byte-identical: got %q want %q", got, raw)
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeRetentionRemark(lang, raw)
			if got == raw || hasHanInExtraTest(got) {
				t.Errorf("%s: translation missing or contains Han: %q", lang, got)
			}
		}
	}
	unknown := "用户自定义备注-按天清理"
	if got := localizeRetentionRemark("ru_RU", unknown); got != unknown {
		t.Errorf("custom remark must stay as-is, got %q", got)
	}
	en := localizeRetentionPolicy("en_US", zh)
	if en.TableName != zh.TableName || en.Remarks == zh.Remarks || hasHanInExtraTest(en.Remarks) {
		t.Errorf("policy fields changed or untranslated: %+v", en)
	}
	if gotZh := localizeRetentionPolicy("zh_CN", zh); gotZh.TableName != zh.TableName || gotZh.Remarks != zh.Remarks {
		t.Errorf("zh policy changed: %+v", gotZh)
	}
	list := localizeRetentionPolicyList("ru_RU", []model.DataRetentionPolicy{zh})
	if list[0].Remarks == zh.Remarks || hasHanInExtraTest(list[0].Remarks) {
		t.Errorf("list ru translation failed: %q", list[0].Remarks)
	}
}

func TestLocalizeFileDescriptionAndCache(t *testing.T) {
	for raw := range fileDescriptionTranslations {
		if got := localizeFileDescription("zh_CN", raw); got != raw {
			t.Fatalf("zh must be byte-identical: got %q want %q", got, raw)
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeFileDescription(lang, raw)
			if got == raw || hasHanInExtraTest(got) {
				t.Errorf("%s: description missing or contains Han: %q", lang, got)
			}
		}
	}
	if got := localizeFileDescription("en_US", "user-custom-description"); got != "user-custom-description" {
		t.Errorf("unknown description must stay as-is, got %q", got)
	}
	cache := dataFilesCache{
		Files: []FileInfo{{ID: "id1", Name: "local.db", Path: "/data/local.db", Description: "主数据库文件，存储WAF配置和规则"}},
		Total: 1,
	}
	ru := localizeDataFilesCache("ru_RU", cache)
	if ru.Files[0].Name != "local.db" || ru.Files[0].Path != "/data/local.db" || ru.Files[0].ID != "id1" {
		t.Errorf("file identity fields changed: %+v", ru.Files[0])
	}
	if ru.Files[0].Description == cache.Files[0].Description || hasHanInExtraTest(ru.Files[0].Description) {
		t.Errorf("ru cache description not localized: %q", ru.Files[0].Description)
	}
	if cache.Files[0].Description != "主数据库文件，存储WAF配置和规则" {
		t.Errorf("original cache mutated: %q", cache.Files[0].Description)
	}
	if zh := localizeDataFilesCache("zh_CN", cache); zh.Files[0].Description != cache.Files[0].Description {
		t.Errorf("zh cache description changed: %q", zh.Files[0].Description)
	}
}

func TestLocalizeLoginAreaAndType(t *testing.T) {
	areaZh := "内网"
	for _, lang := range []string{"en_US", "ru_RU"} {
		got := localizeLoginArea(lang, areaZh)
		if got == areaZh || hasHanInExtraTest(got) {
			t.Errorf("%s area translation failed: %q", lang, got)
		}
	}
	for _, raw := range []string{"中国 浙江省", "未知"} {
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeLoginArea(lang, raw)
			if hasHanInExtraTest(got) || got == "" {
				t.Errorf("%s area %q left Han or empty: %q", lang, raw, got)
			}
		}
	}
	if got := localizeLoginArea("en_US", "中国 浙江省 杭州市 中国电信"); got != "China Zhejiang Hangzhou China Telecom" {
		t.Errorf("en full login area = %q", got)
	} else if hasHanInExtraTest(got) {
		t.Errorf("en full login area still has Han: %q", got)
	}
	if got := localizeLoginArea("ru_RU", "中国 浙江省 杭州市 中国电信"); !strings.Contains(got, "Китай") || hasHanInExtraTest(got) {
		t.Errorf("ru full login area must contain Китай and no Han: %q", got)
	}
	if got := localizeLoginArea("zh_CN", "中国 浙江省 杭州市 中国电信"); got != "中国 浙江省 杭州市 中国电信" {
		t.Errorf("zh full login area changed: %q", got)
	}
	for _, raw := range []string{"美国", "美国 加利福尼亚州 洛杉矶", "未知", "未知地点"} {
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeLoginArea(lang, raw)
			if hasHanInExtraTest(got) {
				t.Errorf("%s public/unknown area %q left Han: %q", lang, raw, got)
			}
		}
	}
	if got := localizeLoginArea("en_US", "美国"); got != "United States" {
		t.Errorf("en US area = %q, want United States", got)
	}
	if got := localizeLoginArea("ru_RU", "美国"); got != "Соединенные Штаты" {
		t.Errorf("ru US area = %q, want Соединенные Штаты", got)
	}
	if got := localizeLoginArea("en_US", "未知地点"); got != "" {
		t.Errorf("unknown Han area must be dropped, got %q", got)
	}
	if got := localizeLoginArea("ru_RU", "   "); got != "   " {
		t.Errorf("blank area must stay unchanged, got %q", got)
	}
	if got := localizeLoginArea("zh_CN", "中国 浙江省"); got != "中国 浙江省" {
		t.Errorf("zh area changed: %q", got)
	}
	if got := localizeLoginType("zh_CN", "web"); got != "web" {
		t.Errorf("zh login_type must stay raw, got %q", got)
	}
	if got := localizeLoginType("en_US", "web"); got != "Web" {
		t.Errorf("en web = %q", got)
	}
	if got := localizeLoginType("ru_RU", "mobile"); got != "Мобильный" {
		t.Errorf("ru mobile = %q", got)
	}
	if got := localizeLoginType("ru_RU", "custom"); got != "custom" {
		t.Errorf("unknown login_type changed: %q", got)
	}
	hist := model.LoginHistory{LoginArea: "内网", PrevArea: "内网", LoginType: "web", IsChanged: 1}
	ru := localizeLoginHistory("ru_RU", hist)
	if hasHanInExtraTest(ru.LoginArea) || hasHanInExtraTest(ru.PrevArea) || ru.LoginType != "Веб" || ru.IsChanged != 1 {
		t.Errorf("localizeLoginHistory failed: %+v", ru)
	}
	if hist.LoginArea != "内网" || hist.LoginType != "web" {
		t.Errorf("original login history mutated: %+v", hist)
	}
	if zh := localizeLoginHistory("zh_CN", hist); zh.LoginArea != hist.LoginArea || zh.LoginType != hist.LoginType {
		t.Errorf("zh login history changed: %+v", zh)
	}
}

func TestLocalizeSysLogAndLoginReason(t *testing.T) {
	for raw := range sysLogOpTypeTranslations {
		if got := localizeSysLogOpType("zh_CN", raw); got != raw {
			t.Fatalf("zh op_type changed: %q", got)
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeSysLogOpType(lang, raw)
			if got == raw || hasHanInExtraTest(got) {
				t.Errorf("%s op_type %q -> %q", lang, raw, got)
			}
		}
	}
	contents := []string{
		"登录IP:192.168.1.92 归属地区：内网（与上次不一致，上次 IP:172.16.15.1 归属地区：内网 时间：2026-12-30 04:51:45）",
		"登录IP:172.16.15.1 归属地区：内网",
		"输入密码错误超过次数限制，IP:192.168.1.9 归属地区：内网",
		"WAF启动",
		"WAF关闭",
		"WAF零空档重载",
	}
	for _, raw := range contents {
		if got := localizeSysLogContent("zh_CN", raw); got != raw {
			t.Fatalf("zh content changed: %q", got)
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeSysLogContent(lang, raw)
			if got == raw || hasHanInExtraTest(got) {
				t.Errorf("%s content %q -> %q", lang, raw, got)
			}
		}
	}
	changed := localizeSysLogContent("en_US", contents[0])
	for _, part := range []string{"192.168.1.92", "172.16.15.1", "2026-12-30 04:51:45", "Local network"} {
		if !strings.Contains(changed, part) {
			t.Errorf("en content lost %q: %q", part, changed)
		}
	}
	if got := localizeSysLogContent("ru_RU", "自定义内容"); got != "自定义内容" {
		t.Errorf("unknown syslog content changed: %q", got)
	}
	bean := model.WafSysLog{OpType: "登录信息", OpContent: contents[0]}
	ru := localizeSysLog("ru_RU", bean)
	if hasHanInExtraTest(ru.OpType) || hasHanInExtraTest(ru.OpContent) {
		t.Errorf("ru syslog still contains Han: %+v", ru)
	}
	if bean.OpType != "登录信息" || bean.OpContent != contents[0] {
		t.Errorf("original syslog mutated: %+v", bean)
	}
	if got := localizeSysLog("zh_CN", bean); got.OpType != bean.OpType || got.OpContent != bean.OpContent {
		t.Errorf("zh syslog changed: %+v", got)
	}
	reasons := []string{"首次登录或密码已被重置，请立即修改密码", "密码已超过有效期，请修改密码"}
	for _, raw := range reasons {
		if got := localizeChangePasswordReason("zh_CN", raw); got != raw {
			t.Fatalf("zh reason changed: %q", got)
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeChangePasswordReason(lang, raw)
			if got == raw || hasHanInExtraTest(got) {
				t.Errorf("%s reason %q -> %q", lang, raw, got)
			}
		}
	}
}

func TestLocalizeHostGuardReasons(t *testing.T) {
	cases := []struct {
		raw       string
		technical []string
	}{
		{
			raw:       "已配置的自定义日志路径都不可读：/var/log/secure, /var/log/auth.log，请检查路径是否正确、当前进程是否有读权限（通常需要 root）",
			technical: []string{"/var/log/secure", "/var/log/auth.log", "root"},
		},
		{
			raw:       "已配置的自定义日志路径都不可读：/custom/log，请检查路径是否正确、当前进程是否有读权限（通常需要 root）" + containerLogHintZH,
			technical: []string{"/custom/log", "root", "-v /var/log:/host/var/log:ro", "/host/var/log/secure", "--cap-add=NET_ADMIN --network host"},
		},
		{
			raw:       "未找到可读的系统认证日志：/var/log/secure、/var/log/auth.log 均不存在或无权读取，且系统里没有 journalctl。若 SamWaf 不是以 root 运行，请改为 root 后重试；若日志在非标准路径，请在【自定义日志路径】里指定",
			technical: []string{"/var/log/secure", "/var/log/auth.log", "journalctl", "SamWaf", "root"},
		},
		{
			raw:       "当前系统不支持自动检测远程登录爆破：macOS 的 sshd 认证日志在统一日志系统(os_log)中，格式与 Linux 的 syslog 完全不同，暂未支持采集（自动检测目前支持 Linux 的 SSH 与 Windows 的 RDP）。本页的【连接监控】、【手工封禁】、封禁列表与到期自动解封仍可正常使用。",
			technical: []string{"macOS", "sshd", "os_log", "Linux", "syslog", "Windows", "RDP"},
		},
		{
			raw:       "无法读取 Windows 安全事件日志（4625 登录失败事件所在的 Security 频道）：探测超时，可能是 Windows Event Log 服务异常，请检查该服务是否正在运行",
			technical: []string{"4625", "Security", "Windows Event Log"},
		},
		{
			raw:       "无法读取 Windows 安全事件日志（4625 登录失败事件所在的 Security 频道）：权限不足。请以管理员身份运行，或把 SamWaf 安装为系统服务（服务默认以 LocalSystem 运行，有读取权限）",
			technical: []string{"4625", "Security", "LocalSystem", "SamWaf"},
		},
		{
			raw:       "无法读取 Windows 安全事件日志（4625 登录失败事件所在的 Security 频道）：detail文本",
			technical: []string{"4625", "detail文本"},
		},
		{
			raw:       "订阅 Windows 安全日志(Security 频道)失败：access denied。请确认 SamWaf 以管理员身份运行，或已安装为系统服务(服务默认以 LocalSystem 运行)",
			technical: []string{"Security", "access denied", "LocalSystem"},
		},
		{
			raw:       "当前环境未安装 iptables，无法使用系统防火墙封禁，可改用 WAF 应用层 IP 黑名单。",
			technical: []string{"iptables", "WAF"},
		},
		{
			raw:       "当前环境未安装 iptables，无法使用系统防火墙封禁，可改用 WAF 应用层 IP 黑名单。" + containerFirewallHintZH,
			technical: []string{"iptables", "apk add iptables", "--cap-add=NET_ADMIN --network host"},
		},
		{
			raw:       "未找到 pfctl 命令，无法使用系统防火墙封禁，可改用 WAF 应用层 IP 黑名单",
			technical: []string{"pfctl"},
		},
		{
			raw:       "未找到 netsh 命令，无法使用系统防火墙封禁，可改用 WAF 应用层 IP 黑名单",
			technical: []string{"netsh"},
		},
		{
			raw:       "macOS pf 防火墙未启用或当前进程无权限，请以 root 身份运行并执行 sudo pfctl -e 启用防火墙",
			technical: []string{"macOS", "pf", "root", "sudo pfctl -e"},
		},
		{
			raw:       "Windows 防火墙未启用，封禁规则不会生效，请先在系统中开启 Windows 防火墙",
			technical: []string{"Windows"},
		},
		{
			raw:       "当前进程没有操作 iptables 的权限，请以 root 身份运行。原始信息: Permission denied",
			technical: []string{"iptables", "root", "Permission denied"},
		},
		{
			raw:       "当前进程没有操作 iptables 的权限，请以 root 身份运行。" + containerFirewallHintZH + "原始信息: ust be root",
			technical: []string{"iptables", "root", "--cap-add=NET_ADMIN --network host", "ust be root"},
		},
		{
			raw:       "iptables 不可用: exit status 1, 输出: permission denied",
			technical: []string{"iptables", "exit status 1", "permission denied"},
		},
		{
			raw:       "需要管理员权限，请以管理员身份运行: access denied",
			technical: []string{"access denied"},
		},
	}
	for _, tc := range cases {
		if got := localizeHostGuardReason("zh_CN", tc.raw); got != tc.raw {
			t.Fatalf("zh reason changed: %q", got)
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeHostGuardReason(lang, tc.raw)
			if got == tc.raw {
				t.Errorf("%s: reason not translated: %q", lang, tc.raw)
			}
			// dynamic detail from Windows output may legitimately contain Han in this test fixture;
			// everything except the preserved detail must be free of Han.
			check := got
			for _, tech := range tc.technical {
				if !strings.Contains(got, tech) {
					t.Errorf("%s: lost technical detail %q in %q", lang, tech, got)
				}
				check = strings.ReplaceAll(check, tech, "")
			}
			if hasHanInExtraTest(check) {
				t.Errorf("%s: translation left Han outside technical details: %q", lang, got)
			}
		}
	}
	status := wafhostguard.Status{
		Unavailable: "journalctl 反复异常退出，已停止重启",
		Capability: wafhostguard.Capability{
			LogReason:      "无法读取 Windows 安全事件日志（4625 登录失败事件所在的 Security 频道）：探测超时，可能是 Windows Event Log 服务异常，请检查该服务是否正在运行",
			FirewallReason: "macOS pf 防火墙未启用或当前进程无权限，请以 root 身份运行并执行 sudo pfctl -e 启用防火墙",
		},
	}
	ruStatus := localizeHostGuardStatus("ru_RU", status)
	if hasHanInExtraTest(ruStatus.Unavailable) || hasHanInExtraTest(ruStatus.Capability.LogReason) || hasHanInExtraTest(ruStatus.Capability.FirewallReason) {
		t.Errorf("ru status still has Han: %+v", ruStatus)
	}
	if hasHanInExtraTest(status.Unavailable) == false || !strings.Contains(status.Capability.FirewallReason, "pfctl") {
		t.Errorf("original status mutated: %+v", status)
	}
	if zhStatus := localizeHostGuardStatus("zh_CN", status); zhStatus.Unavailable != status.Unavailable || zhStatus.Capability != status.Capability {
		t.Errorf("zh status changed: %+v", zhStatus)
	}
	stats := waf_service.HostGuardStatistics{Status: status}
	ruStats := localizeHostGuardStatistics("ru_RU", stats)
	if hasHanInExtraTest(ruStats.Status.Capability.LogReason) || hasHanInExtraTest(stats.Status.Capability.LogReason) == false {
		t.Errorf("statistics localization mutated source or missed copy: %+v", ruStats.Status)
	}
}

func TestLocalizeDiagnosticDBNameAndSnapshot(t *testing.T) {
	names := []string{"主数据库(Core)", "日志数据库(Log)", "统计数据库(Stats)", "自定义日志数据库(local_log_20261230.db)"}
	for _, raw := range names {
		if got := localizeDiagnosticDBName("zh_CN", raw); got != raw {
			t.Fatalf("zh db name changed: %q", got)
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeDiagnosticDBName(lang, raw)
			if got == raw || hasHanInExtraTest(got) {
				t.Errorf("%s db name %q -> %q", lang, raw, got)
			}
			if strings.HasPrefix(raw, "自定义日志数据库(") && !strings.Contains(got, "(local_log_20261230.db)") {
				t.Errorf("%s lost dynamic db suffix: %q", lang, got)
			}
		}
	}
	if got := localizeDiagnosticDBName("en_US", "custom.db"); got != "custom.db" {
		t.Errorf("unknown db name changed: %q", got)
	}
	snap := response.WafDiagnosticSnapshot{Databases: []response.WafDiagnosticDbInfo{{Name: "主数据库(Core)", FileSizeMB: 1.5}}}
	ru := localizeDiagnosticSnapshot("ru_RU", snap)
	if hasHanInExtraTest(ru.Databases[0].Name) || ru.Databases[0].FileSizeMB != 1.5 {
		t.Errorf("ru snapshot not localized or fields lost: %+v", ru.Databases[0])
	}
	if snap.Databases[0].Name != "主数据库(Core)" {
		t.Errorf("original snapshot mutated: %+v", snap.Databases[0])
	}
	if zh := localizeDiagnosticSnapshot("zh_CN", snap); zh.Databases[0].Name != "主数据库(Core)" {
		t.Errorf("zh snapshot changed: %+v", zh.Databases[0])
	}
}
