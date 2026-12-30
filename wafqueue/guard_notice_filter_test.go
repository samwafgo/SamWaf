package wafqueue

import (
	"SamWaf/global"
	"testing"
)

func TestShouldPushGuardBell(t *testing.T) {
	// 恢复默认状态，避免污染同包其他测试
	t.Cleanup(func() {
		global.SetWSGuardNoticeEnable(1)
		global.SetWSGuardNoticeExcludeRules("")
	})

	// 1. 默认开启且无排除规则：全部推送
	global.SetWSGuardNoticeEnable(1)
	global.SetWSGuardNoticeExcludeRules("")
	if !global.GetWSGuardNoticeEnable() {
		t.Fatalf("expected guard notice enabled by default")
	}
	for _, rule := range []string{"IP黑名单", "URL黑名单", "SQL注入", "CC攻击", ""} {
		if !shouldPushGuardBell(rule) {
			t.Fatalf("expected rule %q to be pushed when enabled with no excludes", rule)
		}
	}

	// 2. 总开关关闭：全部不推送
	global.SetWSGuardNoticeEnable(0)
	if global.GetWSGuardNoticeEnable() {
		t.Fatalf("expected guard notice disabled")
	}
	for _, rule := range []string{"IP黑名单", "SQL注入", "CC攻击", ""} {
		if shouldPushGuardBell(rule) {
			t.Fatalf("expected rule %q suppressed when disabled", rule)
		}
	}

	// 3. 总开关开启 + 按规则排除（英文逗号、中文逗号、换行、大小写、去重）
	global.SetWSGuardNoticeEnable(1)
	global.SetWSGuardNoticeExcludeRules(" IP黑名单 , url黑名单，\nCC\r\nIP黑名单 ")

	suppressed := []string{
		"IP黑名单",
		"全局IP黑名单",
		"URL黑名单",
		"cc攻击",
		"CC频率限制封禁",
	}
	for _, rule := range suppressed {
		if shouldPushGuardBell(rule) {
			t.Fatalf("expected rule %q to be suppressed by exclude list", rule)
		}
	}

	allowed := []string{
		"SQL注入",
		"XSS攻击",
		"RCE攻击",
		"防盗链",
		"",
	}
	for _, rule := range allowed {
		if !shouldPushGuardBell(rule) {
			t.Fatalf("expected rule %q to be allowed", rule)
		}
	}

	// 4. 清空排除列表后恢复推送
	global.SetWSGuardNoticeExcludeRules("   ")
	if !shouldPushGuardBell("IP黑名单") {
		t.Fatalf("expected IP黑名单 to be pushed after clearing exclude list")
	}
}
