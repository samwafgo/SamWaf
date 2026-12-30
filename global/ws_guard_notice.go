package global

import (
	"strings"
	"sync"
	"sync/atomic"
)

// 管理端顶部小铃铛「防护类」WebSocket 推送控制快照。
// 仅作用于推送给在线管理端的铃铛提示，不影响 WAF 拦截、攻击日志、实时动态与外部通知渠道。
var (
	wsGuardNoticeEnableAtomic int64 = 1
	wsGuardNoticeExcludeMu    sync.RWMutex
	wsGuardNoticeExcludeList  []string
)

// SetWSGuardNoticeEnable 更新小铃铛防护通知总开关（1=开启，0=关闭，默认开启）。
func SetWSGuardNoticeEnable(v int64) {
	if v == 0 {
		atomic.StoreInt64(&wsGuardNoticeEnableAtomic, 0)
		return
	}
	atomic.StoreInt64(&wsGuardNoticeEnableAtomic, 1)
}

// GetWSGuardNoticeEnable 返回当前小铃铛防护通知总开关状态。
func GetWSGuardNoticeEnable() bool {
	return atomic.LoadInt64(&wsGuardNoticeEnableAtomic) != 0
}

// SetWSGuardNoticeExcludeRules 编译并保存小铃铛防护通知排除规则快照（保存即生效）。
// 支持英文逗号、中文逗号、换行分隔，不区分大小写。
func SetWSGuardNoticeExcludeRules(raw string) {
	parsed := parseWSGuardNoticeExcludeRules(raw)
	wsGuardNoticeExcludeMu.Lock()
	wsGuardNoticeExcludeList = parsed
	wsGuardNoticeExcludeMu.Unlock()
}

func parseWSGuardNoticeExcludeRules(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == '\n' || r == '\r'
	})
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		item := strings.ToLower(strings.TrimSpace(p))
		if item == "" {
			continue
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

// ShouldPushWSGuardBell 判断某条防护类拦截/封禁消息是否应该推送到管理端顶部小铃铛。
// 命中关闭总开关或命中任一排除关键字时返回 false。
func ShouldPushWSGuardBell(ruleOrReason string) bool {
	if atomic.LoadInt64(&wsGuardNoticeEnableAtomic) == 0 {
		return false
	}
	wsGuardNoticeExcludeMu.RLock()
	excludes := wsGuardNoticeExcludeList
	wsGuardNoticeExcludeMu.RUnlock()
	if len(excludes) == 0 {
		return true
	}
	target := strings.ToLower(strings.TrimSpace(ruleOrReason))
	if target == "" {
		return true
	}
	for _, kw := range excludes {
		if strings.Contains(target, kw) {
			return false
		}
	}
	return true
}
