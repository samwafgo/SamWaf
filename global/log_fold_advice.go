package global

import "sync"

// LogFoldAdvice 高频攻击日志折叠的实时探测快照与推荐值（全内存计算，零额外 DB 查询）。
// 放在 global 以解耦 wafqueue 与 service/waf_service 之间的包依赖环。
type LogFoldAdvice struct {
	CurrentSetting     int64   `json:"current_setting"`      // 当前配置：0=关闭，-1=自动保护，>0=固定上限
	AutoActive         bool    `json:"auto_active"`          // 自动保护(-1)当前是否正在削峰
	AutoActiveLimit    int64   `json:"auto_active_limit"`    // 自动保护当前生效上限（未激活时为0）
	AutoFoldedCount    int64   `json:"auto_folded_count"`    // 本轮自动保护累计折叠条数
	ShouldRecommend    bool    `json:"should_recommend"`     // 当前关闭(0)且连续检测到高频重复攻击，建议开启
	RecommendedK       int64   `json:"recommended_k"`        // 推荐上限（20/10/5，无压力时为0）
	Level              string  `json:"level"`                // 压力档位："" | "medium" | "high" | "burst"
	PeakPerMin         int64   `json:"peak_per_min"`         // 近5分钟单「站点+IP+规则」最高每分钟命中数
	SecEventRPS        float64 `json:"sec_event_rps"`        // 近5分钟安全事件速率（条/秒）
	EstimatedSavingPct int     `json:"estimated_saving_pct"` // 若采用推荐值预计减少明细落库百分比（0-99）
	SQLiteLogMB        int64   `json:"sqlite_log_mb"`        // SQLite 日志库+WAL 体积（MB）；非 SQLite 为 0
	Reason             string  `json:"reason"`               // 触发建议/自动保护的简明原因
}

var (
	logFoldAdviceMu  sync.RWMutex
	logFoldAdviceVal LogFoldAdvice
)

// SetLogFoldAdvice 由日志消费协程定期更新最新探测快照。
func SetLogFoldAdvice(advice LogFoldAdvice) {
	logFoldAdviceMu.Lock()
	logFoldAdviceVal = advice
	logFoldAdviceMu.Unlock()
}

// GetLogFoldAdvice 返回最新的探测快照，并同步当前生效的配置值。
func GetLogFoldAdvice() LogFoldAdvice {
	logFoldAdviceMu.RLock()
	v := logFoldAdviceVal
	logFoldAdviceMu.RUnlock()
	v.CurrentSetting = GCONFIG_LOG_FOLD_PER_MINUTE
	if v.CurrentSetting != 0 {
		v.ShouldRecommend = false
	}
	if v.CurrentSetting != -1 {
		v.AutoActive = false
		v.AutoActiveLimit = 0
	}
	return v
}
