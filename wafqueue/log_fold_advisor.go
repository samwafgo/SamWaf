package wafqueue

import (
	"SamWaf/common/zlog"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/utils"
	"SamWaf/wafdb/dialect"
	"fmt"
	"math"
	"os"
	"sync"
)

const (
	foldAdvisorWindowMinutes   = 5     // 滑动统计窗口：最近 5 个已完成分钟桶
	foldAdvisorTriggerMinutes  = 3     // 防抖：最近 5 分钟至少 3 分钟超阈值才触发推荐/自动保护
	foldAdvisorCooldownMinutes = 10    // 自动保护退出冷却：连续 10 分钟无高频压力后恢复全量入库
	foldAdvisorMaxKeysPerMin   = 10000 // 单分钟桶最多跟踪热键数，防止极端分布式扫描吃内存
	foldAdvisorStatIntervalSec = 60    // SQLite 体积检查节流间隔
)

// foldMinuteSummary 单个已完成分钟桶的汇总指标（仅占几十字节）。
type foldMinuteSummary struct {
	minute       int64
	secEvents    int64
	peakPerMin   int64
	saving5      int64
	saving10     int64
	saving20     int64
	queueLenPeak int64
	hot          bool
}

// logFoldAdvisor 高频同类安全事件自适应探测器 + 自动保护状态机。
// 在日志消费协程中对折叠前的全量 webLogArray 观测，零额外 DB 查询开销。
type logFoldAdvisor struct {
	mu sync.Mutex

	curMinute       int64
	curCounts       map[foldKey]int64
	curSecEvents    int64
	curQueueLenPeak int64

	history []foldMinuteSummary // 最多保留最近 5 个已完成分钟桶

	lastSizeCheckSec int64
	sqliteLogMB      int64
	sqliteSizeFn     func() int64 // 可注入供单测模拟 SQLite 体积

	// 方案 B 自动保护运行态（仅当 GCONFIG_LOG_FOLD_PER_MINUTE == -1 时生效）
	autoActive        bool
	autoActiveLimit   int64
	autoLastHotMinute int64
	autoFoldedCount   int64

	lastSnapshot global.LogFoldAdvice
}

func newLogFoldAdvisor() *logFoldAdvisor {
	return &logFoldAdvisor{
		curCounts:    make(map[foldKey]int64, 256),
		sqliteSizeFn: defaultSQLiteLogSizeMB,
	}
}

func defaultSQLiteLogSizeMB() int64 {
	if !dialect.Get().IsFileBased() {
		return 0
	}
	base := utils.GetCurrentDir() + "/data/local_log.db"
	var total int64
	if fi, err := os.Stat(base); err == nil {
		total += fi.Size()
	}
	if fi, err := os.Stat(base + "-wal"); err == nil {
		total += fi.Size()
	}
	return total / (1024 * 1024)
}

// observeBatch 观测一批原始（折叠前）日志与当前队列长度，推进分钟窗并更新推荐/自动保护状态。
func (a *logFoldAdvisor) observeBatch(logs []*innerbean.WebLog, queueLen int, nowUnixSec int64) global.LogFoldAdvice {
	a.mu.Lock()
	defer a.mu.Unlock()

	if nowUnixSec <= 0 {
		return a.lastSnapshot
	}
	if a.sqliteSizeFn != nil && (a.lastSizeCheckSec == 0 || nowUnixSec-a.lastSizeCheckSec >= foldAdvisorStatIntervalSec) {
		a.sqliteLogMB = a.sqliteSizeFn()
		a.lastSizeCheckSec = nowUnixSec
	}

	curMin := nowUnixSec / 60
	if a.curMinute == 0 {
		a.curMinute = curMin
	} else if curMin > a.curMinute {
		a.sealCurrentMinuteLocked()
		// 若中间跨越了空分钟，补齐空闲桶确保 5 分钟滑窗与冷却计时准确
		gap := curMin - a.curMinute - 1
		if gap > foldAdvisorWindowMinutes {
			gap = foldAdvisorWindowMinutes
		}
		for i := int64(1); i <= gap; i++ {
			a.pushSummaryLocked(foldMinuteSummary{minute: a.curMinute + i})
		}
		a.curMinute = curMin
	}

	if int64(queueLen) > a.curQueueLenPeak {
		a.curQueueLenPeak = int64(queueLen)
	}
	for _, lg := range logs {
		if lg == nil || !lg.IsSecurityEvent() {
			continue
		}
		a.curSecEvents++
		k := foldKey{hostCode: lg.HOST_CODE, srcIP: lg.SRC_IP, rule: lg.RULE}
		if _, exists := a.curCounts[k]; exists || len(a.curCounts) < foldAdvisorMaxKeysPerMin {
			a.curCounts[k]++
		}
	}

	adv := a.evaluateLocked(curMin)
	a.lastSnapshot = adv
	global.SetLogFoldAdvice(adv)
	return adv
}

// sealCurrentMinuteLocked 封存当前分钟桶并压入 5 分钟滑动历史。
func (a *logFoldAdvisor) sealCurrentMinuteLocked() {
	s := foldMinuteSummary{
		minute:       a.curMinute,
		secEvents:    a.curSecEvents,
		queueLenPeak: a.curQueueLenPeak,
	}
	for _, cnt := range a.curCounts {
		if cnt > s.peakPerMin {
			s.peakPerMin = cnt
		}
		if cnt > 5 {
			s.saving5 += cnt - 5
		}
		if cnt > 10 {
			s.saving10 += cnt - 10
		}
		if cnt > 20 {
			s.saving20 += cnt - 20
		}
	}
	s.hot = a.isMinuteHot(s)
	a.pushSummaryLocked(s)

	a.curCounts = make(map[foldKey]int64, 256)
	a.curSecEvents = 0
	a.curQueueLenPeak = 0
}

func (a *logFoldAdvisor) pushSummaryLocked(s foldMinuteSummary) {
	a.history = append(a.history, s)
	if len(a.history) > foldAdvisorWindowMinutes {
		a.history = a.history[len(a.history)-foldAdvisorWindowMinutes:]
	}
}

func (a *logFoldAdvisor) isMinuteHot(s foldMinuteSummary) bool {
	if s.secEvents == 0 || s.peakPerMin < 30 {
		return false
	}
	save20Pct := (s.saving20 * 100) / s.secEvents
	if save20Pct < 40 {
		return false
	}
	rps := float64(s.secEvents) / 60.0
	if rps >= 15 || s.queueLenPeak >= 2000 {
		return true
	}
	save10Pct := (s.saving10 * 100) / s.secEvents
	if a.sqliteLogMB >= 512 && save10Pct >= 60 {
		return true
	}
	return false
}

func (a *logFoldAdvisor) evaluateLocked(curMin int64) global.LogFoldAdvice {
	setting := global.GCONFIG_LOG_FOLD_PER_MINUTE

	var (
		hotMinutes   int
		totalSec     int64
		peakPerMin   int64
		queuePeak    int64
		totalSaving5 int64
		totalSave10  int64
		totalSave20  int64
		latestHotMin int64
	)
	for _, h := range a.history {
		if h.hot {
			hotMinutes++
			if h.minute > latestHotMin {
				latestHotMin = h.minute
			}
		}
		totalSec += h.secEvents
		if h.peakPerMin > peakPerMin {
			peakPerMin = h.peakPerMin
		}
		if h.queueLenPeak > queuePeak {
			queuePeak = h.queueLenPeak
		}
		totalSaving5 += h.saving5
		totalSave10 += h.saving10
		totalSave20 += h.saving20
	}

	windowSecs := float64(len(a.history) * 60)
	var avgRPS float64
	if windowSecs > 0 {
		avgRPS = math.Round((float64(totalSec)/windowSecs)*10) / 10
	}

	// 计算压力档位与推荐值 K
	var recK int64
	var level string
	var savingPct int
	triggered := hotMinutes >= foldAdvisorTriggerMinutes

	if triggered {
		switch {
		case avgRPS > 200 || peakPerMin > 500 || queuePeak > 5000 || a.sqliteLogMB >= 2048:
			recK = 5
			level = "burst"
			if totalSec > 0 {
				savingPct = int((totalSaving5 * 100) / totalSec)
			}
		case avgRPS >= 50 || peakPerMin >= 100 || a.sqliteLogMB >= 1024:
			recK = 10
			level = "high"
			if totalSec > 0 {
				savingPct = int((totalSave10 * 100) / totalSec)
			}
		default:
			recK = 20
			level = "medium"
			if totalSec > 0 {
				savingPct = int((totalSave20 * 100) / totalSec)
			}
		}
		if savingPct > 99 {
			savingPct = 99
		}
	}

	// 方案 B：自动保护状态机（仅配置为 -1 时生效）
	if setting != -1 {
		if a.autoActive {
			zlog.Info("同类安全事件自动保护已退出（配置变更）",
				"new_setting", setting, "folded_count", a.autoFoldedCount)
		}
		a.autoActive = false
		a.autoActiveLimit = 0
		a.autoLastHotMinute = 0
		a.autoFoldedCount = 0
	} else {
		if latestHotMin > a.autoLastHotMinute {
			a.autoLastHotMinute = latestHotMin
		}
		if triggered {
			if !a.autoActive {
				a.autoActive = true
				a.autoActiveLimit = recK
				a.autoFoldedCount = 0
				a.autoLastHotMinute = curMin
				zlog.Info("触发高频同类攻击自动保护，临时启用日志折叠",
					"active_limit", recK, "level", level,
					"peak_per_min", peakPerMin, "sec_event_rps", avgRPS)
			} else {
				a.autoLastHotMinute = curMin
				// 保护期间压力升档时自动收紧上限（20 -> 10 -> 5）
				if recK > 0 && recK < a.autoActiveLimit {
					zlog.Info("自动保护压力升档，收紧日志折叠上限",
						"old_limit", a.autoActiveLimit, "new_limit", recK, "level", level)
					a.autoActiveLimit = recK
				}
			}
		} else if a.autoActive && curMin-a.autoLastHotMinute >= foldAdvisorCooldownMinutes {
			zlog.Info("高频攻击已平息，自动保护恢复全量日志入库",
				"prev_limit", a.autoActiveLimit, "folded_count", a.autoFoldedCount)
			a.autoActive = false
			a.autoActiveLimit = 0
			a.autoFoldedCount = 0
		}
	}

	var reason string
	if triggered {
		reason = fmt.Sprintf("近5分钟检测到高频同类重复攻击（单来源最高 %d 次/分钟，速率 %.1f 条/秒）", peakPerMin, avgRPS)
	} else if a.autoActive {
		reason = fmt.Sprintf("自动保护削峰中（当前上限 %d 条/分钟，冷却恢复倒计时中）", a.autoActiveLimit)
	}

	return global.LogFoldAdvice{
		CurrentSetting:     setting,
		AutoActive:         a.autoActive,
		AutoActiveLimit:    a.autoActiveLimit,
		AutoFoldedCount:    a.autoFoldedCount,
		ShouldRecommend:    setting == 0 && triggered,
		RecommendedK:       recK,
		Level:              level,
		PeakPerMin:         peakPerMin,
		SecEventRPS:        avgRPS,
		EstimatedSavingPct: savingPct,
		SQLiteLogMB:        a.sqliteLogMB,
		Reason:             reason,
	}
}

func (a *logFoldAdvisor) autoLimit() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.autoActive {
		return 0
	}
	return a.autoActiveLimit
}

func (a *logFoldAdvisor) addAutoFolded(dropped int64) {
	if dropped <= 0 {
		return
	}
	a.mu.Lock()
	if a.autoActive {
		a.autoFoldedCount += dropped
		a.lastSnapshot.AutoFoldedCount = a.autoFoldedCount
		global.SetLogFoldAdvice(a.lastSnapshot)
	}
	a.mu.Unlock()
}
