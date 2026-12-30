package waf_service

import (
	"sync"
	"time"
)

const (
	// defaultIPGroupRebuildDebounce 删/改等破坏性写入的防抖窗口：窗口内多次写合并为一次全量重建。
	defaultIPGroupRebuildDebounce = 1500 * time.Millisecond
	// defaultIPGroupRebuildMaxWait 持续高频删/改时的最大等待上限，防止重建无限期推迟。
	defaultIPGroupRebuildMaxWait = 5 * time.Second
	// defaultIPGroupOverlayLimit 单组增量叠加层达到该条目数时提前触发合并重建，避免 overlay 过大。
	defaultIPGroupOverlayLimit = 500
	// defaultIPGroupOverlayCompactDelay 纯追加写入（已通过内存 overlay 实时生效）的低频兜底合并周期，
	// 避免每隔数秒单条写入反复触发十万级 IP 组全表扫描。
	defaultIPGroupOverlayCompactDelay = 5 * time.Minute
)

type groupRebuildEntry struct {
	gen            uint64 // 破坏性变更代际：仅 Cancel / Schedule(删改) 递增，决定飞行中重建是否作废
	timerGen       uint64 // 定时器代际：任一调度重置定时器时递增，防旧定时器回调误触发
	running        bool
	pending        bool // 有待执行的删/改全量重建
	compactPending bool // 飞行中收到纯追加，完成后按低频兜底窗口合并即可，无需立即重扫
	urgent         bool
	firstPending   time.Time
	timer          *time.Timer
	doneCh         chan struct{}
}

// groupRebuildCoalescer 按 groupCode 隔离的防抖合并重建调度器。
//
// 保证三条性质：
//  1. 同一组绝不并发执行多次全量重建（singleflight 串行）；
//  2. 防抖窗口 + 最大等待双闸门：高频连续删/改合并为低频单次查库；纯追加走低频兜底合并且不打断在途重建；
//  3. 破坏性代际版本号（gen）：清空/删组/删改递增 gen，飞行中的旧重建完成后若发现 gen 变化则放弃发布，
//     避免把旧快照覆盖到刚清空、删除或修改的组上。
type groupRebuildCoalescer struct {
	mu           sync.Mutex
	debounce     time.Duration
	maxWait      time.Duration
	compactDelay time.Duration
	rebuild      func(groupCode string, isStale func() bool)
	entries      map[string]*groupRebuildEntry
}

func newGroupRebuildCoalescer(debounce, maxWait time.Duration, rebuild func(groupCode string, isStale func() bool)) *groupRebuildCoalescer {
	return &groupRebuildCoalescer{
		debounce:     debounce,
		maxWait:      maxWait,
		compactDelay: defaultIPGroupOverlayCompactDelay,
		rebuild:      rebuild,
		entries:      make(map[string]*groupRebuildEntry),
	}
}

func (c *groupRebuildCoalescer) getOrCreateLocked(groupCode string) *groupRebuildEntry {
	e, ok := c.entries[groupCode]
	if !ok {
		e = &groupRebuildEntry{}
		c.entries[groupCode] = e
	}
	return e
}

// Schedule 提交一次按组防抖的合并重建请求。
func (c *groupRebuildCoalescer) Schedule(groupCode string) {
	if groupCode == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	e := c.getOrCreateLocked(groupCode)
	e.gen++
	now := time.Now()
	if e.firstPending.IsZero() {
		e.firstPending = now
	}
	if e.running {
		e.pending = true
		return
	}
	delay := c.computeDelayLocked(e, now)
	if delay <= 0 {
		c.stopTimerLocked(e)
		c.startRunLocked(groupCode, e)
		return
	}
	c.resetTimerLocked(groupCode, e, delay)
}

// ScheduleNow 立即触发一次后台合并重建（如 overlay 超过阈值）。
// 纯追加触发的合并无需递增破坏性代际 gen，飞行中的重建完成后会通过 overlay 增量保留无损发布；
// 若当前已有飞行中的重建，仅标记 urgent 待其结束后再补跑一次。
func (c *groupRebuildCoalescer) ScheduleNow(groupCode string) {
	if groupCode == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	e := c.getOrCreateLocked(groupCode)
	if e.running {
		e.pending = true
		e.urgent = true
		return
	}
	c.stopTimerLocked(e)
	c.startRunLocked(groupCode, e)
}

// ScheduleAppendCompact 为纯追加写入预约一次低频兜底合并重建（不递增破坏性代际 gen）：
//  1. 不作废飞行中的全量重建（重建完成时会自动叠加飞行期间新增的 overlay 条目）；
//  2. 若已有挂起的短定时器（如删改触发的 debounce）或低频兜底定时器，不重置、不提前触发；
//  3. 若当前正在重建，仅记录 compactPending，待重建完成后按 compactDelay 预约兜底合并。
func (c *groupRebuildCoalescer) ScheduleAppendCompact(groupCode string) {
	if groupCode == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	e := c.getOrCreateLocked(groupCode)
	if e.running {
		e.compactPending = true
		return
	}
	if e.timer != nil {
		// 已有待触发的定时器（无论是删改防抖还是先前的低频兜底），保持原计划不重复重置
		return
	}
	delay := c.compactDelay
	if delay <= 0 {
		c.startRunLocked(groupCode, e)
		return
	}
	c.resetTimerLocked(groupCode, e, delay)
}

// Cancel 取消该组所有挂起的重建并推进代际版本号，使飞行中的旧重建无法覆盖最新状态。
// 用于清空组（DelAllApi）、删除组（DelApi）以及显式同步重建前去重。
func (c *groupRebuildCoalescer) Cancel(groupCode string) uint64 {
	if groupCode == "" {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	e := c.getOrCreateLocked(groupCode)
	e.gen++
	e.pending = false
	e.compactPending = false
	e.urgent = false
	e.firstPending = time.Time{}
	c.stopTimerLocked(e)
	return e.gen
}

// IsStale 判断指定代际是否已被更新的 Cancel/Schedule 淘汰。
func (c *groupRebuildCoalescer) IsStale(groupCode string, startGen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[groupCode]
	if !ok {
		return false
	}
	return e.gen != startGen
}

// Flush 立即执行并等待该组所有挂起或进行中的重建完成（主要供单测与优雅停机使用）。
func (c *groupRebuildCoalescer) Flush(groupCode string) {
	if groupCode == "" {
		return
	}
	for {
		c.mu.Lock()
		e, ok := c.entries[groupCode]
		if !ok {
			c.mu.Unlock()
			return
		}
		if e.running {
			ch := e.doneCh
			c.mu.Unlock()
			<-ch
			continue
		}
		if e.timer != nil || e.pending || e.compactPending {
			c.stopTimerLocked(e)
			c.startRunLocked(groupCode, e)
			ch := e.doneCh
			c.mu.Unlock()
			<-ch
			continue
		}
		c.mu.Unlock()
		return
	}
}

func (c *groupRebuildCoalescer) computeDelayLocked(e *groupRebuildEntry, now time.Time) time.Duration {
	delay := c.debounce
	if c.maxWait > 0 && !e.firstPending.IsZero() {
		rem := c.maxWait - now.Sub(e.firstPending)
		if rem < delay {
			delay = rem
		}
	}
	return delay
}

func (c *groupRebuildCoalescer) stopTimerLocked(e *groupRebuildEntry) {
	e.timerGen++
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
}

func (c *groupRebuildCoalescer) resetTimerLocked(groupCode string, e *groupRebuildEntry, delay time.Duration) {
	c.stopTimerLocked(e)
	tGen := e.timerGen
	e.timer = time.AfterFunc(delay, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		cur, ok := c.entries[groupCode]
		if !ok || cur != e || cur.timerGen != tGen || cur.running {
			return
		}
		cur.timer = nil
		c.startRunLocked(groupCode, cur)
	})
}

func (c *groupRebuildCoalescer) startRunLocked(groupCode string, e *groupRebuildEntry) {
	e.running = true
	e.pending = false
	e.compactPending = false
	e.urgent = false
	e.firstPending = time.Time{}
	startGen := e.gen
	doneCh := make(chan struct{})
	e.doneCh = doneCh

	go func() {
		defer func() {
			c.mu.Lock()
			e.running = false
			close(doneCh)
			if e.pending {
				if e.urgent {
					c.startRunLocked(groupCode, e)
				} else {
					delay := c.computeDelayLocked(e, time.Now())
					if delay <= 0 {
						c.startRunLocked(groupCode, e)
					} else {
						c.resetTimerLocked(groupCode, e, delay)
					}
				}
			} else if e.compactPending {
				e.compactPending = false
				delay := c.compactDelay
				if delay <= 0 {
					c.startRunLocked(groupCode, e)
				} else {
					c.resetTimerLocked(groupCode, e, delay)
				}
			}
			c.mu.Unlock()
		}()

		c.rebuild(groupCode, func() bool {
			return c.IsStale(groupCode, startGen)
		})
	}()
}

var defaultIPGroupRebuilder = newGroupRebuildCoalescer(
	defaultIPGroupRebuildDebounce,
	defaultIPGroupRebuildMaxWait,
	func(groupCode string, isStale func() bool) {
		WafIPGroupServiceApp.rebuildGroupMatcherInternal(groupCode, isStale)
	},
)
