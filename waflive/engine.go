package waflive

import (
	"SamWaf/common/uuid"
	"SamWaf/common/zlog"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	tickIntervalSec        = 10
	maxSiteBuckets         = 360 // 60 分钟 * 6 桶/分钟
	minBaselineBuckets     = 6   // 至少积累 1 分钟基线才判定吞吐突增，防冷启动误报
	attackWindowSec        = 60
	maxAttackBuckets       = 6
	distributedIPThreshold = 5    // 同一站点同时触发的独立攻击 IP >= 5 时，自动升级为 1 张「多 IP 分布式攻击」卡
	maxAttackTrackKeys     = 2000 // 单进程最多跟踪的 (站点, IP) 攻击滑窗键上限，防止肉鸡洪水 OOM
	maxActiveIncidents     = 50   // 活跃事件卡片硬上限
	maxDistIPTrack         = 5000 // 单张分布式攻击卡最多记录的独立 IP 集合大小
)

// siteLiveCounter 10秒周期内的实时累加器
type siteLiveCounter struct {
	host               string
	reqCount           int64
	attackCount        int64
	bytesTotal         int64
	overflowAttackHits int64
	overflowIPCount    int64
}

type siteBucket struct {
	ts          int64
	reqCount    int64
	attackCount int64
	bytesTotal  int64
}

type attackLiveCounter struct {
	host         string
	geo          string
	hits         int64
	highRiskHits int64
	rules        map[string]int64
}

type attackBucket struct {
	ts           int64
	hits         int64
	highRiskHits int64
}

type attackWindowState struct {
	host    string
	geo     string
	buckets []attackBucket
	rules   map[string]int64
}

type activeTrack struct {
	incident      model.LiveIncident
	calmTicks     int
	spikeReqs     int64
	spikeAttacks  int64
	lastPushAt    int64
	distIPs       map[string]int64  // 分布式攻击卡内跟踪的 IP -> 累计拦截次数（上限 maxDistIPTrack）
	distIPGeo     map[string]string // 分布式攻击卡内 IP -> 归属地
	distOverflow  int64             // 超出 maxDistIPTrack 后的近似独立 IP 溢出计数
	distRuleCount map[string]int64  // 分布式攻击卡内规则分布
}

type distTopIPItem struct {
	IP   string `json:"ip"`
	Geo  string `json:"geo"`
	Hits int64  `json:"hits"`
}

// Engine 实时安全动态内存探测引擎
type Engine struct {
	sampleMu  sync.Mutex
	siteCur   map[string]*siteLiveCounter
	attackCur map[string]*attackLiveCounter // key: hostCode + "|" + clientIP

	stateMu     sync.RWMutex
	policy      model.LiveIncidentPolicy
	siteHistory map[string][]siteBucket
	siteHostMap map[string]string
	attackHist  map[string]*attackWindowState
	active      map[string]*activeTrack // key: EventKey

	// 依赖注入点（单测可替换，生产默认接 global）
	persistFn func(inc model.LiveIncident, isNew bool)
	emitFn    func(msg innerbean.LiveIncidentMessageInfo)
	nowFn     func() time.Time
}

var DefaultEngine = NewEngine()

func NewEngine() *Engine {
	e := &Engine{
		siteCur:     make(map[string]*siteLiveCounter),
		attackCur:   make(map[string]*attackLiveCounter),
		policy:      model.DefaultLiveIncidentPolicy(),
		siteHistory: make(map[string][]siteBucket),
		siteHostMap: make(map[string]string),
		attackHist:  make(map[string]*attackWindowState),
		active:      make(map[string]*activeTrack),
		nowFn:       time.Now,
	}
	e.persistFn = e.defaultPersist
	e.emitFn = e.defaultEmit
	return e
}

// Start 启动后台 10 秒评估协程（响应 shutdown 信号优雅退出）
func Start(shutdown <-chan struct{}) {
	DefaultEngine.loadPolicyFromDB()
	DefaultEngine.recoverStaleActiveOnBoot()
	go func() {
		ticker := time.NewTicker(time.Duration(tickIntervalSec) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-shutdown:
				zlog.Info("waflive 实时安全动态探测协程收到关闭信号，正在退出...")
				return
			case now := <-ticker.C:
				DefaultEngine.Evaluate(now)
			}
		}
	}()
}

// UpdatePolicy 热更新策略配置
func (e *Engine) UpdatePolicy(p model.LiveIncidentPolicy) {
	p = normalizePolicy(p)
	e.stateMu.Lock()
	e.policy = p
	e.stateMu.Unlock()
}

// GetPolicy 获取当前生效策略副本
func (e *Engine) GetPolicy() model.LiveIncidentPolicy {
	e.stateMu.RLock()
	defer e.stateMu.RUnlock()
	return e.policy
}

// RecordTraffic 在流量计量结账时调用（每个请求都会走，热路径无阻塞/无DB）
func RecordTraffic(hostCode, host string, bytesIn, bytesOut int64) {
	DefaultEngine.RecordTraffic(hostCode, host, bytesIn, bytesOut)
}

func (e *Engine) RecordTraffic(hostCode, host string, bytesIn, bytesOut int64) {
	if hostCode == "" {
		return
	}
	total := bytesIn + bytesOut
	if total < 0 {
		total = 0
	}
	e.sampleMu.Lock()
	c := e.siteCur[hostCode]
	if c == nil {
		c = &siteLiveCounter{host: host}
		e.siteCur[hostCode] = c
	}
	if host != "" {
		c.host = host
	}
	c.reqCount++
	c.bytesTotal += total
	e.sampleMu.Unlock()
}

// RecordAttack 在发生拦截/攻击时调用（轻量内存计数，无阻塞）
func RecordAttack(hostCode, host, clientIP, geo, ruleName string) {
	DefaultEngine.RecordAttack(hostCode, host, clientIP, geo, ruleName)
}

func (e *Engine) RecordAttack(hostCode, host, clientIP, geo, ruleName string) {
	if hostCode == "" {
		return
	}
	highRisk := isHighRiskRule(ruleName)
	e.sampleMu.Lock()
	sc := e.siteCur[hostCode]
	if sc == nil {
		sc = &siteLiveCounter{host: host}
		e.siteCur[hostCode] = sc
	}
	if host != "" {
		sc.host = host
	}
	sc.attackCount++

	if clientIP != "" {
		ak := hostCode + "|" + clientIP
		ac := e.attackCur[ak]
		if ac == nil {
			// 内存硬上限保护：肉鸡洪水时不再为新 IP 分配 map 条目，直接汇总到站点溢出计数
			if len(e.attackCur) >= maxAttackTrackKeys {
				sc.overflowAttackHits++
				sc.overflowIPCount++
				e.sampleMu.Unlock()
				return
			}
			ac = &attackLiveCounter{
				host:  host,
				geo:   geo,
				rules: make(map[string]int64, 4),
			}
			e.attackCur[ak] = ac
		}
		if host != "" {
			ac.host = host
		}
		if geo != "" {
			ac.geo = geo
		}
		ac.hits++
		if highRisk {
			ac.highRiskHits++
		}
		rn := strings.TrimSpace(ruleName)
		if rn == "" {
			rn = "WAF拦截"
		}
		ac.rules[rn]++
	}
	e.sampleMu.Unlock()
}

// isHighRiskRule 判断命中的规则是否属于特定高危攻击
func isHighRiskRule(ruleName string) bool {
	u := strings.ToUpper(ruleName)
	keywords := []string{
		"RCE", "WEBSHELL", "SQL", "命令注入", "命令执行", "代码执行",
		"OWASP-932", "OWASP-942", "OWASP-933", "XSS", "SSRF", "XXE",
		"PATH", "路径穿越", "目录穿越", "SENSITIVE", "自动封禁", "CC",
	}
	for _, kw := range keywords {
		if strings.Contains(u, kw) {
			return true
		}
	}
	return false
}

// Evaluate 执行一轮 10 秒窗口聚合与状态机评估
func (e *Engine) Evaluate(now time.Time) {
	nowUnix := now.Unix()

	// 1. 交换当前 10 秒实时采样桶
	e.sampleMu.Lock()
	siteSnap := e.siteCur
	e.siteCur = make(map[string]*siteLiveCounter, len(siteSnap))
	atkSnap := e.attackCur
	e.attackCur = make(map[string]*attackLiveCounter, len(atkSnap))
	e.sampleMu.Unlock()

	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	policy := e.policy
	channelIDs := parseChannelIDs(policy.NotifyChannelIDs)

	// 2. 更新站点流量滑窗并评估吞吐突增（QPS + 带宽双维度）
	e.evalTrafficSpikes(nowUnix, siteSnap, policy, channelIDs)

	// 3. 更新单IP攻击滑窗并评估持续攻击 / 特定高危 / 多IP分布式攻击聚合
	e.evalAttackIncidents(nowUnix, siteSnap, atkSnap, policy, channelIDs)
}

func (e *Engine) evalTrafficSpikes(nowUnix int64, siteSnap map[string]*siteLiveCounter, policy model.LiveIncidentPolicy, channelIDs []string) {
	// 合并本轮有流量或已有历史/活跃的站点
	siteSet := make(map[string]struct{}, len(siteSnap)+len(e.siteHistory))
	for hc, sc := range siteSnap {
		siteSet[hc] = struct{}{}
		if sc.host != "" {
			e.siteHostMap[hc] = sc.host
		}
	}
	for hc := range e.siteHistory {
		siteSet[hc] = struct{}{}
	}

	windowBuckets := policy.BaselineWindowMin * 60 / tickIntervalSec
	if windowBuckets < minBaselineBuckets {
		windowBuckets = minBaselineBuckets
	}
	if windowBuckets > maxSiteBuckets {
		windowBuckets = maxSiteBuckets
	}

	for hc := range siteSet {
		sc := siteSnap[hc]
		curBucket := siteBucket{ts: nowUnix}
		if sc != nil {
			curBucket.reqCount = sc.reqCount
			curBucket.attackCount = sc.attackCount
			curBucket.bytesTotal = sc.bytesTotal
		}

		hist := e.siteHistory[hc]
		// 用历史桶计算基线（不含当前桶）
		var baseQPS, baseBW float64
		hasBaseline := len(hist) >= minBaselineBuckets
		if hasBaseline {
			var sumReq, sumBytes int64
			for _, b := range hist {
				sumReq += b.reqCount
				sumBytes += b.bytesTotal
			}
			n := float64(len(hist))
			baseQPS = (float64(sumReq) / n) / float64(tickIntervalSec)
			baseBW = (float64(sumBytes) / n) / (float64(tickIntervalSec) * 1024 * 1024)
		}

		// 追加当前桶并裁剪窗口
		hist = append(hist, curBucket)
		if len(hist) > windowBuckets {
			hist = hist[len(hist)-windowBuckets:]
		}
		e.siteHistory[hc] = hist

		curQPS := float64(curBucket.reqCount) / float64(tickIntervalSec)
		curBW := float64(curBucket.bytesTotal) / (float64(tickIntervalSec) * 1024 * 1024)

		evKey := "spike:" + hc
		track := e.active[evKey]

		// 冷启动未满基线时不新触发，但已活跃事件照常走更新/恢复
		effBaseQPS := math.Max(baseQPS, 0.1)
		effBaseBW := math.Max(baseBW, 0.05)

		qpsTriggered := policy.EnableQPSSpike == 1 && curQPS >= policy.QPSMinAbs && curQPS >= effBaseQPS*policy.QPSMultiplier
		bwTriggered := policy.EnableBWSpike == 1 && curBW >= policy.BWMinAbsMBps && curBW >= effBaseBW*policy.BWMultiplier

		if track == nil {
			if !hasBaseline || (!qpsTriggered && !bwTriggered) || len(e.active) >= maxActiveIncidents {
				continue
			}
			hostName := e.siteHostMap[hc]
			if hostName == "" {
				hostName = hc
			}
			subTag := "QPS + 带宽"
			if qpsTriggered && !bwTriggered {
				subTag = "QPS 突增"
			} else if !qpsTriggered && bwTriggered {
				subTag = "带宽突增"
			}
			normalPct, attackPct := calcTrafficAttribution(curBucket.reqCount, curBucket.attackCount)
			inc := model.LiveIncident{
				BaseOrm: baseorm.BaseOrm{
					Id:          uuid.GenUUID(),
					USER_CODE:   global.GWAF_USER_CODE,
					Tenant_ID:   global.GWAF_TENANT_ID,
					CREATE_TIME: customtype.JsonTime(time.Unix(nowUnix, 0)),
					UPDATE_TIME: customtype.JsonTime(time.Unix(nowUnix, 0)),
				},
				EventKey:       evKey,
				Category:       model.LiveIncidentCategoryTraffic,
				EventType:      model.LiveIncidentTypeTrafficSpike,
				Severity:       model.LiveIncidentSeverityWarn,
				Status:         model.LiveIncidentStatusActive,
				HostCode:       hc,
				Host:           hostName,
				RuleSummary:    subTag,
				StartedAt:      nowUnix,
				LastSeenAt:     nowUnix,
				QPSCurrent:     round2(curQPS),
				QPSBaseline:    round2(baseQPS),
				QPSPeak:        round2(curQPS),
				BWCurrentMBps:  round2(curBW),
				BWBaselineMBps: round2(baseBW),
				BWPeakMBps:     round2(curBW),
				NormalPct:      normalPct,
				AttackPct:      attackPct,
				Summary:        fmt.Sprintf("当前 %.1f QPS（基线 %.1f），带宽 %.2f MB/s（基线 %.2f MB/s），正常请求占比 %d%%", curQPS, baseQPS, curBW, baseBW, normalPct),
			}
			if policy.NotifyOnStart == 1 {
				inc.NotifyStartStatus = fmt.Sprintf("已触发通知 (%s)", time.Unix(nowUnix, 0).Format("15:04:05"))
			}
			track = &activeTrack{
				incident:     inc,
				spikeReqs:    curBucket.reqCount,
				spikeAttacks: curBucket.attackCount,
				lastPushAt:   nowUnix,
			}
			e.active[evKey] = track
			e.persistFn(inc, true)
			e.emitFn(innerbean.LiveIncidentMessageInfo{
				BaseMessageInfo: innerbean.BaseMessageInfo{
					OperaType: "实时动态-吞吐突增",
					Server:    serverName(),
				},
				Action:           "start",
				Incident:         inc,
				ActiveCount:      len(e.active),
				NotifyEnabled:    policy.NotifyOnStart == 1,
				NotifyChannelIDs: channelIDs,
			})
			continue
		}

		// 已处于活跃态：更新峰值、归因与滞回恢复判定
		track.spikeReqs += curBucket.reqCount
		track.spikeAttacks += curBucket.attackCount
		track.incident.LastSeenAt = nowUnix
		track.incident.DurationSec = nowUnix - track.incident.StartedAt
		track.incident.QPSCurrent = round2(curQPS)
		track.incident.BWCurrentMBps = round2(curBW)
		if curQPS > track.incident.QPSPeak {
			track.incident.QPSPeak = round2(curQPS)
		}
		if curBW > track.incident.BWPeakMBps {
			track.incident.BWPeakMBps = round2(curBW)
		}
		track.incident.NormalPct, track.incident.AttackPct = calcTrafficAttribution(track.spikeReqs, track.spikeAttacks)
		track.incident.UPDATE_TIME = customtype.JsonTime(time.Unix(nowUnix, 0))

		// 滞回恢复条件：QPS 和带宽都回落至 基线 * RecoverMultiplier（或绝对下限的一半）以下
		qpsCalm := curQPS <= math.Max(track.incident.QPSBaseline*policy.RecoverMultiplier, policy.QPSMinAbs*0.5)
		bwCalm := curBW <= math.Max(track.incident.BWBaselineMBps*policy.RecoverMultiplier, policy.BWMinAbsMBps*0.5)
		if qpsCalm && bwCalm {
			track.calmTicks++
		} else {
			track.calmTicks = 0
		}

		recoverTicks := policy.RecoverHoldMin * 60 / tickIntervalSec
		if recoverTicks < 1 {
			recoverTicks = 1
		}
		if track.calmTicks >= recoverTicks {
			track.incident.Status = model.LiveIncidentStatusRecovered
			track.incident.Severity = model.LiveIncidentSeverityInfo
			track.incident.RecoveredAt = nowUnix
			track.incident.DurationSec = nowUnix - track.incident.StartedAt
			track.incident.Summary = fmt.Sprintf("峰值 %.1f QPS（基线 %.1f），峰值带宽 %.2f MB/s（基线 %.2f MB/s），正常占比 %d%%，共持续 %s 后恢复平稳",
				track.incident.QPSPeak, track.incident.QPSBaseline, track.incident.BWPeakMBps, track.incident.BWBaselineMBps,
				track.incident.NormalPct, formatDurationCN(track.incident.DurationSec))
			if policy.NotifyOnRecover == 1 {
				track.incident.NotifyRecoverStatus = fmt.Sprintf("已推恢复汇总 (%s)", time.Unix(nowUnix, 0).Format("15:04:05"))
			}
			incCopy := track.incident
			delete(e.active, evKey)
			e.persistFn(incCopy, false)
			e.emitFn(innerbean.LiveIncidentMessageInfo{
				BaseMessageInfo: innerbean.BaseMessageInfo{
					OperaType: "实时动态-吞吐恢复",
					Server:    serverName(),
				},
				Action:           "recover",
				Incident:         incCopy,
				ActiveCount:      len(e.active),
				NotifyEnabled:    policy.NotifyOnRecover == 1,
				NotifyChannelIDs: channelIDs,
			})
		} else if nowUnix-track.lastPushAt >= tickIntervalSec {
			track.lastPushAt = nowUnix
			e.emitFn(innerbean.LiveIncidentMessageInfo{
				Action:      "update",
				Incident:    track.incident,
				ActiveCount: len(e.active),
			})
		}
	}
}

func (e *Engine) evalAttackIncidents(nowUnix int64, siteSnap map[string]*siteLiveCounter, atkSnap map[string]*attackLiveCounter, policy model.LiveIncidentPolicy, channelIDs []string) {
	// 1. 合并本轮攻击桶（带内存硬上限保护）
	for ak, ac := range atkSnap {
		st := e.attackHist[ak]
		if st == nil {
			if len(e.attackHist) >= maxAttackTrackKeys {
				continue
			}
			st = &attackWindowState{
				host:  ac.host,
				geo:   ac.geo,
				rules: make(map[string]int64, 4),
			}
			e.attackHist[ak] = st
		}
		if ac.host != "" {
			st.host = ac.host
		}
		if ac.geo != "" {
			st.geo = ac.geo
		}
		st.buckets = append(st.buckets, attackBucket{
			ts:           nowUnix,
			hits:         ac.hits,
			highRiskHits: ac.highRiskHits,
		})
		for rn, cnt := range ac.rules {
			st.rules[rn] += cnt
		}
	}

	// 2. 裁剪过期攻击桶，并统计每个站点当前达到告警条件或活跃的独立 IP 集合
	cutoff := nowUnix - attackWindowSec
	type ipCandidate struct {
		ak           string
		hostCode     string
		clientIP     string
		st           *attackWindowState
		curHits      int64
		sumHits      int64
		highRiskHit  bool
		sustainedHit bool
	}
	siteCandidates := make(map[string][]ipCandidate)

	for ak, st := range e.attackHist {
		kept := st.buckets[:0]
		var sumHits, sumHighRisk int64
		for _, b := range st.buckets {
			if b.ts >= cutoff {
				kept = append(kept, b)
				sumHits += b.hits
				sumHighRisk += b.highRiskHits
			}
		}
		st.buckets = kept

		parts := strings.SplitN(ak, "|", 2)
		if len(parts) != 2 {
			delete(e.attackHist, ak)
			continue
		}
		hostCode, clientIP := parts[0], parts[1]
		evKey := "attack:" + hostCode + ":" + clientIP
		distKey := "dist:" + hostCode
		track := e.active[evKey]
		distTrack := e.active[distKey]

		// 若 60 秒滑窗空了且没有单IP活跃事件（也没有站点分布式活跃事件），释放内存
		if len(st.buckets) == 0 && track == nil && distTrack == nil {
			delete(e.attackHist, ak)
			continue
		}

		curHits := int64(0)
		if ac := atkSnap[ak]; ac != nil {
			curHits = ac.hits
		}
		highRiskHit := policy.EnableHighRiskAttack == 1 && sumHighRisk >= int64(policy.HighRiskMinHits)
		sustainedHit := policy.EnableSustainedAttack == 1 && sumHits >= int64(policy.AttackMinHits) && len(st.buckets) >= 2

		if track != nil || distTrack != nil || highRiskHit || sustainedHit {
			siteCandidates[hostCode] = append(siteCandidates[hostCode], ipCandidate{
				ak:           ak,
				hostCode:     hostCode,
				clientIP:     clientIP,
				st:           st,
				curHits:      curHits,
				sumHits:      sumHits,
				highRiskHit:  highRiskHit,
				sustainedHit: sustainedHit,
			})
		}
	}

	// 确保已有活跃分布式卡、或本轮发生攻击溢出的站点也会被评估（含冷却恢复）
	for evKey, t := range e.active {
		if strings.HasPrefix(evKey, "dist:") {
			hc := t.incident.HostCode
			if _, ok := siteCandidates[hc]; !ok {
				siteCandidates[hc] = nil
			}
		}
	}
	for hc, sc := range siteSnap {
		if sc.overflowIPCount > 0 || sc.overflowAttackHits > 0 {
			if _, ok := siteCandidates[hc]; !ok {
				siteCandidates[hc] = nil
			}
		}
	}

	cooldownSec := int64(policy.AttackCooldownMin * 60)
	if cooldownSec < tickIntervalSec {
		cooldownSec = tickIntervalSec
	}

	// 3. 按站点逐个判定：>= distributedIPThreshold 个 IP 自动升级为 1 张分布式攻击卡，否则走单 IP 卡片
	for hostCode, cands := range siteCandidates {
		distKey := "dist:" + hostCode
		distTrack := e.active[distKey]
		var overflowHits, overflowIPs int64
		if sc := siteSnap[hostCode]; sc != nil {
			overflowHits = sc.overflowAttackHits
			overflowIPs = sc.overflowIPCount
		}

		qualifyingCount := int64(0)
		for _, c := range cands {
			if c.highRiskHit || c.sustainedHit || e.active["attack:"+hostCode+":"+c.clientIP] != nil {
				qualifyingCount++
			}
		}
		qualifyingCount += overflowIPs

		if distTrack != nil || qualifyingCount >= distributedIPThreshold {
			e.evalSiteDistributedAttack(nowUnix, hostCode, cands, overflowHits, overflowIPs, cooldownSec, policy, channelIDs)
			continue
		}

		// 常规单 IP 持续/高危攻击卡片
		for _, c := range cands {
			evKey := "attack:" + hostCode + ":" + c.clientIP
			track := e.active[evKey]
			curRate := round2(float64(c.curHits) / float64(tickIntervalSec))

			if track == nil {
				if (!c.highRiskHit && !c.sustainedHit) || len(e.active) >= maxActiveIncidents {
					continue
				}
				evType := model.LiveIncidentTypeSustainedAttack
				if c.highRiskHit {
					evType = model.LiveIncidentTypeHighRiskAttack
				}
				hostName := c.st.host
				if hostName == "" {
					hostName = e.siteHostMap[hostCode]
				}
				if hostName == "" {
					hostName = hostCode
				}
				ruleSummary := topRulesSummary(c.st.rules)
				inc := model.LiveIncident{
					BaseOrm: baseorm.BaseOrm{
						Id:          uuid.GenUUID(),
						USER_CODE:   global.GWAF_USER_CODE,
						Tenant_ID:   global.GWAF_TENANT_ID,
						CREATE_TIME: customtype.JsonTime(time.Unix(nowUnix, 0)),
						UPDATE_TIME: customtype.JsonTime(time.Unix(nowUnix, 0)),
					},
					EventKey:    evKey,
					Category:    model.LiveIncidentCategoryAttack,
					EventType:   evType,
					Severity:    model.LiveIncidentSeverityDanger,
					Status:      model.LiveIncidentStatusActive,
					HostCode:    hostCode,
					Host:        hostName,
					ClientIP:    c.clientIP,
					Geo:         c.st.geo,
					RuleSummary: ruleSummary,
					StartedAt:   nowUnix,
					LastSeenAt:  nowUnix,
					HitCount:    c.sumHits,
					CurrentRate: curRate,
					PeakRate:    curRate,
					Summary:     fmt.Sprintf("来源 %s 命中 %s，累计拦截 %d 次", c.clientIP, ruleSummary, c.sumHits),
				}
				if policy.NotifyOnStart == 1 {
					inc.NotifyStartStatus = fmt.Sprintf("已触发通知 (%s)", time.Unix(nowUnix, 0).Format("15:04:05"))
				}
				track = &activeTrack{
					incident:   inc,
					lastPushAt: nowUnix,
				}
				e.active[evKey] = track
				e.persistFn(inc, true)
				e.emitFn(innerbean.LiveIncidentMessageInfo{
					BaseMessageInfo: innerbean.BaseMessageInfo{
						OperaType: "实时动态-持续攻击",
						Server:    serverName(),
					},
					Action:           "start",
					Incident:         inc,
					ActiveCount:      len(e.active),
					NotifyEnabled:    policy.NotifyOnStart == 1,
					NotifyChannelIDs: channelIDs,
				})
				continue
			}

			if c.curHits > 0 {
				track.incident.HitCount += c.curHits
				track.incident.LastSeenAt = nowUnix
				track.incident.CurrentRate = curRate
				if curRate > track.incident.PeakRate {
					track.incident.PeakRate = curRate
				}
				if c.highRiskHit {
					track.incident.EventType = model.LiveIncidentTypeHighRiskAttack
				}
				track.incident.RuleSummary = topRulesSummary(c.st.rules)
			} else {
				track.incident.CurrentRate = 0
			}
			track.incident.DurationSec = nowUnix - track.incident.StartedAt
			track.incident.UPDATE_TIME = customtype.JsonTime(time.Unix(nowUnix, 0))

			if nowUnix-track.incident.LastSeenAt >= cooldownSec {
				track.incident.Status = model.LiveIncidentStatusRecovered
				track.incident.Severity = model.LiveIncidentSeverityInfo
				track.incident.RecoveredAt = nowUnix
				track.incident.DurationSec = nowUnix - track.incident.StartedAt
				track.incident.Summary = fmt.Sprintf("来源 %s 累计拦截 %d 次（峰值 %.1f req/s），共持续 %s 后自动平息",
					track.incident.ClientIP, track.incident.HitCount, track.incident.PeakRate, formatDurationCN(track.incident.DurationSec))
				if policy.NotifyOnRecover == 1 {
					track.incident.NotifyRecoverStatus = fmt.Sprintf("已推恢复汇总 (%s)", time.Unix(nowUnix, 0).Format("15:04:05"))
				}
				incCopy := track.incident
				delete(e.active, evKey)
				delete(e.attackHist, c.ak)
				e.persistFn(incCopy, false)
				e.emitFn(innerbean.LiveIncidentMessageInfo{
					BaseMessageInfo: innerbean.BaseMessageInfo{
						OperaType: "实时动态-攻击平息",
						Server:    serverName(),
					},
					Action:           "recover",
					Incident:         incCopy,
					ActiveCount:      len(e.active),
					NotifyEnabled:    policy.NotifyOnRecover == 1,
					NotifyChannelIDs: channelIDs,
				})
			} else if nowUnix-track.lastPushAt >= tickIntervalSec {
				track.lastPushAt = nowUnix
				e.emitFn(innerbean.LiveIncidentMessageInfo{
					Action:      "update",
					Incident:    track.incident,
					ActiveCount: len(e.active),
				})
			}
		}
	}
}

// evalSiteDistributedAttack 把同一站点 >= distributedIPThreshold 个 IP 的并发攻击合体为 1 张站点级分布式攻击卡，
// 防止肉鸡/分布式扫描导致卡片、DB 和通知群刷屏炸裂。
func (e *Engine) evalSiteDistributedAttack(
	nowUnix int64,
	hostCode string,
	cands interface{},
	overflowHits, overflowIPs, cooldownSec int64,
	policy model.LiveIncidentPolicy,
	channelIDs []string,
) {
	// 从 e.attackHist 重新汇总该站点的本轮攻击数据，避免跨函数传匿名结构体切片
	distKey := "dist:" + hostCode
	distTrack := e.active[distKey]

	var curTotalHits int64 = overflowHits
	var initTotalHits int64 = overflowHits
	hostName := e.siteHostMap[hostCode]

	// 1. 吸收并收拢该站点下已有的单 IP 活跃卡片（静默结案，不发重复通知）
	collapsedHits := int64(0)
	collapsedIPs := make(map[string]int64)
	collapsedIPGeo := make(map[string]string)
	collapsedRules := make(map[string]int64)
	for evKey, t := range e.active {
		if strings.HasPrefix(evKey, "attack:"+hostCode+":") {
			if hostName == "" && t.incident.Host != "" {
				hostName = t.incident.Host
			}
			collapsedHits += t.incident.HitCount
			if t.incident.ClientIP != "" {
				collapsedIPs[t.incident.ClientIP] += t.incident.HitCount
				if t.incident.Geo != "" {
					collapsedIPGeo[t.incident.ClientIP] = t.incident.Geo
				}
			}
			if t.incident.RuleSummary != "" {
				collapsedRules[t.incident.RuleSummary] += t.incident.HitCount
			}
			t.incident.Status = model.LiveIncidentStatusRecovered
			t.incident.Severity = model.LiveIncidentSeverityInfo
			t.incident.RecoveredAt = nowUnix
			t.incident.DurationSec = nowUnix - t.incident.StartedAt
			t.incident.Summary = "已自动合并至站点级「多 IP 分布式攻击」事件"
			incCopy := t.incident
			delete(e.active, evKey)
			e.persistFn(incCopy, false)
			// 通知前端移出已被合并的单 IP 卡片
			e.emitFn(innerbean.LiveIncidentMessageInfo{
				Action:      "mute",
				Incident:    incCopy,
				ActiveCount: len(e.active),
			})
		}
	}

	// 2. 收集本轮该站点所有攻击 IP
	prefix := hostCode + "|"
	tickIPs := make(map[string]int64)
	tickIPGeo := make(map[string]string)
	tickRules := make(map[string]int64)
	for ak, st := range e.attackHist {
		if !strings.HasPrefix(ak, prefix) {
			continue
		}
		if hostName == "" && st.host != "" {
			hostName = st.host
		}
		clientIP := strings.TrimPrefix(ak, prefix)
		if st.geo != "" {
			tickIPGeo[clientIP] = st.geo
			collapsedIPGeo[clientIP] = st.geo
		}
		var ipCur int64
		var ipSum int64
		for _, b := range st.buckets {
			ipSum += b.hits
			if b.ts == nowUnix {
				ipCur += b.hits
			}
		}
		if ipCur > 0 {
			curTotalHits += ipCur
			tickIPs[clientIP] += ipCur
		}
		if ipSum > 0 {
			initTotalHits += ipSum
			if _, ok := collapsedIPs[clientIP]; !ok {
				collapsedIPs[clientIP] += ipSum
			}
		}
		for rn, cnt := range st.rules {
			tickRules[rn] += cnt
		}
	}
	if hostName == "" {
		hostName = hostCode
	}
	curRate := round2(float64(curTotalHits) / float64(tickIntervalSec))

	if distTrack == nil {
		if len(e.active) >= maxActiveIncidents {
			return
		}
		distIPs := make(map[string]int64, len(collapsedIPs))
		distIPGeo := make(map[string]string, len(collapsedIPGeo))
		var distOverflow int64 = overflowIPs
		for ip, cnt := range collapsedIPs {
			if len(distIPs) < maxDistIPTrack {
				distIPs[ip] += cnt
				if g := collapsedIPGeo[ip]; g != "" {
					distIPGeo[ip] = g
				}
			} else {
				distOverflow++
			}
		}
		distRules := make(map[string]int64, len(tickRules)+len(collapsedRules))
		for r, cnt := range collapsedRules {
			distRules[r] += cnt
		}
		for r, cnt := range tickRules {
			distRules[r] += cnt
		}
		totalHits := initTotalHits
		if collapsedHits > totalHits {
			totalHits = collapsedHits
		}
		ipSummary, topIPsJSON := formatDistributedIPSummary(distIPs, distIPGeo, distOverflow)
		ruleSummary := topRulesSummary(distRules)
		if ruleSummary == "" {
			ruleSummary = "多IP协同攻击"
		}
		inc := model.LiveIncident{
			BaseOrm: baseorm.BaseOrm{
				Id:          uuid.GenUUID(),
				USER_CODE:   global.GWAF_USER_CODE,
				Tenant_ID:   global.GWAF_TENANT_ID,
				CREATE_TIME: customtype.JsonTime(time.Unix(nowUnix, 0)),
				UPDATE_TIME: customtype.JsonTime(time.Unix(nowUnix, 0)),
			},
			EventKey:    distKey,
			Category:    model.LiveIncidentCategoryAttack,
			EventType:   model.LiveIncidentTypeDistributedAttack,
			Severity:    model.LiveIncidentSeverityDanger,
			Status:      model.LiveIncidentStatusActive,
			HostCode:    hostCode,
			Host:        hostName,
			ClientIP:    ipSummary,
			RuleSummary: ruleSummary,
			StartedAt:   nowUnix,
			LastSeenAt:  nowUnix,
			HitCount:    totalHits,
			CurrentRate: curRate,
			PeakRate:    curRate,
			TopIPsJSON:  topIPsJSON,
			Summary:     fmt.Sprintf("%s 协同命中 %s，累计拦截 %d 次（已自动聚合防刷屏）", ipSummary, ruleSummary, totalHits),
		}
		if policy.NotifyOnStart == 1 {
			inc.NotifyStartStatus = fmt.Sprintf("已触发通知 (%s)", time.Unix(nowUnix, 0).Format("15:04:05"))
		}
		distTrack = &activeTrack{
			incident:      inc,
			lastPushAt:    nowUnix,
			distIPs:       distIPs,
			distIPGeo:     distIPGeo,
			distOverflow:  distOverflow,
			distRuleCount: distRules,
		}
		e.active[distKey] = distTrack
		e.persistFn(inc, true)
		e.emitFn(innerbean.LiveIncidentMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{
				OperaType: "实时动态-多IP分布式攻击",
				Server:    serverName(),
			},
			Action:           "start",
			Incident:         inc,
			ActiveCount:      len(e.active),
			NotifyEnabled:    policy.NotifyOnStart == 1,
			NotifyChannelIDs: channelIDs,
		})
		return
	}

	// 已处于分布式攻击活跃态：原地累加，绝不新开卡片
	if curTotalHits > 0 {
		distTrack.incident.HitCount += curTotalHits
		distTrack.incident.LastSeenAt = nowUnix
		distTrack.incident.CurrentRate = curRate
		if curRate > distTrack.incident.PeakRate {
			distTrack.incident.PeakRate = curRate
		}
		distTrack.distOverflow += overflowIPs
		for ip, cnt := range tickIPs {
			if _, ok := distTrack.distIPs[ip]; ok {
				distTrack.distIPs[ip] += cnt
			} else if len(distTrack.distIPs) < maxDistIPTrack {
				distTrack.distIPs[ip] = cnt
			} else {
				distTrack.distOverflow++
			}
			if g := tickIPGeo[ip]; g != "" && distTrack.distIPGeo != nil {
				distTrack.distIPGeo[ip] = g
			}
		}
		for r, cnt := range tickRules {
			distTrack.distRuleCount[r] += cnt
		}
		ipSummary, topIPsJSON := formatDistributedIPSummary(distTrack.distIPs, distTrack.distIPGeo, distTrack.distOverflow)
		distTrack.incident.ClientIP = ipSummary
		distTrack.incident.TopIPsJSON = topIPsJSON
		distTrack.incident.RuleSummary = topRulesSummary(distTrack.distRuleCount)
		distTrack.incident.Summary = fmt.Sprintf("%s 协同命中 %s，累计拦截 %d 次（已自动聚合防刷屏）",
			distTrack.incident.ClientIP, distTrack.incident.RuleSummary, distTrack.incident.HitCount)
	} else {
		distTrack.incident.CurrentRate = 0
	}
	distTrack.incident.DurationSec = nowUnix - distTrack.incident.StartedAt
	distTrack.incident.UPDATE_TIME = customtype.JsonTime(time.Unix(nowUnix, 0))

	if nowUnix-distTrack.incident.LastSeenAt >= cooldownSec {
		distTrack.incident.Status = model.LiveIncidentStatusRecovered
		distTrack.incident.Severity = model.LiveIncidentSeverityInfo
		distTrack.incident.RecoveredAt = nowUnix
		distTrack.incident.DurationSec = nowUnix - distTrack.incident.StartedAt
		distTrack.incident.Summary = fmt.Sprintf("%s 共拦截 %d 次（峰值 %.1f req/s），持续 %s 后已平息",
			distTrack.incident.ClientIP, distTrack.incident.HitCount, distTrack.incident.PeakRate, formatDurationCN(distTrack.incident.DurationSec))
		if policy.NotifyOnRecover == 1 {
			distTrack.incident.NotifyRecoverStatus = fmt.Sprintf("已推恢复汇总 (%s)", time.Unix(nowUnix, 0).Format("15:04:05"))
		}
		incCopy := distTrack.incident
		delete(e.active, distKey)
		// 释放该站点所有过期 IP 桶
		for ak := range e.attackHist {
			if strings.HasPrefix(ak, prefix) {
				delete(e.attackHist, ak)
			}
		}
		e.persistFn(incCopy, false)
		e.emitFn(innerbean.LiveIncidentMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{
				OperaType: "实时动态-分布式攻击平息",
				Server:    serverName(),
			},
			Action:           "recover",
			Incident:         incCopy,
			ActiveCount:      len(e.active),
			NotifyEnabled:    policy.NotifyOnRecover == 1,
			NotifyChannelIDs: channelIDs,
		})
	} else if nowUnix-distTrack.lastPushAt >= tickIntervalSec {
		distTrack.lastPushAt = nowUnix
		e.emitFn(innerbean.LiveIncidentMessageInfo{
			Action:      "update",
			Incident:    distTrack.incident,
			ActiveCount: len(e.active),
		})
	}
}

func formatDistributedIPSummary(ipHits map[string]int64, ipGeo map[string]string, overflow int64) (string, string) {
	totalIPs := int64(len(ipHits)) + overflow
	arr := make([]distTopIPItem, 0, len(ipHits))
	for ip, cnt := range ipHits {
		arr = append(arr, distTopIPItem{IP: ip, Geo: ipGeo[ip], Hits: cnt})
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].Hits != arr[j].Hits {
			return arr[i].Hits > arr[j].Hits
		}
		return arr[i].IP < arr[j].IP
	})
	top10 := arr
	if len(top10) > 10 {
		top10 = top10[:10]
	}
	topJSONBytes, _ := json.Marshal(top10)

	top3 := arr
	if len(top3) > 3 {
		top3 = top3[:3]
	}
	tops := make([]string, 0, len(top3))
	for _, x := range top3 {
		if x.Geo != "" {
			tops = append(tops, fmt.Sprintf("%s(%s)", x.IP, x.Geo))
		} else {
			tops = append(tops, x.IP)
		}
	}
	if len(tops) == 0 {
		return fmt.Sprintf("%d 个来源 IP", totalIPs), string(topJSONBytes)
	}
	return fmt.Sprintf("%d 个来源 IP (Top: %s)", totalIPs, strings.Join(tops, ", ")), string(topJSONBytes)
}

// GetActiveSnapshot 返回当前所有进行中的事件（按开始时间倒序）
func (e *Engine) GetActiveSnapshot() []model.LiveIncident {
	e.stateMu.RLock()
	defer e.stateMu.RUnlock()
	nowUnix := e.nowFn().Unix()
	out := make([]model.LiveIncident, 0, len(e.active))
	for _, t := range e.active {
		inc := t.incident
		if nowUnix > inc.StartedAt {
			inc.DurationSec = nowUnix - inc.StartedAt
		}
		out = append(out, inc)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity == model.LiveIncidentSeverityDanger
		}
		return out[i].StartedAt > out[j].StartedAt
	})
	return out
}

// Mute 静默/忽略某条正在进行的事件
func (e *Engine) Mute(id string) (*model.LiveIncident, bool) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	nowUnix := e.nowFn().Unix()
	for k, t := range e.active {
		if t.incident.Id == id {
			t.incident.Status = model.LiveIncidentStatusMuted
			t.incident.RecoveredAt = nowUnix
			t.incident.DurationSec = nowUnix - t.incident.StartedAt
			t.incident.UPDATE_TIME = customtype.JsonTime(time.Unix(nowUnix, 0))
			incCopy := t.incident
			delete(e.active, k)
			e.persistFn(incCopy, false)
			e.emitFn(innerbean.LiveIncidentMessageInfo{
				Action:      "mute",
				Incident:    incCopy,
				ActiveCount: len(e.active),
			})
			return &incCopy, true
		}
	}
	return nil, false
}

func (e *Engine) defaultPersist(inc model.LiveIncident, isNew bool) {
	if global.GWAF_LOCAL_STATS_DB == nil {
		return
	}
	if isNew {
		if err := global.GWAF_LOCAL_STATS_DB.Create(&inc).Error; err != nil {
			zlog.Error("waflive 写入实时动态事件失败", "error", err.Error())
		}
		return
	}
	updates := map[string]interface{}{
		"status":                inc.Status,
		"severity":              inc.Severity,
		"event_type":            inc.EventType,
		"rule_summary":          inc.RuleSummary,
		"last_seen_at":          inc.LastSeenAt,
		"recovered_at":          inc.RecoveredAt,
		"duration_sec":          inc.DurationSec,
		"hit_count":             inc.HitCount,
		"current_rate":          inc.CurrentRate,
		"peak_rate":             inc.PeakRate,
		"qps_current":           inc.QPSCurrent,
		"qps_peak":              inc.QPSPeak,
		"bw_current_mbps":       inc.BWCurrentMBps,
		"bw_peak_mbps":          inc.BWPeakMBps,
		"normal_pct":            inc.NormalPct,
		"attack_pct":            inc.AttackPct,
		"notify_start_status":   inc.NotifyStartStatus,
		"notify_recover_status": inc.NotifyRecoverStatus,
		"top_ips_json":          inc.TopIPsJSON,
		"summary":               inc.Summary,
		"update_time":           inc.UPDATE_TIME,
	}
	if err := global.GWAF_LOCAL_STATS_DB.Model(&model.LiveIncident{}).
		Where("id = ? AND tenant_id = ? AND user_code = ?", inc.Id, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
		Updates(updates).Error; err != nil {
		zlog.Error("waflive 更新实时动态事件失败", "error", err.Error())
	}
}

func (e *Engine) defaultEmit(msg innerbean.LiveIncidentMessageInfo) {
	if global.GQEQUE_MESSAGE_DB != nil {
		global.GQEQUE_MESSAGE_DB.Enqueue(msg)
	}
}

func (e *Engine) loadPolicyFromDB() {
	if global.GWAF_LOCAL_DB == nil {
		return
	}
	var p model.LiveIncidentPolicy
	err := global.GWAF_LOCAL_DB.Where("tenant_id = ? AND user_code = ?", global.GWAF_TENANT_ID, global.GWAF_USER_CODE).First(&p).Error
	if err == nil && p.Id != "" {
		e.UpdatePolicy(p)
	}
}

// recoverStaleActiveOnBoot 进程重启后把上次残留的 active 事件标记为已恢复，避免孤儿进行中记录
func (e *Engine) recoverStaleActiveOnBoot() {
	if global.GWAF_LOCAL_STATS_DB == nil {
		return
	}
	nowUnix := time.Now().Unix()
	_ = global.GWAF_LOCAL_STATS_DB.Model(&model.LiveIncident{}).
		Where("tenant_id = ? AND user_code = ? AND status = ?", global.GWAF_TENANT_ID, global.GWAF_USER_CODE, model.LiveIncidentStatusActive).
		Updates(map[string]interface{}{
			"status":       model.LiveIncidentStatusRecovered,
			"severity":     model.LiveIncidentSeverityInfo,
			"recovered_at": nowUnix,
			"update_time":  customtype.JsonTime(time.Unix(nowUnix, 0)),
		}).Error
}

func normalizePolicy(p model.LiveIncidentPolicy) model.LiveIncidentPolicy {
	if p.AttackMinHits < 1 {
		p.AttackMinHits = 20
	}
	if p.AttackCooldownMin < 1 {
		p.AttackCooldownMin = 3
	}
	if p.HighRiskMinHits < 1 {
		p.HighRiskMinHits = 5
	}
	if p.QPSMultiplier < 1.2 {
		p.QPSMultiplier = 3.0
	}
	if p.QPSMinAbs < 1 {
		p.QPSMinAbs = 20
	}
	if p.BWMultiplier < 1.2 {
		p.BWMultiplier = 3.0
	}
	if p.BWMinAbsMBps < 0.1 {
		p.BWMinAbsMBps = 2.0
	}
	if p.RecoverMultiplier < 1.0 {
		p.RecoverMultiplier = 1.5
	}
	if p.RecoverHoldMin < 1 {
		p.RecoverHoldMin = 3
	}
	if p.BaselineWindowMin < 5 {
		p.BaselineWindowMin = 60
	}
	return p
}

func parseChannelIDs(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" {
		return nil
	}
	var ids []string
	if err := json.Unmarshal([]byte(raw), &ids); err == nil {
		return ids
	}
	return nil
}

func topRulesSummary(rules map[string]int64) string {
	type kv struct {
		k string
		v int64
	}
	arr := make([]kv, 0, len(rules))
	for k, v := range rules {
		arr = append(arr, kv{k: k, v: v})
	}
	sort.Slice(arr, func(i, j int) bool { return arr[i].v > arr[j].v })
	if len(arr) > 2 {
		arr = arr[:2]
	}
	names := make([]string, 0, len(arr))
	for _, item := range arr {
		names = append(names, item.k)
	}
	return strings.Join(names, " / ")
}

func calcTrafficAttribution(totalReqs, attackReqs int64) (normalPct, attackPct int) {
	if totalReqs <= 0 {
		return 100, 0
	}
	if attackReqs < 0 {
		attackReqs = 0
	}
	if attackReqs > totalReqs {
		attackReqs = totalReqs
	}
	attackPct = int(math.Round(float64(attackReqs) * 100.0 / float64(totalReqs)))
	normalPct = 100 - attackPct
	return normalPct, attackPct
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func formatDurationCN(sec int64) string {
	if sec < 60 {
		return fmt.Sprintf("%d秒", sec)
	}
	m := sec / 60
	s := sec % 60
	if m < 60 {
		return fmt.Sprintf("%d分%d秒", m, s)
	}
	h := m / 60
	m = m % 60
	return fmt.Sprintf("%d小时%d分%d秒", h, m, s)
}

func serverName() string {
	if strings.TrimSpace(global.GWAF_CUSTOM_SERVER_NAME) != "" {
		return global.GWAF_CUSTOM_SERVER_NAME
	}
	return "SamWaf"
}
