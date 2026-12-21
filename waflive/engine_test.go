package waflive

import (
	"SamWaf/innerbean"
	"SamWaf/model"
	"testing"
	"time"
)

func newTestEngine() (*Engine, *[]innerbean.LiveIncidentMessageInfo) {
	e := NewEngine()
	var emitted []innerbean.LiveIncidentMessageInfo
	e.persistFn = func(inc model.LiveIncident, isNew bool) {}
	e.emitFn = func(msg innerbean.LiveIncidentMessageInfo) {
		emitted = append(emitted, msg)
	}
	return e, &emitted
}

func TestSustainedAttackTriggerAndRecover(t *testing.T) {
	e, emitted := newTestEngine()
	p := model.DefaultLiveIncidentPolicy()
	p.AttackMinHits = 10
	p.AttackCooldownMin = 1 // 60s
	p.HighRiskMinHits = 50  // 本用例只测普通持续攻击
	e.UpdatePolicy(p)

	base := time.Unix(1700000000, 0)
	e.nowFn = func() time.Time { return base }

	// 第 1 个 10s 桶：6 次拦截（不足 2 桶，不触发）
	for i := 0; i < 6; i++ {
		e.RecordAttack("hc1", "shop.xxxx.com", "1.2.3.4", "CN", "目录扫描")
	}
	e.Evaluate(base)
	if len(e.GetActiveSnapshot()) != 0 {
		t.Fatalf("单桶不应触发持续攻击")
	}

	// 第 2 个 10s 桶：再 6 次拦截（总 12 次 >= 10 且跨 2 桶，触发）
	t1 := base.Add(10 * time.Second)
	for i := 0; i < 6; i++ {
		e.RecordAttack("hc1", "shop.xxxx.com", "1.2.3.4", "CN", "目录扫描")
	}
	e.Evaluate(t1)
	act := e.GetActiveSnapshot()
	if len(act) != 1 || act[0].EventType != model.LiveIncidentTypeSustainedAttack {
		t.Fatalf("应触发 sustained_attack，实际: %+v", act)
	}
	if len(*emitted) != 1 || (*emitted)[0].Action != "start" || !(*emitted)[0].NotifyEnabled {
		t.Fatalf("应发送 start 通知事件，实际: %+v", *emitted)
	}

	// 冷却 60 秒无新攻击 → 自动恢复
	tRecover := t1.Add(60 * time.Second)
	e.Evaluate(tRecover)
	if len(e.GetActiveSnapshot()) != 0 {
		t.Fatalf("冷却期满后应恢复并移出 active")
	}
	last := (*emitted)[len(*emitted)-1]
	if last.Action != "recover" || last.Incident.DurationSec != 60 || !last.NotifyEnabled {
		t.Fatalf("恢复事件不符合预期: %+v", last)
	}
}

func TestHighRiskAttackImmediateTrigger(t *testing.T) {
	e, emitted := newTestEngine()
	p := model.DefaultLiveIncidentPolicy()
	p.HighRiskMinHits = 3
	e.UpdatePolicy(p)

	base := time.Unix(1700001000, 0)
	for i := 0; i < 3; i++ {
		e.RecordAttack("hc2", "portal.xxxx.com", "5.6.7.8", "SG", "OWASP-932100 RCE命令注入")
	}
	e.Evaluate(base)

	act := e.GetActiveSnapshot()
	if len(act) != 1 || act[0].EventType != model.LiveIncidentTypeHighRiskAttack {
		t.Fatalf("应触发 high_risk_attack，实际: %+v", act)
	}
	if len(*emitted) == 0 || (*emitted)[0].Action != "start" {
		t.Fatalf("应推送 start 消息")
	}
}

func TestTrafficSpikeDualMetricAndHysteresisRecover(t *testing.T) {
	e, emitted := newTestEngine()
	p := model.DefaultLiveIncidentPolicy()
	p.EnableSustainedAttack = 0
	p.EnableHighRiskAttack = 0
	p.QPSMultiplier = 3.0
	p.QPSMinAbs = 20
	p.BWMultiplier = 3.0
	p.BWMinAbsMBps = 2.0
	p.RecoverMultiplier = 1.5
	p.RecoverHoldMin = 1 // 6 个 10s 桶
	e.UpdatePolicy(p)

	base := time.Unix(1700002000, 0)

	// 1. 积累 6 个基线桶：每 10s 50 req (5 QPS), 1MB (0.1 MB/s)
	for i := 0; i < minBaselineBuckets; i++ {
		ts := base.Add(time.Duration(i*10) * time.Second)
		for r := 0; r < 50; r++ {
			e.RecordTraffic("hc3", "api.xxxx.com", 200, 20000)
		}
		e.Evaluate(ts)
	}
	if len(e.GetActiveSnapshot()) != 0 {
		t.Fatalf("基线积累期不应误报突增")
	}

	// 2. 突增：10s 内 300 req (30 QPS >= 20 且 >= 3*5) + 30MB (3 MB/s >= 2 且 >= 3*0.1)
	spikeTime := base.Add(60 * time.Second)
	for r := 0; r < 300; r++ {
		e.RecordTraffic("hc3", "api.xxxx.com", 1024, 1024*100)
	}
	// 其中 30 次为拦截（10% 攻击占比，90% 正常占比）
	for a := 0; a < 30; a++ {
		e.RecordAttack("hc3", "api.xxxx.com", "9.9.9.9", "US", "CC")
	}
	e.Evaluate(spikeTime)

	act := e.GetActiveSnapshot()
	if len(act) != 1 || act[0].EventType != model.LiveIncidentTypeTrafficSpike {
		t.Fatalf("应触发 traffic_spike，实际: %+v", act)
	}
	if act[0].NormalPct != 90 || act[0].AttackPct != 10 {
		t.Fatalf("流量归因比例错误: normal=%d attack=%d", act[0].NormalPct, act[0].AttackPct)
	}

	// 3. 回落到基线，需要连续 6 个 10s 桶才恢复（前 5 桶仍保持 active）
	for i := 1; i <= 5; i++ {
		ts := spikeTime.Add(time.Duration(i*10) * time.Second)
		for r := 0; r < 40; r++ {
			e.RecordTraffic("hc3", "api.xxxx.com", 100, 1000)
		}
		e.Evaluate(ts)
		if len(e.GetActiveSnapshot()) != 1 {
			t.Fatalf("滞回恢复第 %d 桶不应提前恢复", i)
		}
	}

	// 第 6 桶满足 1 分钟连续平稳 → 恢复
	recoverTime := spikeTime.Add(60 * time.Second)
	for r := 0; r < 40; r++ {
		e.RecordTraffic("hc3", "api.xxxx.com", 100, 1000)
	}
	e.Evaluate(recoverTime)
	if len(e.GetActiveSnapshot()) != 0 {
		t.Fatalf("连续平稳满 1 分钟后应自动恢复")
	}
	last := (*emitted)[len(*emitted)-1]
	if last.Action != "recover" || last.Incident.DurationSec != 60 {
		t.Fatalf("恢复事件摘要不对: %+v", last)
	}
}

func TestDistributedAttackRollupAndMemoryCap(t *testing.T) {
	e, emitted := newTestEngine()
	p := model.DefaultLiveIncidentPolicy()
	p.HighRiskMinHits = 3
	p.AttackCooldownMin = 1
	p.EnableQPSSpike = 0
	p.EnableBWSpike = 0
	e.UpdatePolicy(p)

	base := time.Unix(1700003000, 0)
	e.nowFn = func() time.Time { return base }

	// 1. 同时来了 20 个不同 IP 攻击同一站点 → 必须合体为 1 张 distributed_attack 卡片
	for ipIdx := 1; ipIdx <= 20; ipIdx++ {
		ip := "10.0.0." + string(rune('0'+(ipIdx/10))) + string(rune('0'+(ipIdx%10)))
		for k := 0; k < 4; k++ {
			e.RecordAttack("hc_dist", "shop.xxxx.com", ip, "CN", "SQL注入")
		}
	}
	e.Evaluate(base)

	act := e.GetActiveSnapshot()
	if len(act) != 1 {
		t.Fatalf("20 个 IP 攻击同一站点应合并为 1 张分布式卡片，实际 %d 张: %+v", len(act), act)
	}
	if act[0].EventType != model.LiveIncidentTypeDistributedAttack {
		t.Fatalf("应升级为 distributed_attack，实际: %s", act[0].EventType)
	}
	// 通知只发 1 条 start，绝不刷 20 条
	startNotifyCount := 0
	for _, m := range *emitted {
		if m.Action == "start" && m.NotifyEnabled {
			startNotifyCount++
		}
	}
	if startNotifyCount != 1 {
		t.Fatalf("分布式攻击只应触发 1 次开始通知，实际 %d 次", startNotifyCount)
	}

	// 2. 极端肉鸡洪水：灌入 2500 个新 IP，验证 attackCur / attackHist 不会突破 maxAttackTrackKeys
	t2 := base.Add(10 * time.Second)
	for i := 0; i < 2500; i++ {
		ip := "198.51." + string(rune('0'+(i/100)%10)) + "." + string(rune('0'+(i%100)/10)) + string(rune('0'+i%10)) + "-" + string(rune('a'+(i%26)))
		e.RecordAttack("hc_dist", "shop.xxxx.com", ip, "US", "RCE")
	}
	if len(e.attackCur) > maxAttackTrackKeys {
		t.Fatalf("attackCur 超过内存上限: %d > %d", len(e.attackCur), maxAttackTrackKeys)
	}
	e.Evaluate(t2)
	if len(e.GetActiveSnapshot()) != 1 {
		t.Fatalf("肉鸡洪水下仍应只有 1 张分布式卡片，实际 %d", len(e.GetActiveSnapshot()))
	}

	// 3. 冷却 60 秒后恢复，仅推 1 条恢复汇总通知
	e.Evaluate(t2.Add(60 * time.Second))
	if len(e.GetActiveSnapshot()) != 0 {
		t.Fatalf("冷却后分布式攻击卡片应恢复")
	}
	last := (*emitted)[len(*emitted)-1]
	if last.Action != "recover" || !last.NotifyEnabled {
		t.Fatalf("应推送分布式攻击恢复汇总，实际: %+v", last)
	}
}
