package wafqueue

import (
	"SamWaf/innerbean"
	"testing"
)

func makeBurstEvents(n int, ip, rule string, unixSec int64) []*innerbean.WebLog {
	out := make([]*innerbean.WebLog, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, mkEvent("u", ip, rule, unixSec*1000))
	}
	return out
}

// 方案A：2分钟短毛刺不触发，连续3分钟高频同类攻击触发并算出合理推荐值与省量比。
func TestLogFoldAdvisor_SchemeA_DebounceAndTiers(t *testing.T) {
	defer resetFold(0)()
	adv := newLogFoldAdvisor()
	adv.sqliteSizeFn = func() int64 { return 100 } // 小库，纯靠速率触发

	baseMin := int64(28333330) // 整分钟编号

	// 第1、2分钟：每分钟 1200 条（20 RPS）同源重复攻击 -> 封存2个热分钟，不应触发
	adv.observeBatch(makeBurstEvents(1200, "216.73.1.1", "目录穿越", baseMin*60), 0, baseMin*60)
	adv.observeBatch(makeBurstEvents(1200, "216.73.1.1", "目录穿越", (baseMin+1)*60), 0, (baseMin+1)*60)
	res2 := adv.observeBatch(nil, 0, (baseMin+2)*60) // 封存第2分钟
	if res2.ShouldRecommend {
		t.Fatalf("仅2分钟热窗口不应触发推荐: %+v", res2)
	}

	// 第3分钟同样 1200 条 -> 封存第3分钟后，连续3分钟达标 -> 触发推荐！
	// peakPerMin=1200 > 500 -> burst 档推荐 K=5，省量 (1200-5)/1200 = 99%
	adv.observeBatch(makeBurstEvents(1200, "216.73.1.1", "目录穿越", (baseMin+2)*60), 0, (baseMin+2)*60)
	res3 := adv.observeBatch(nil, 0, (baseMin+3)*60)
	if !res3.ShouldRecommend {
		t.Fatalf("连续3分钟高频重复攻击应触发推荐: %+v", res3)
	}
	if res3.RecommendedK != 5 || res3.Level != "burst" {
		t.Fatalf("peak=1200 应命中 burst/K=5, got level=%s K=%d", res3.Level, res3.RecommendedK)
	}
	if res3.EstimatedSavingPct < 95 {
		t.Fatalf("预计省量应 >= 95%%, got %d%%", res3.EstimatedSavingPct)
	}
}

// 方案A：中度扫描（单源 60/min + SQLite > 512MB）触发 medium 档推荐 K=20。
func TestLogFoldAdvisor_SchemeA_MediumTier(t *testing.T) {
	defer resetFold(0)()
	adv := newLogFoldAdvisor()
	adv.sqliteSizeFn = func() int64 { return 600 } // 600MB SQLite

	baseMin := int64(28333400)
	for m := int64(0); m < 3; m++ {
		adv.observeBatch(makeBurstEvents(60, "1.2.3.4", "SQLi", (baseMin+m)*60), 0, (baseMin+m)*60)
	}
	res := adv.observeBatch(nil, 0, (baseMin+3)*60)
	if !res.ShouldRecommend || res.RecommendedK != 20 || res.Level != "medium" {
		t.Fatalf("应命中 medium/K=20, got %+v", res)
	}
	// (60-20)/60 = 66%
	if res.EstimatedSavingPct < 60 || res.EstimatedSavingPct > 70 {
		t.Fatalf("预计省量应在 66%% 左右, got %d%%", res.EstimatedSavingPct)
	}
}

// 方案B：自动保护(-1) 平时全量 -> 3分钟洪峰自动激活 -> 升档收紧 -> 10分钟冷却恢复全量。
func TestLogFoldAdvisor_SchemeB_AutoProtectLifecycle(t *testing.T) {
	defer resetFold(-1)()
	adv := newLogFoldAdvisor()
	adv.sqliteSizeFn = func() int64 { return 600 }
	filter := newLogFoldFilter(1000)

	baseMin := int64(28333500)

	// 1) 平时无压力：不激活，filter 全量放行
	adv.observeBatch(makeBurstEvents(5, "1.1.1.1", "XSS", baseMin*60), 0, baseMin*60)
	if adv.autoLimit() != 0 {
		t.Fatalf("平时自动保护不应激活, got limit=%d", adv.autoLimit())
	}
	if kept := filter.filterForStoreWithAuto(makeBurstEvents(25, "1.1.1.1", "XSS", baseMin*60), adv.autoLimit()); len(kept) != 25 {
		t.Fatalf("平时应全量放行 25 条, got %d", len(kept))
	}

	// 2) 连续3分钟中度攻击(60/min, 600MB库) -> 自动激活 K=20
	for m := int64(1); m <= 3; m++ {
		adv.observeBatch(makeBurstEvents(60, "2.2.2.2", "SQLi", (baseMin+m)*60), 0, (baseMin+m)*60)
	}
	resActive := adv.observeBatch(nil, 0, (baseMin+4)*60)
	if !resActive.AutoActive || resActive.AutoActiveLimit != 20 || adv.autoLimit() != 20 {
		t.Fatalf("应进入自动保护 K=20, got %+v", resActive)
	}
	if resActive.ShouldRecommend {
		t.Fatalf("已开启自动保护(-1)时不应再弹方案A推荐: %+v", resActive)
	}
	// 验证 filter 实际按 K=20 截断
	kept := filter.filterForStoreWithAuto(makeBurstEvents(50, "2.2.2.2", "SQLi", (baseMin+4)*60), adv.autoLimit())
	if len(kept) != 20 {
		t.Fatalf("自动保护 K=20 下应只保留 20 条, got %d", len(kept))
	}
	adv.addAutoFolded(30)

	// 3) 压力升级到 burst（600/min）-> 自动收紧到 K=5
	adv.observeBatch(makeBurstEvents(600, "2.2.2.2", "SQLi", (baseMin+4)*60), 0, (baseMin+4)*60)
	resTight := adv.observeBatch(nil, 0, (baseMin+5)*60)
	if !resTight.AutoActive || resTight.AutoActiveLimit != 5 {
		t.Fatalf("压力升级应自动收紧到 K=5, got %+v", resTight)
	}

	// 4) 攻击平息：经过 5 分钟仍处于冷却保护期（未满10分钟），经过 10 分钟后自动恢复全量
	resCool5 := adv.observeBatch(nil, 0, (baseMin+10)*60)
	if !resCool5.AutoActive {
		t.Fatalf("仅平息5分钟不应提前退出自动保护: %+v", resCool5)
	}
	resCool10 := adv.observeBatch(nil, 0, (baseMin+15)*60)
	if resCool10.AutoActive || resCool10.AutoActiveLimit != 0 || adv.autoLimit() != 0 {
		t.Fatalf("平息满10分钟应自动退出保护恢复全量, got %+v", resCool10)
	}
}
