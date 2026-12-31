package utils

import (
	"SamWaf/innerbean"
	"SamWaf/model"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

// TestRuleHelper_MatchConcurrentMixedTraffic 验证 120 条规则在并发混合流量下零竞态、零漏拦、零误杀。
func TestRuleHelper_MatchConcurrentMixedTraffic(t *testing.T) {
	ua1 := "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"
	ua2 := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36"

	rules := make([]model.Rules, 0, 120)
	rules = append(rules, model.Rules{
		RuleCode:   "15590837bc2945ce8958abccdb3216fc",
		RuleName:   "UA rule 1",
		RuleStatus: 1,
		RuleContent: fmt.Sprintf(`rule R15590837bc2945ce8958abccdb3216fc "UA rule 1" salience 99 {
    when
        MF.USER_AGENT == "%s"
    then
        RF.Ban(180);
}`, ua1),
	})
	rules = append(rules, model.Rules{
		RuleCode:   "4621b0cf5d9d4955b8cf23b36ab7429a",
		RuleName:   "UA and URL rule 2",
		RuleStatus: 1,
		RuleContent: fmt.Sprintf(`rule R4621b0cf5d9d4955b8cf23b36ab7429a "UA and URL rule 2" salience 10 {
    when
        MF.USER_AGENT == "%s" && MF.URL.Contains("/industry/?") == true
    then
        RF.Ban(120);
}`, ua2),
	})
	for i := 0; i < 118; i++ {
		code := fmt.Sprintf("bulkrule%04d", i)
		rules = append(rules, model.Rules{
			RuleCode:   code,
			RuleName:   fmt.Sprintf("Bulk rule %d", i),
			RuleStatus: 1,
			RuleContent: fmt.Sprintf(`rule R%s "Bulk rule %d" salience 10 {
    when
        MF.USER_AGENT == "Crawler/%d.0" && MF.URL.Contains("/item-%d") == true
    then
        RF.Ban(60);
}`, code, i, i, i),
		})
	}

	rh := &RuleHelper{}
	rh.InitRuleEngine()
	if _, err := rh.LoadRules(rules); err != nil {
		t.Fatalf("LoadRules failed: %v", err)
	}

	const workers = 20
	const iterations = 60

	var atk1Miss, atk2Miss, normalFP, matchErrs int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				switch (id + i) % 10 {
				case 0:
					m, err := rh.Match("MF", &innerbean.WebLog{
						URL:        "/service.html?orderway=desc",
						USER_AGENT: ua1,
					})
					if err != nil {
						atomic.AddInt64(&matchErrs, 1)
						continue
					}
					if len(m) != 1 || m[0].RuleName != "R15590837bc2945ce8958abccdb3216fc" || m[0].Salience != 99 {
						atomic.AddInt64(&atk1Miss, 1)
					}
				case 1:
					m, err := rh.Match("MF", &innerbean.WebLog{
						URL:        "/industry/?brand=198&orderway=desc",
						USER_AGENT: ua2,
					})
					if err != nil {
						atomic.AddInt64(&matchErrs, 1)
						continue
					}
					if len(m) != 1 || m[0].RuleName != "R4621b0cf5d9d4955b8cf23b36ab7429a" || m[0].Salience != 10 {
						atomic.AddInt64(&atk2Miss, 1)
					}
				default:
					m, err := rh.Match("MF", &innerbean.WebLog{
						URL:        "/index.html",
						USER_AGENT: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NormalClient/1.0",
					})
					if err != nil {
						atomic.AddInt64(&matchErrs, 1)
						continue
					}
					if len(m) != 0 {
						atomic.AddInt64(&normalFP, 1)
					}
				}
			}
		}(w)
	}
	wg.Wait()

	if matchErrs != 0 || atk1Miss != 0 || atk2Miss != 0 || normalFP != 0 {
		t.Fatalf("concurrent match inconsistency: err=%d atk1Miss=%d atk2Miss=%d normalFP=%d",
			matchErrs, atk1Miss, atk2Miss, normalFP)
	}
}

// TestRuleHelper_EmptyFastPathAndReload 验证空规则快路径与重复加载不会残留旧规则。
func TestRuleHelper_EmptyFastPathAndReload(t *testing.T) {
	rh := &RuleHelper{}
	rh.InitRuleEngine()

	// 空规则集
	if _, err := rh.LoadRules(nil); err != nil {
		t.Fatalf("LoadRules(nil) failed: %v", err)
	}
	if rh.KnowledgeBase == nil {
		t.Fatalf("expected non-nil KnowledgeBase for empty ruleset")
	}
	matches, err := rh.Match("MF", &innerbean.WebLog{URL: "/a", USER_AGENT: "test"})
	if err != nil || len(matches) != 0 {
		t.Fatalf("expected empty match on empty ruleset, got len=%d err=%v", len(matches), err)
	}

	// 加载规则 A
	ruleA := model.Rules{
		RuleCode:    "aaa001",
		RuleName:    "rule A",
		RuleStatus:  1,
		RuleContent: `rule Raaa001 "rule A" salience 10 { when MF.URL == "/a" then RF.Deny(); }`,
	}
	if _, err := rh.LoadRules([]model.Rules{ruleA}); err != nil {
		t.Fatalf("LoadRules(A) failed: %v", err)
	}
	matches, err = rh.Match("MF", &innerbean.WebLog{URL: "/a"})
	if err != nil || len(matches) != 1 || matches[0].RuleName != "Raaa001" {
		t.Fatalf("expected rule A match, got %v err=%v", matches, err)
	}

	// 重载为规则 B，确认规则 A 不再残留
	ruleB := model.Rules{
		RuleCode:    "bbb002",
		RuleName:    "rule B",
		RuleStatus:  1,
		RuleContent: `rule Rbbb002 "rule B" salience 20 { when MF.URL == "/b" then RF.Ban(30); }`,
	}
	if _, err := rh.LoadRules([]model.Rules{ruleB}); err != nil {
		t.Fatalf("LoadRules(B) failed: %v", err)
	}
	if m, err := rh.Match("MF", &innerbean.WebLog{URL: "/a"}); err != nil || len(m) != 0 {
		t.Fatalf("expected rule A removed after reload, got %v err=%v", m, err)
	}
	if m, err := rh.Match("MF", &innerbean.WebLog{URL: "/b"}); err != nil || len(m) != 1 || m[0].RuleName != "Rbbb002" {
		t.Fatalf("expected rule B match after reload, got %v err=%v", m, err)
	}
}

// TestRuleHelper_LoadRulesIsolatesDuplicateAndBrokenRules 验证同站点内存在撞名规则或语法损坏规则时，
// 仅跳过异常条目，绝不污染主 WorkingMemory 导致整站其余正常规则失效。
func TestRuleHelper_LoadRulesIsolatesDuplicateAndBrokenRules(t *testing.T) {
	rules := []model.Rules{
		{
			RuleCode:    "c85a4f23-992a-4f6b-8f29-a01f9d7b35f0",
			RuleName:    "orig-rule",
			RuleStatus:  1,
			RuleContent: `rule Rc85a4f23992a4f6b8f29a01f9d7b35f0 "orig-rule" salience 10 { when MF.USER_AGENT == "BadBot/1" && MF.URL.Contains("/service.html?") == true then RF.Ban(120); }`,
		},
		{
			// 复现用户现场：相同 GRL 标识、不同条件的撞名规则
			RuleCode:    "c85a4f23992a4f6b8f29a01f9d7b35f0",
			RuleName:    "dup-rule",
			RuleStatus:  1,
			RuleContent: `rule Rc85a4f23992a4f6b8f29a01f9d7b35f0 "dup-rule" salience 10 { when MF.USER_AGENT == "BadBot/1" && MF.URL.Contains("/industry.html?") == true then RF.Ban(180); }`,
		},
		{
			// 语法损坏规则：不得污染主 WorkingMemory
			RuleCode:    "broken001",
			RuleName:    "broken-rule",
			RuleStatus:  1,
			RuleContent: `rule Rbroken001 "broken" salience 10 { when MF.USER_AGENT == "BadBot/2" &&& then RF.Deny(); }`,
		},
		{
			RuleCode:    "fcfe9300-01c1-47a8-abc1-4cc9a2cc4202",
			RuleName:    "other-valid-rule",
			RuleStatus:  1,
			RuleContent: `rule Rfcfe930001c147a8abc14cc9a2cc4202 "other-valid-rule" salience 10 { when MF.USER_AGENT == "TargetBot/150" && MF.URL.Contains("/service.html?") == true then RF.Ban(60); }`,
		},
	}

	rh := &RuleHelper{}
	rh.InitRuleEngine()
	if _, err := rh.LoadRules(rules); err != nil {
		t.Fatalf("LoadRules should succeed by skipping bad/duplicate rules, got err: %v", err)
	}
	if rh.KnowledgeBase == nil {
		t.Fatal("KnowledgeBase must not be nil when valid rules exist")
	}

	// 同站其他正常规则必须照常命中
	m1, err := rh.Match("MF", &innerbean.WebLog{
		URL:        "/service.html?brand=875",
		USER_AGENT: "TargetBot/150",
	})
	if err != nil || len(m1) != 1 || m1[0].RuleName != "Rfcfe930001c147a8abc14cc9a2cc4202" {
		t.Fatalf("expected valid rule to match despite sibling duplicate/broken rules, got %+v err=%v", m1, err)
	}

	// 先加载的原始规则仍有效
	m2, err := rh.Match("MF", &innerbean.WebLog{
		URL:        "/service.html?a=1",
		USER_AGENT: "BadBot/1",
	})
	if err != nil || len(m2) != 1 || m2[0].RuleName != "Rc85a4f23992a4f6b8f29a01f9d7b35f0" {
		t.Fatalf("expected original rule to remain active, got %+v err=%v", m2, err)
	}
}
