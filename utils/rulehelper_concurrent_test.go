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
