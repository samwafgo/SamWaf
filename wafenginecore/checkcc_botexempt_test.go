package wafenginecore

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"SamWaf/cache"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"SamWaf/wafenginecore/ccrule"
)

func exemptRule(action string, botExempt int) *ccrule.CompiledRule {
	return &ccrule.CompiledRule{
		Rule: &model.AntiCCRule{RuleName: "t", Action: action, BotExempt: botExempt},
	}
}

func TestCCBotExempt(t *testing.T) {
	strongBot := &innerbean.WebLog{IsBot: 1, RISK_LEVEL: 0, BotVerifyStrong: 1}
	weakBot := &innerbean.WebLog{IsBot: 1, RISK_LEVEL: 0, BotVerifyStrong: 0}
	fakeBot := &innerbean.WebLog{IsBot: 1, RISK_LEVEL: 1, BotVerifyStrong: 0}
	human := &innerbean.WebLog{IsBot: 0, RISK_LEVEL: 0}

	cases := []struct {
		name string
		rule *ccrule.CompiledRule
		log  *innerbean.WebLog
		want bool
	}{
		{"开了豁免+完整验证的爬虫 → 豁免", exemptRule(model.CCActionBan, 1), strongBot, true},
		{"仅反向匹配、正向确认不了 → 不豁免（把握程度不够）", exemptRule(model.CCActionBan, 1), weakBot, false},
		{"伪装爬虫 → 不豁免", exemptRule(model.CCActionBan, 1), fakeBot, false},
		{"普通访客 → 不豁免", exemptRule(model.CCActionBan, 1), human, false},
		{"没开豁免 → 不豁免", exemptRule(model.CCActionBan, 0), strongBot, false},
		{"观察动作 → 不豁免（否则看不到爬虫真实流量）", exemptRule(model.CCActionObserve, 1), strongBot, false},
		{"人机验证动作 → 同样豁免", exemptRule(model.CCActionCaptcha, 1), strongBot, true},
	}
	for _, c := range cases {
		if got := ccBotExempt(c.rule, c.log); got != c.want {
			t.Errorf("%s: 期望 %v，实际 %v", c.name, c.want, got)
		}
	}
}

// TestServeHTTP_CCBotExempt_WorksWhenDefenseBotDisabled 验证站点关闭 DEFENSE_BOT 时，
// 只要 CC 多规则开启了「已验证爬虫豁免」，IdentifyBot 仍会按需只读识别，真蜘蛛免计 CC，伪造 UA 与普通访客照常被 CC 拦。
func TestServeHTTP_CCBotExempt_WorksWhenDefenseBotDisabled(t *testing.T) {
	oldCache := global.GCACHE_WAFCACHE
	oldSpiderDeny := global.GCONFIG_RECORD_SPIDER_DENY
	global.GCACHE_WAFCACHE = cache.InitWafCache()
	global.GCONFIG_RECORD_SPIDER_DENY = 0
	t.Cleanup(func() {
		global.GCACHE_WAFCACHE = oldCache
		global.GCONFIG_RECORD_SPIDER_DENY = oldSpiderDeny
	})

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	compiled, err := ccrule.Compile(&model.AntiCCRule{
		RuleCode:   "cc-bot-exempt-1",
		RuleName:   "高频限流(豁免真蜘蛛)",
		IsEnable:   1,
		MatchMode:  model.CCMatchModeAll,
		CountPhase: model.CCCountPhaseRequest,
		CountScope: model.CCCountScopeAll,
		StatDim:    model.CCStatDimIP,
		Algo:       model.CCAlgoWindow,
		WindowSec:  60,
		Threshold:  1,
		Action:     model.CCActionDeny,
		BotExempt:  1,
	})
	if err != nil {
		t.Fatalf("Compile CC rule failed: %v", err)
	}

	waf := newNotifyClassificationEngine(t, model.HostsDefense{
		DEFENSE_BOT: 0, // 刻意关闭站点爬虫防护
	})
	waf.UpdateHost(notifyClassificationHostCode, func(h *wafenginmodel.HostSafe) {
		h.PathRules = nil
		h.Rule = nil
		h.TargetHost = origin.URL
		h.CCRules = []*ccrule.CompiledRule{compiled}
	})

	send := func(ip, ua string) int {
		req := httptest.NewRequest(http.MethodGet, "http://notify.test/page", nil)
		req.Host = "notify.test"
		req.RemoteAddr = ip + ":54321"
		req.Header.Set("User-Agent", ua)
		rec := httptest.NewRecorder()
		waf.ServeHTTP(rec, req)
		return rec.Code
	}

	googleUA := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	chromeUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"

	// 1. 真实官方 Googlebot 连发 3 次（超过阈值 1），均被豁免 -> 全 200
	for i := 1; i <= 3; i++ {
		if code := send("66.249.66.1", googleUA); code != http.StatusOK {
			t.Fatalf("DEFENSE_BOT=0 时真实 Googlebot 第 %d 次请求期望 200，实际 %d", i, code)
		}
	}

	// 2. 普通访客第 1 次放行，第 2 次超阈值 -> 403
	if code := send("104.28.12.8", chromeUA); code != http.StatusOK {
		t.Fatalf("普通访客第 1 次期望 200，实际 %d", code)
	}
	if code := send("104.28.12.8", chromeUA); code != http.StatusForbidden {
		t.Fatalf("普通访客第 2 次超 CC 阈值期望 403，实际 %d", code)
	}

	// 3. 伪造 Googlebot UA 的非官方 IP 第 2 次超阈值 -> 403（绝不豁免）
	if code := send("45.133.1.99", googleUA); code != http.StatusOK {
		t.Fatalf("伪造 Googlebot 第 1 次期望 200，实际 %d", code)
	}
	if code := send("45.133.1.99", googleUA); code != http.StatusForbidden {
		t.Fatalf("伪造 Googlebot 第 2 次超 CC 阈值期望 403，实际 %d", code)
	}
}
