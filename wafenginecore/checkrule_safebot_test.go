package wafenginecore

import (
	"SamWaf/cache"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"SamWaf/utils"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckRule_ExemptSafeBot_StrongBotAllowed_FakeAndWeakBlocked(t *testing.T) {
	geoDenyRule := model.Rules{
		RuleCode:      "geo001",
		RuleName:      "海外封禁",
		RuleStatus:    1,
		ExemptSafeBot: 1,
		RuleContent: `rule Rgeo001 "海外封禁" salience 10 {
	when
		MF.COUNTRY != "中国"
	then
		RF.Deny();
		Retract("Rgeo001");
}`,
	}

	rh := &utils.RuleHelper{}
	rh.InitRuleEngine()
	if _, err := rh.LoadRules([]model.Rules{geoDenyRule}); err != nil {
		t.Fatalf("LoadRules 失败: %v", err)
	}
	if !rh.UsesBotInfo() {
		t.Fatalf("开启 ExemptSafeBot 的规则库应标记 UsesBotInfo=true")
	}

	host := &wafenginmodel.HostSafe{
		Host: model.Hosts{Code: "h-geo", GUARD_STATUS: 1},
		Rule: rh,
	}
	waf := &WafEngine{}

	cases := []struct {
		name      string
		log       *innerbean.WebLog
		wantBlock bool
	}{
		{
			name:      "强验证安全蜘蛛豁免本条海外拦截",
			log:       &innerbean.WebLog{SRC_IP: "66.249.66.1", COUNTRY: "美国", IsBot: 1, RISK_LEVEL: 0, BotVerifyStrong: 1},
			wantBlock: false,
		},
		{
			name:      "伪造UA的海外黑客仍被拦截",
			log:       &innerbean.WebLog{SRC_IP: "45.133.1.99", COUNTRY: "美国", IsBot: 1, RISK_LEVEL: 1, BotVerifyStrong: 0},
			wantBlock: true,
		},
		{
			name:      "弱验证蜘蛛不予豁免仍被拦截",
			log:       &innerbean.WebLog{SRC_IP: "198.51.100.2", COUNTRY: "美国", IsBot: 1, RISK_LEVEL: 0, BotVerifyStrong: 0},
			wantBlock: true,
		},
		{
			name:      "普通海外访客照常拦截",
			log:       &innerbean.WebLog{SRC_IP: "104.28.12.8", COUNTRY: "美国", IsBot: 0, RISK_LEVEL: 0, BotVerifyStrong: 0},
			wantBlock: true,
		},
		{
			name:      "国内访客不命中规则放行",
			log:       &innerbean.WebLog{SRC_IP: "114.114.114.114", COUNTRY: "中国", IsBot: 0, RISK_LEVEL: 0, BotVerifyStrong: 0},
			wantBlock: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := waf.CheckRule(nil, tc.log, nil, host, nil)
			if res.IsBlock != tc.wantBlock {
				t.Fatalf("期望 IsBlock=%v，实际=%v (res=%+v)", tc.wantBlock, res.IsBlock, res)
			}
		})
	}
}

func TestCheckRule_ExemptSafeBotDisabled_BlocksStrongBot(t *testing.T) {
	// 用户未勾选安全蜘蛛保护（例如想定向拦爬虫抓导出接口）时，强验证蜘蛛应照常拦截
	blockBotRule := model.Rules{
		RuleCode:      "blk001",
		RuleName:      "禁止爬虫抓导出",
		RuleStatus:    1,
		ExemptSafeBot: 0,
		RuleContent: `rule Rblk001 "禁止爬虫抓导出" salience 10 {
	when
		MF.URL.Contains("/api/export") == true
	then
		RF.Deny();
		Retract("Rblk001");
}`,
	}
	rh := &utils.RuleHelper{}
	rh.InitRuleEngine()
	if _, err := rh.LoadRules([]model.Rules{blockBotRule}); err != nil {
		t.Fatalf("LoadRules 失败: %v", err)
	}
	if rh.UsesBotInfo() {
		t.Fatalf("普通未开启豁免且无 Bot 条件的规则库不应标记 UsesBotInfo=true")
	}

	host := &wafenginmodel.HostSafe{
		Host: model.Hosts{Code: "h-blk", GUARD_STATUS: 1},
		Rule: rh,
	}
	waf := &WafEngine{}
	res := waf.CheckRule(nil, &innerbean.WebLog{
		URL: "/api/export", IsBot: 1, RISK_LEVEL: 0, BotVerifyStrong: 1,
	}, nil, host, nil)
	if !res.IsBlock {
		t.Fatalf("未开启 ExemptSafeBot 时应拦截爬虫抓导出接口")
	}
}

func TestIdentifyBot_BeforeCheckRule_WorksUnderRuleChainMode1(t *testing.T) {
	oldCache := global.GCACHE_WAFCACHE
	oldChain := global.GCONFIG_RULE_CHAIN_MODE
	global.GCACHE_WAFCACHE = cache.InitWafCache()
	global.GCONFIG_RULE_CHAIN_MODE = 1
	defer func() {
		global.GCACHE_WAFCACHE = oldCache
		global.GCONFIG_RULE_CHAIN_MODE = oldChain
	}()

	// 手工规则里直接写 MF.IsSafeBot() == false（在旧实现 mode=1 下会因未识别而静默失效）
	manualGeoRule := model.Rules{
		RuleCode:      "man001",
		RuleName:      "海外封禁排除安全蜘蛛",
		RuleStatus:    1,
		ExemptSafeBot: 0,
		RuleContent: `rule Rman001 "海外封禁排除安全蜘蛛" salience 10 {
	when
		MF.COUNTRY != "中国" && MF.IsSafeBot() == false
	then
		RF.Deny();
		Retract("Rman001");
}`,
	}
	rh := &utils.RuleHelper{}
	rh.InitRuleEngine()
	if _, err := rh.LoadRules([]model.Rules{manualGeoRule}); err != nil {
		t.Fatalf("LoadRules 失败: %v", err)
	}
	if !rh.UsesBotInfo() {
		t.Fatalf("引用 MF.IsSafeBot() 的规则库应标记 UsesBotInfo=true")
	}

	host := &wafenginmodel.HostSafe{
		Host: model.Hosts{Code: "h-mode1", GUARD_STATUS: 1},
		Rule: rh,
	}
	waf := &WafEngine{}

	// 模拟官方 Bingbot（40.77.167.25 命中内置官方 CIDR，0ms 强验证）
	req := httptest.NewRequest(http.MethodGet, "http://xxxx.com/article/1", nil)
	logBing := &innerbean.WebLog{
		SRC_IP:     "40.77.167.25",
		COUNTRY:    "美国",
		USER_AGENT: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
	}

	// 前置只读识别（即使在 mode=1、DEFENSE_BOT=0 下也会在 CheckRule 前执行）
	waf.IdentifyBot(req, logBing)
	if !logBing.IsSafeBot() || !logBing.IsStrongSafeBot() {
		t.Fatalf("IdentifyBot 应提前识别官方 Bingbot: %+v", logBing)
	}

	res := waf.CheckRule(req, logBing, nil, host, nil)
	if res.IsBlock {
		t.Fatalf("mode=1 下 IdentifyBot 前置后，官方 Bingbot 应被 MF.IsSafeBot()==false 正确排除而非拦截")
	}

	// 再次调用 CheckBot 应直接复用识别结果而不阻断
	botRes := waf.CheckBot(req, logBing, nil, host, nil)
	if botRes.IsBlock {
		t.Fatalf("官方 Bingbot 经过 CheckBot 不应被拦截")
	}
}

func TestRuleGeoAndBotHelpers(t *testing.T) {
	if !utils.IsGeoRuleText(`rule R1 "desc" salience 10 { when MF.COUNTRY != "中国" then RF.Deny(); }`) {
		t.Fatalf("应识别地区规则")
	}
	if utils.IsGeoRuleText(`rule R2 "MF.COUNTRY != 中国" salience 10 { when MF.URL == "/a" then RF.Deny(); }`) {
		t.Fatalf("字符串字面量里的 COUNTRY 不应被误判为地区规则")
	}
	if !utils.UsesBotCondition(`rule R3 "desc" salience 10 { when MF.IsSafeBot() == false then RF.Deny(); }`) {
		t.Fatalf("应识别 IsSafeBot() 条件")
	}
	if utils.UsesBotCondition(`rule R4 "IsSafeBot" salience 10 { when MF.URL == "/a" then RF.Deny(); }`) {
		t.Fatalf("字符串字面量里的 IsSafeBot 不应误判")
	}
	if got := utils.ExtractRulePrimaryAction(`rule R5 "d" salience 10 { when MF.URL == "/a" then RF.AllowAll(); }`); got != utils.RuleActionAllow {
		t.Fatalf("期望动作 allow，实际 %s", got)
	}
}

// TestServeHTTP_RealSpiders_GeoBlockAndChainModes 走完整 WafEngine.ServeHTTP 代理链路，
// 用真实官方 Googlebot / Bingbot IP+UA 与伪造 UA 实打测试：
//   - rule_chain_mode = 0 / 1
//   - DEFENSE_BOT = 0 / 1
//   - 傻瓜开关 ExemptSafeBot=1 与手写 MF.IsSafeBot()==false
//   - 验证强验证真蜘蛛豁免海外封禁但仍受后续 SQLi 纵深防护约束
func TestServeHTTP_RealSpiders_GeoBlockAndChainModes(t *testing.T) {
	oldCache := global.GCACHE_WAFCACHE
	oldChain := global.GCONFIG_RULE_CHAIN_MODE
	oldSpiderDeny := global.GCONFIG_RECORD_SPIDER_DENY
	global.GCACHE_WAFCACHE = cache.InitWafCache()
	global.GCONFIG_RECORD_SPIDER_DENY = 0 // 仅测自定义海外规则，避免伪造爬虫在 CheckBot 先被拦混淆断言
	t.Cleanup(func() {
		global.GCACHE_WAFCACHE = oldCache
		global.GCONFIG_RULE_CHAIN_MODE = oldChain
		global.GCONFIG_RECORD_SPIDER_DENY = oldSpiderDeny
	})

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()

	// 用路径前缀模拟"海外拦截"条件（不依赖本机测试环境外置 GeoIP 库文件，确保离线 CI 100% 可复现），
	// 同时真实走过 WafEngine.ServeHTTP -> IdentifyBot(真实官方 CIDR 包) -> CheckRule -> CheckBot -> CheckSql -> 代理回源。
	ruleSwitch := model.Rules{
		RuleCode:      "e2esw01",
		RuleName:      "海外访问拦截(开关开启)",
		RuleStatus:    1,
		ExemptSafeBot: 1,
		RuleContent: `rule Re2esw01 "海外访问拦截(开关开启)" salience 10 {
	when
		MF.URL.Contains("/overseas") == true
	then
		RF.Deny();
		Retract("Re2esw01");
}`,
	}
	ruleManualIsSafeBot := model.Rules{
		RuleCode:      "e2eman01",
		RuleName:      "海外访问拦截(手写IsSafeBot)",
		RuleStatus:    1,
		ExemptSafeBot: 0,
		RuleContent: `rule Re2eman01 "海外访问拦截(手写IsSafeBot)" salience 10 {
	when
		MF.URL.Contains("/overseas") == true && MF.IsSafeBot() == false
	then
		RF.Deny();
		Retract("Re2eman01");
}`,
	}

	googleUA := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	bingUA := "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"
	chromeUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"

	matrix := []struct {
		name       string
		chainMode  int64
		defenseBot int
		rule       model.Rules
	}{
		{"mode0_botOn_switch", 0, 1, ruleSwitch},
		{"mode1_botOn_switch", 1, 1, ruleSwitch},
		{"mode1_botOff_switch", 1, 0, ruleSwitch},
		{"mode1_botOn_manualIsSafeBot", 1, 1, ruleManualIsSafeBot},
		{"mode1_botOff_manualIsSafeBot", 1, 0, ruleManualIsSafeBot},
	}

	for _, m := range matrix {
		t.Run(m.name, func(t *testing.T) {
			global.GCONFIG_RULE_CHAIN_MODE = m.chainMode
			global.GCACHE_WAFCACHE = cache.InitWafCache()

			rh := &utils.RuleHelper{}
			rh.InitRuleEngine()
			if _, err := rh.LoadRules([]model.Rules{m.rule}); err != nil {
				t.Fatalf("LoadRules failed: %v", err)
			}

			waf := newNotifyClassificationEngine(t, model.HostsDefense{
				DEFENSE_BOT:  m.defenseBot,
				DEFENSE_SQLI: 1,
			})
			waf.UpdateHost(notifyClassificationHostCode, func(h *wafenginmodel.HostSafe) {
				h.PathRules = nil
				h.TargetHost = origin.URL
				h.Rule = rh
			})

			send := func(ip, ua, path string) int {
				req := httptest.NewRequest(http.MethodGet, "http://notify.test"+path, nil)
				req.Host = "notify.test"
				req.RemoteAddr = ip + ":54321"
				req.Header.Set("User-Agent", ua)
				rec := httptest.NewRecorder()
				waf.ServeHTTP(rec, req)
				return rec.Code
			}

			// 0. 反向基准校验：普通海外访客必须真被拦截 403（防止规则本身没命中造成假绿）
			if code := send("104.28.12.8", chromeUA, "/overseas/article"); code != http.StatusForbidden {
				t.Fatalf("普通海外访客期望 403，实际 %d", code)
			}
			// 1. 真实官方 Googlebot（官方 CIDR 66.249.66.1 + 真实 UA）-> 放行 200
			if code := send("66.249.66.1", googleUA, "/overseas/article"); code != http.StatusOK {
				t.Fatalf("真实官方 Googlebot 期望 200，实际 %d", code)
			}
			// 2. 真实官方 Bingbot（官方 CIDR 40.77.167.25 + 真实 UA）-> 放行 200
			if code := send("40.77.167.25", bingUA, "/overseas/article"); code != http.StatusOK {
				t.Fatalf("真实官方 Bingbot 期望 200，实际 %d", code)
			}
			// 3. 伪造 Googlebot UA 的海外黑客 IP（45.133.1.99 不在官方段）-> 拦截 403
			if code := send("45.133.1.99", googleUA, "/overseas/article"); code != http.StatusForbidden {
				t.Fatalf("伪造 Googlebot UA 期望 403，实际 %d", code)
			}
			// 4. 纵深防护校验：即使是真实官方 Googlebot IP 带着 SQLi 注入载荷，豁免自定义规则后仍应被 SQLi 拦成 403
			if code := send("66.249.66.1", googleUA, "/overseas/article?id=1%20UNION%20SELECT%201,2,3--"); code != http.StatusForbidden {
				t.Fatalf("真实蜘蛛带 SQLi 攻击载荷仍应被 SQLi 防护拦截 403，实际 %d", code)
			}
		})
	}
}
