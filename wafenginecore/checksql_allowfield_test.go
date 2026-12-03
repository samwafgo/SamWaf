package wafenginecore

import (
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"SamWaf/utils"
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func buildRuleHelperForTest(t *testing.T, grl string) *utils.RuleHelper {
	t.Helper()
	rh := &utils.RuleHelper{}
	rh.InitRuleEngine()
	if err := rh.CheckRuleAvailable(grl); err != nil {
		t.Fatalf("CheckRuleAvailable failed: %v", err)
	}
	if err := rh.LoadRuleString(grl); err != nil {
		t.Fatalf("LoadRuleString failed: %v", err)
	}
	return rh
}

// TestIssue394_QuerySplitAndAllowField_BenignCases 覆盖 F1~F7 正常放行与误报收敛场景。
func TestIssue394_QuerySplitAndAllowField_BenignCases(t *testing.T) {
	oldChain := global.GCONFIG_RULE_CHAIN_MODE
	oldBodyMode := global.GCONFIG_BODY_DETECT_MODE
	oldDesensitize := global.GCONFIG_RECORD_LOG_DESENSITIZE
	global.GCONFIG_RULE_CHAIN_MODE = 1
	global.GCONFIG_BODY_DETECT_MODE = "block"
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 0
	t.Cleanup(func() {
		global.GCONFIG_RULE_CHAIN_MODE = oldChain
		global.GCONFIG_BODY_DETECT_MODE = oldBodyMode
		global.GCONFIG_RECORD_LOG_DESENSITIZE = oldDesensitize
	})

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	newEngine := func(ruleGRL string) *WafEngine {
		waf := newNotifyClassificationEngine(t, model.HostsDefense{
			DEFENSE_SQLI:          1,
			DEFENSE_XSS:           1,
			DEFENSE_RCE:           1,
			DEFENSE_DIR_TRAVERSAL: 1,
		})
		waf.UpdateHost(notifyClassificationHostCode, func(h *wafenginmodel.HostSafe) {
			h.PathRules = nil
			h.TargetHost = origin.URL
			if ruleGRL != "" {
				h.Rule = buildRuleHelperForTest(t, ruleGRL)
			}
		})
		return waf
	}

	loginRule := `rule RLoginPass "登录密码字段跳过SQLi" salience 10 {
	when
		MF.URL.Contains("/api/Login") == true
	then
		RF.AllowField("SQLI", "pass", "old_pass");
		Retract("RLoginPass");
}`

	cases := []struct {
		name   string
		rule   string
		method string
		path   string
		ct     string
		body   string
	}{
		{
			name:   "F1_Issue394_Exact",
			rule:   "",
			method: http.MethodGet,
			path:   "/api/Login/GetJwtStr?name=zjsecpc&pass=Wot%26mjs37%40%97&code=6686&guid=b1261103-6123-42f4-93a7-839976098de5",
		},
		{
			name:   "F2_AmpCaretAt_NoRule",
			rule:   "",
			method: http.MethodGet,
			path:   "/api/Login?name=u&pass=Wot%26%5Emjs37%401",
		},
		{
			name:   "F3_AllowField_GET_HighEntropyPassword",
			rule:   loginRule,
			method: http.MethodGet,
			path:   "/api/Login/GetJwtStr?name=admin&pass=Pass!%40%23%26%5E123",
		},
		{
			name:   "F4_AllowField_POST_Form",
			rule:   loginRule,
			method: http.MethodPost,
			path:   "/api/Login",
			ct:     "application/x-www-form-urlencoded",
			body:   "name=admin&pass=123456%26%5E!%40",
		},
		{
			name:   "F5_AllowField_POST_JSON",
			rule:   loginRule,
			method: http.MethodPost,
			path:   "/api/Login",
			ct:     "application/json",
			body:   `{"name":"admin","pass":"a/*b&^c"}`,
		},
		{
			name:   "F6_AllowField_CaseInsensitive",
			rule:   loginRule,
			method: http.MethodGet,
			path:   "/api/Login?name=admin&PASS=Pass!%40%23%26%5E123",
		},
		{
			name:   "F7_AllowField_MultiFields",
			rule:   loginRule,
			method: http.MethodPost,
			path:   "/api/Login",
			ct:     "application/json",
			body:   `{"name":"admin","pass":"Pass!@#&^123","old_pass":"a/*b&^c"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := newNotifyClassificationQueues(t)
			global.GCONFIG_RULE_CHAIN_MODE = 1
			waf := newEngine(tc.rule)
			req := httptest.NewRequest(tc.method, "http://notify.test"+tc.path, strings.NewReader(tc.body))
			req.RequestURI = tc.path
			req.RemoteAddr = notifyClassificationIP + ":12345"
			if tc.ct != "" {
				req.Header.Set("Content-Type", tc.ct)
			}
			w := httptest.NewRecorder()
			waf.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("%s 期望 200 放行，实际 status=%d body=%q", tc.name, w.Code, w.Body.String())
			}
			q.noMessage(t)
		})
	}
}

// TestIssue394_QuerySplitAndAllowField_SecurityGuardrails 覆盖 S1~S8、S11~S12 防绕过护栏与队列清理。
func TestIssue394_QuerySplitAndAllowField_SecurityGuardrails(t *testing.T) {
	oldChain := global.GCONFIG_RULE_CHAIN_MODE
	oldBodyMode := global.GCONFIG_BODY_DETECT_MODE
	global.GCONFIG_BODY_DETECT_MODE = "block"
	t.Cleanup(func() {
		global.GCONFIG_RULE_CHAIN_MODE = oldChain
		global.GCONFIG_BODY_DETECT_MODE = oldBodyMode
	})

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	loginRule := `rule RLoginPass "登录密码字段跳过SQLi" salience 10 {
	when
		MF.URL.Contains("/api/Login") == true
	then
		RF.AllowField("SQLI", "pass");
		Retract("RLoginPass");
}`

	globalDenyRule := `rule RGlobalDeny "全局高优先级拦截" salience 90 {
	when
		MF.URL.Contains("/api/Login") == true
	then
		RF.Deny();
		Retract("RGlobalDeny");
}`

	cases := []struct {
		name       string
		chainMode  int64
		siteRule   string
		globalRule string
		method     string
		path       string
		headers    [][2]string
		body       string
	}{
		{
			name:      "S1_OtherParamSQLiStillBlocked",
			chainMode: 1,
			siteRule:  loginRule,
			method:    http.MethodGet,
			path:      "/api/Login?name=admin%27%20OR%20%271%27%3D%271&pass=Pass!%40%23%26%5E123",
		},
		{
			name:      "S2a_AllowedFieldXSSStillBlocked",
			chainMode: 1,
			siteRule:  loginRule,
			method:    http.MethodGet,
			path:      "/api/Login?pass=%3Cscript%3Ealert(1)%3C/script%3E",
		},
		{
			name:      "S2b_AllowedFieldRCEStillBlocked",
			chainMode: 1,
			siteRule:  loginRule,
			method:    http.MethodGet,
			path:      "/api/Login?pass=%3Bwhoami",
		},
		{
			name:      "S3_HPP_SecondValueSQLiBlocked",
			chainMode: 1,
			siteRule:  loginRule,
			method:    http.MethodGet,
			path:      "/api/Login?id=1&id=1%27%20UNION%20SELECT%201,2--",
		},
		{
			name:      "S4_BareQuerySQLiWithoutKeyBlocked",
			chainMode: 1,
			siteRule:  loginRule,
			method:    http.MethodGet,
			path:      "/api/search?%27%20OR%20%271%27%3D%271",
		},
		{
			name:      "S5_KeyNameSQLiBlocked",
			chainMode: 1,
			siteRule:  loginRule,
			method:    http.MethodGet,
			path:      "/api/Login?1%27%20UNION%20SELECT%201--=1",
		},
		{
			name:      "S6_DoubleEncodedSQLiBlocked",
			chainMode: 1,
			siteRule:  loginRule,
			method:    http.MethodGet,
			path:      "/api/Login?name=admin%2527%2520OR%2520%25271%2527%253D%25271",
		},
		{
			name:      "S7_MalformedPercentDeniesAllowField",
			chainMode: 1,
			siteRule:  loginRule,
			method:    http.MethodGet,
			path:      "/api/Login?pass=1%27%20UNION%20SELECT%201--&pad=%",
		},
		{
			name:      "S8_MultiContentTypeDeniesAllowField",
			chainMode: 1,
			siteRule:  loginRule,
			method:    http.MethodPost,
			path:      "/api/Login",
			headers: [][2]string{
				{"Content-Type", "image/jpeg"},
				{"Content-Type", "application/x-www-form-urlencoded"},
			},
			body: "pass=1' UNION SELECT username,password FROM users--",
		},
		{
			name:      "S11_DefaultChainModeDoesNotBypassSQLi",
			chainMode: 0,
			siteRule:  loginRule,
			method:    http.MethodGet,
			path:      "/api/Login?pass=Pass!%40%23%26%5E123",
		},
		{
			name:       "S12_CrossScopeHigherSalienceDenyWins",
			chainMode:  1,
			siteRule:   loginRule,
			globalRule: globalDenyRule,
			method:     http.MethodGet,
			path:       "/api/Login?pass=Pass!%40%23%26%5E123",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := newNotifyClassificationQueues(t)
			q.expected = 1
			global.GCONFIG_RULE_CHAIN_MODE = tc.chainMode
			waf := newNotifyClassificationEngine(t, model.HostsDefense{
				DEFENSE_SQLI:          1,
				DEFENSE_XSS:           1,
				DEFENSE_RCE:           1,
				DEFENSE_DIR_TRAVERSAL: 1,
			})
			waf.UpdateHost(notifyClassificationHostCode, func(h *wafenginmodel.HostSafe) {
				h.PathRules = nil
				h.TargetHost = origin.URL
				if tc.siteRule != "" {
					h.Rule = buildRuleHelperForTest(t, tc.siteRule)
				}
			})
			if tc.globalRule != "" {
				waf.UpdateHost(global.GWAF_GLOBAL_HOST_CODE, func(h *wafenginmodel.HostSafe) {
					h.Host.GUARD_STATUS = 1
					h.Rule = buildRuleHelperForTest(t, tc.globalRule)
				})
			}

			req := httptest.NewRequest(tc.method, "http://notify.test"+tc.path, bytes.NewBufferString(tc.body))
			req.RequestURI = tc.path
			req.RemoteAddr = notifyClassificationIP + ":12345"
			for _, kv := range tc.headers {
				req.Header.Add(kv[0], kv[1])
			}
			w := httptest.NewRecorder()
			waf.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("%s 期望 403 拦截，实际 status=%d", tc.name, w.Code)
			}
		})
	}

	t.Run("QueueTruncateClearsRuleSkipFields", func(t *testing.T) {
		wl := &innerbean.WebLog{
			RuleSkipFields: map[string]map[string]struct{}{
				"SQLI": {"pass": {}},
			},
		}
		truncateWebLogBodyForQueue(wl)
		if wl.RuleSkipFields != nil {
			t.Fatalf("truncateWebLogBodyForQueue 必须清空 RuleSkipFields")
		}
	})

	t.Run("AllowFieldWorksForRCEAndDirOnScopedFieldOnly", func(t *testing.T) {
		waf, hostSafe, globalHost := newTestWafForSQL()
		// 合法 URL 编码的分号参数：仅跳过豁免字段 safe
		req, _ := http.NewRequest(http.MethodGet, "http://xxxx.com/api/test?safe=%3Bwhoami&other=ok", nil)
		wl := &innerbean.WebLog{
			URL:      "/api/test?safe=%3Bwhoami&other=ok",
			RawQuery: "safe=;whoami&other=ok",
			RuleSkipFields: map[string]map[string]struct{}{
				"RCE": {"safe": {}},
			},
		}
		if res := waf.CheckRce(req, wl, url.Values{}, hostSafe, globalHost); res.IsBlock {
			t.Fatalf("已豁免 RCE 字段 safe 不应被拦截")
		}
		// 裸分号导致 query 歧义：Fail-Closed 拒绝豁免并拦截
		reqRawSemi, _ := http.NewRequest(http.MethodGet, "http://xxxx.com/api/test?safe=;whoami&other=ok", nil)
		wlRawSemi := &innerbean.WebLog{
			URL:      "/api/test?safe=;whoami&other=ok",
			RawQuery: "safe=;whoami&other=ok",
			RuleSkipFields: map[string]map[string]struct{}{
				"RCE": {"safe": {}},
			},
		}
		if res := waf.CheckRce(reqRawSemi, wlRawSemi, url.Values{}, hostSafe, globalHost); !res.IsBlock {
			t.Fatalf("含裸分号的畸形 query 必须 Fail-Closed 拒绝 AllowField 豁免")
		}
		// 未豁免字段 other 必须拦截
		req2, _ := http.NewRequest(http.MethodGet, "http://xxxx.com/api/test?safe=ok&other=%3Bwhoami", nil)
		wl2 := &innerbean.WebLog{
			URL:      "/api/test?safe=ok&other=%3Bwhoami",
			RawQuery: "safe=ok&other=;whoami",
			RuleSkipFields: map[string]map[string]struct{}{
				"RCE": {"safe": {}},
			},
		}
		if res := waf.CheckRce(req2, wl2, url.Values{}, hostSafe, globalHost); !res.IsBlock {
			t.Fatalf("未豁免 RCE 字段 other 必须被拦截")
		}
	})

	t.Run("Adversarial_H1_H2_H3_H4_L1_Guardrails", func(t *testing.T) {
		waf, hostSafe, globalHost := newTestWafForSQL()

		// [H1] Query 值以 http:// 或 { 开头不得绕过 SQLi
		for _, q := range []string{
			"redirect=http://a'%20OR%20'1'='1--",
			"q={a'%20OR%201=1--",
		} {
			req, _ := http.NewRequest(http.MethodGet, "http://xxxx.com/login?"+q, nil)
			wl := &innerbean.WebLog{RawQuery: q}
			if res := waf.CheckSql(req, wl, url.Values{}, hostSafe, globalHost); !res.IsBlock {
				t.Fatalf("[H1] Query 前缀绕过 SQLi 必须拦截: %s", q)
			}
		}

		// [H2] 默认 observe 模式下启用 RF.AllowField("RCE","note") 时，JSON 其他字段 RCE 仍在第一阶段强制拦截
		oldMode := global.GCONFIG_BODY_DETECT_MODE
		global.GCONFIG_BODY_DETECT_MODE = "observe"
		defer func() { global.GCONFIG_BODY_DETECT_MODE = oldMode }()
		bodyRCE := `{"note":"ok","cmd":";whoami"}`
		reqRCE, _ := http.NewRequest(http.MethodPost, "http://xxxx.com/api/exec", strings.NewReader(bodyRCE))
		reqRCE.Header.Set("Content-Type", "application/json")
		wlRCE := &innerbean.WebLog{
			BODY:        bodyRCE,
			SrcByteBody: []byte(bodyRCE),
			RuleSkipFields: map[string]map[string]struct{}{
				"RCE": {"note": {}},
			},
		}
		if res := waf.CheckRce(reqRCE, wlRCE, url.Values{}, hostSafe, globalHost); !res.IsBlock {
			t.Fatalf("[H2] observe 模式下启用 RCE AllowField 时非豁免 JSON 字段仍必须第一阶段拦截")
		}

		// [H3-a] JSON 键名注入必须拦截（RCE / SQLi）
		bodyKeyRCE := `{";whoami": 1}`
		reqKeyRCE, _ := http.NewRequest(http.MethodPost, "http://xxxx.com/api/exec", strings.NewReader(bodyKeyRCE))
		reqKeyRCE.Header.Set("Content-Type", "application/json")
		wlKeyRCE := &innerbean.WebLog{
			BODY:        bodyKeyRCE,
			SrcByteBody: []byte(bodyKeyRCE),
			RuleSkipFields: map[string]map[string]struct{}{
				"RCE": {"note": {}},
			},
		}
		if res := waf.CheckRce(reqKeyRCE, wlKeyRCE, url.Values{}, hostSafe, globalHost); !res.IsBlock {
			t.Fatalf("[H3] JSON 键名 RCE 注入必须被拦截")
		}

		// [H3-b] 超过 2000 元素的 JSON 数组不得跳过整串兜底（防截断绕过）
		var sb strings.Builder
		sb.WriteString("[")
		for i := 0; i < 2005; i++ {
			sb.WriteString(`"a",`)
		}
		sb.WriteString(`";whoami"]`)
		bigJSON := sb.String()
		reqBig, _ := http.NewRequest(http.MethodPost, "http://xxxx.com/api/exec", strings.NewReader(bigJSON))
		reqBig.Header.Set("Content-Type", "application/json")
		wlBig := &innerbean.WebLog{
			BODY:        bigJSON,
			SrcByteBody: []byte(bigJSON),
			RuleSkipFields: map[string]map[string]struct{}{
				"RCE": {"note": {}},
			},
		}
		if res := waf.CheckRce(reqBig, wlBig, url.Values{}, hostSafe, globalHost); !res.IsBlock {
			t.Fatalf("[H3] 超过 2000 值截断的 JSON 必须回退整串兜底拦截")
		}

		// [H4] 无 "=" 裸查询串与键名 XSS/DIR，以及分号分隔 DIR 必须拦截
		reqBareXSS, _ := http.NewRequest(http.MethodGet, "http://xxxx.com/page?%3Cscript%3Ealert(1)%3C/script%3E", nil)
		wlBareXSS := &innerbean.WebLog{RawQuery: "<script>alert(1)</script>"}
		if res := waf.CheckXss(reqBareXSS, wlBareXSS, url.Values{}, hostSafe, globalHost); !res.IsBlock {
			t.Fatalf("[H4] 无等号裸查询串 XSS 必须被拦截")
		}
		reqBareDir, _ := http.NewRequest(http.MethodGet, "http://xxxx.com/download?../../etc/passwd", nil)
		wlBareDir := &innerbean.WebLog{RawQuery: "../../etc/passwd"}
		if res := waf.CheckDirTraversal(reqBareDir, wlBareDir, url.Values{}, hostSafe, globalHost); !res.IsBlock {
			t.Fatalf("[H4] 无等号裸查询串 DIR 必须被拦截")
		}
		reqSemiDir, _ := http.NewRequest(http.MethodGet, "http://xxxx.com/download?a=1;b=../../secret.env", nil)
		wlSemiDir := &innerbean.WebLog{RawQuery: "a=1;b=../../secret.env"}
		if res := waf.CheckDirTraversal(reqSemiDir, wlSemiDir, url.Values{}, hostSafe, globalHost); !res.IsBlock {
			t.Fatalf("[H4] 分号分隔查询串 DIR 必须被拦截")
		}

		// [L1] 双重编码键名 %2570%2561%2573%2573 不得命中 pass 豁免
		reqDoubleKey, _ := http.NewRequest(http.MethodGet, "http://xxxx.com/api/Login?%2570%2561%2573%2573=1%27%20UNION%20SELECT%201--", nil)
		wlDoubleKey := &innerbean.WebLog{
			RawQuery: "pass=1' UNION SELECT 1--",
			RuleSkipFields: map[string]map[string]struct{}{
				"SQLI": {"pass": {}},
			},
		}
		if res := waf.CheckSql(reqDoubleKey, wlDoubleKey, url.Values{}, hostSafe, globalHost); !res.IsBlock {
			t.Fatalf("[L1] 双重编码键名不得命中 AllowField 豁免")
		}
	})
}
