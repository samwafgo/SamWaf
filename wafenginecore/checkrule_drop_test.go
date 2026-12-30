package wafenginecore

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"SamWaf/cache"
	"SamWaf/common/queue"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"SamWaf/utils"
)

func waitDropNotifyMessage(t *testing.T, q *queue.Queue) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := q.Dequeue(); ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("等待异步告警消息入队超时")
}

func TestRuleDropArbitration(t *testing.T) {
	// 同优先级：Drop > Deny > Allow > Log
	rh := buildRuleHelper(t, `
rule Rlog "log" salience 10 { when MF.URL == "/x" then RF.Log(); }
rule Rallow "allow" salience 10 { when MF.URL == "/x" then RF.Allow(); }
rule Rdeny "deny" salience 10 { when MF.URL == "/x" then RF.Deny(); }
rule Rdrop "drop" salience 10 { when MF.URL == "/x" then RF.Drop(); }
`)
	matches, err := rh.Match("MF", &innerbean.WebLog{URL: "/x"})
	if err != nil || len(matches) != 4 {
		t.Fatalf("matches = %d, err = %v", len(matches), err)
	}
	if info := pickRuleAction(rh, matches); info.Action != utils.RuleActionDrop {
		t.Fatalf("同优先级应由 Drop 压过 Deny/Allow/Log，实际: %+v", info)
	}

	// 同优先级：Ban > Drop（保留封禁写入）
	rh2 := buildRuleHelper(t, `
rule Rdrop "drop" salience 10 { when MF.URL == "/x" then RF.Drop(); }
rule Rban "ban" salience 10 { when MF.URL == "/x" then RF.Ban(15); }
`)
	matches2, err := rh2.Match("MF", &innerbean.WebLog{URL: "/x"})
	if err != nil || len(matches2) != 2 {
		t.Fatalf("matches2 = %d, err = %v", len(matches2), err)
	}
	if info := pickRuleAction(rh2, matches2); info.Action != utils.RuleActionBan || info.BanMinutes != 15 {
		t.Fatalf("同优先级应由 Ban 压过 Drop，实际: %+v", info)
	}

	// 跨作用域同优先级仲裁：Ban > Drop > Deny
	dropRes := ruleMatchResult{Matched: true, TopSalience: 10, Action: utils.RuleActionInfo{Action: utils.RuleActionDrop}}
	denyRes := ruleMatchResult{Matched: true, TopSalience: 10, Action: utils.RuleActionInfo{Action: utils.RuleActionDeny}}
	banRes := ruleMatchResult{Matched: true, TopSalience: 10, Action: utils.RuleActionInfo{Action: utils.RuleActionBan, BanMinutes: 20}}
	for _, r := range []ruleMatchResult{arbitrate(dropRes, denyRes), arbitrate(denyRes, dropRes)} {
		if r.Action.Action != utils.RuleActionDrop {
			t.Fatalf("跨作用域同优先级 Drop 应胜过 Deny，实际: %+v", r)
		}
	}
	for _, r := range []ruleMatchResult{arbitrate(dropRes, banRes), arbitrate(banRes, dropRes)} {
		if r.Action.Action != utils.RuleActionBan || r.Action.BanMinutes != 20 {
			t.Fatalf("跨作用域同优先级 Ban 应胜过 Drop，实际: %+v", r)
		}
	}

	// 不同优先级：高 salience 的 Allow 仍能压过低 salience 的 Drop
	allowHigh := ruleMatchResult{Matched: true, TopSalience: 100, Action: utils.RuleActionInfo{Action: utils.RuleActionAllow}}
	if r := arbitrate(allowHigh, dropRes); r.Action.Action != utils.RuleActionAllow {
		t.Fatalf("高优先级 Allow 应压过低优先级 Drop，实际: %+v", r)
	}
}

func TestCheckRule_DropSetsForceDrop(t *testing.T) {
	waf := newTestEngineWithGlobalRule(t, "")
	host := newTestSiteHost(t, `rule Rdrop100 "命中直接断连" salience 10 {
		when MF.URL == "/drop-me"
		then RF.Drop();
	}`)
	log := &innerbean.WebLog{URL: "/drop-me", SRC_IP: "203.0.113.9"}
	res := waf.CheckRule(nil, log, nil, host, nil)
	if !res.IsBlock || !res.ForceDrop {
		t.Fatalf("RF.Drop() 应返回 IsBlock=true 且 ForceDrop=true，实际: %+v", res)
	}
	if log.RISK_LEVEL != 1 {
		t.Fatalf("RF.Drop() 应标记 RISK_LEVEL=1，实际: %d", log.RISK_LEVEL)
	}
}

func TestEchoErrorInfoWithDrop_HijackAndFallback(t *testing.T) {
	oldLogQ, oldMsgQ := global.GQEQUE_LOG_DB, global.GQEQUE_MESSAGE_DB
	global.GQEQUE_LOG_DB = queue.NewQueue()
	global.GQEQUE_MESSAGE_DB = queue.NewQueue()
	t.Cleanup(func() {
		global.GQEQUE_LOG_DB = oldLogQ
		global.GQEQUE_MESSAGE_DB = oldMsgQ
	})

	// 站点配了 403 拦截页，但 RF.Drop() 必须强制覆盖为 444 断连
	host := &wafenginmodel.HostSafe{
		Host: model.Hosts{Code: "drop-site", Host: "drop.test", Port: 80},
		BlockingPage: map[string]model.BlockingPage{
			"403": {ResponseCode: "403", ResponseContent: "CUSTOM 403 PAGE"},
		},
	}
	globalHost := &wafenginmodel.HostSafe{
		Host:         model.Hosts{Code: global.GWAF_GLOBAL_HOST_CODE},
		BlockingPage: map[string]model.BlockingPage{},
	}

	// 1. 支持 Hijack（HTTP/1.x）：0 字节静默关闭连接 + 写 444 日志
	hj := &hijackRecorder{ResponseRecorder: httptest.NewRecorder()}
	req := httptest.NewRequest(http.MethodGet, "http://drop.test/drop", nil)
	wb1 := &innerbean.WebLog{SRC_IP: "203.0.113.11", REQ_UUID: "drop-uuid-1"}
	code := EchoErrorInfoWithDrop(hj, req, wb1, "命中规则444,", "您的访问被阻止触发规则", host, globalHost, true, "custom_rule")
	if code != 444 {
		t.Fatalf("支持 Hijack 时应返回 444，实际 %d", code)
	}
	if hj.Body.Len() != 0 {
		t.Fatalf("444 断连不应写出任何响应体，实际 %d 字节", hj.Body.Len())
	}
	if hj.conn == nil {
		t.Fatal("期望触发 Hijack 关闭底层连接")
	}
	raw, ok := global.GQEQUE_LOG_DB.Dequeue()
	if !ok {
		t.Fatal("期望写入 444 日志，实际队列为空")
	}
	logged := raw.(*innerbean.WebLog)
	if logged.STATUS_CODE != 444 || logged.STATUS != "连接关闭" || logged.ACTION != "阻止" {
		t.Fatalf("444 日志字段不符: code=%d status=%q action=%q", logged.STATUS_CODE, logged.STATUS, logged.ACTION)
	}
	waitDropNotifyMessage(t, global.GQEQUE_MESSAGE_DB)

	// 2. 不支持 Hijack（HTTP/2、HTTP/3 模拟）：降级返回 403 与拦截页，不 panic
	rec := httptest.NewRecorder()
	wb2 := &innerbean.WebLog{SRC_IP: "203.0.113.12", REQ_UUID: "drop-uuid-2"}
	code2 := EchoErrorInfoWithDrop(rec, req, wb2, "命中规则444,", "您的访问被阻止触发规则", host, globalHost, true, "custom_rule")
	if code2 != 403 || rec.Code != 403 {
		t.Fatalf("不支持 Hijack 时应降级为 403，实际 ret=%d http=%d", code2, rec.Code)
	}
	if rec.Body.String() != "CUSTOM 403 PAGE" {
		t.Fatalf("降级 403 应使用拦截页内容，实际 %q", rec.Body.String())
	}
	raw2, ok2 := global.GQEQUE_LOG_DB.Dequeue()
	if !ok2 {
		t.Fatal("期望写入降级 403 日志，实际队列为空")
	}
	logged2 := raw2.(*innerbean.WebLog)
	if logged2.STATUS_CODE != 403 || logged2.STATUS != "阻止访问" {
		t.Fatalf("降级 403 日志字段不符: code=%d status=%q", logged2.STATUS_CODE, logged2.STATUS)
	}
	waitDropNotifyMessage(t, global.GQEQUE_MESSAGE_DB)
}

func TestServeHTTP_RuleDropAndLogOnlyMode(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("BACKEND_OK"))
	}))
	defer backend.Close()

	oldCache, oldLogQ, oldMsgQ := global.GCACHE_WAFCACHE, global.GQEQUE_LOG_DB, global.GQEQUE_MESSAGE_DB
	global.GCACHE_WAFCACHE = cache.InitWafCache()
	global.GQEQUE_LOG_DB = queue.NewQueue()
	global.GQEQUE_MESSAGE_DB = queue.NewQueue()
	t.Cleanup(func() {
		global.GCACHE_WAFCACHE = oldCache
		global.GQEQUE_LOG_DB = oldLogQ
		global.GQEQUE_MESSAGE_DB = oldMsgQ
	})

	ruleHelper := buildRuleHelper(t, `
rule RdropE2E "命中直接断连" salience 10 {
	when
		MF.URL.Contains("/drop-e2e") == true
	then
		RF.Drop();
}`)

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend url failed: %v", err)
	}
	bHost, bPortStr, err := net.SplitHostPort(backendURL.Host)
	if err != nil {
		t.Fatalf("split backend host/port failed: %v", err)
	}
	bPort, _ := strconv.Atoi(bPortStr)

	waf := &WafEngine{}
	waf.InitRouting()
	waf.ServerOnline = wafenginmodel.NewSafeServerMap()

	site := &wafenginmodel.HostSafe{
		Host: model.Hosts{
			Code:         "drop-e2e-code",
			Host:         "drop-e2e.test",
			Port:         80,
			GUARD_STATUS: 1,
			IPSourceMode: "nic",
			Remote_host:  "http://" + bHost,
			Remote_ip:    bHost,
			Remote_port:  bPort,
		},
		Rule:               ruleHelper,
		TargetHost:         backend.URL,
		BlockingPage:       map[string]model.BlockingPage{"403": {ResponseCode: "403", ResponseContent: "SHOULD_NOT_SHOW_ON_H1"}},
		RuleData:           []model.Rules{},
		IPBlockLists:       []model.IPBlockList{},
		LoadBalanceRuntime: &wafenginmodel.LoadBalanceRuntime{},
	}
	globalHost := &wafenginmodel.HostSafe{
		Host:               model.Hosts{Code: global.GWAF_GLOBAL_HOST_CODE},
		BlockingPage:       map[string]model.BlockingPage{},
		RuleData:           []model.Rules{},
		IPBlockLists:       []model.IPBlockList{},
		LoadBalanceRuntime: &wafenginmodel.LoadBalanceRuntime{},
	}
	waf.withWriteTable(func(nt *routingTable) {
		nt.HostTarget["drop-e2e.test:80"] = site
		nt.HostCode["drop-e2e-code"] = "drop-e2e.test:80"
		nt.HostTarget["global:80"] = globalHost
		nt.HostCode[global.GWAF_GLOBAL_HOST_CODE] = "global:80"
	})

	// 1. 正常防护模式：ServeHTTP 全链路命中 RF.Drop() → Hijack 断连、0 字节响应、日志记 444
	hj := &hijackRecorder{ResponseRecorder: httptest.NewRecorder()}
	req := httptest.NewRequest(http.MethodGet, "http://drop-e2e.test/drop-e2e", nil)
	req.RemoteAddr = "198.51.100.77:54321"
	waf.ServeHTTP(hj, req)
	if hj.Body.Len() != 0 {
		t.Fatalf("ServeHTTP 命中 RF.Drop() 不应写出任何响应体，实际 %d 字节: %q", hj.Body.Len(), hj.Body.String())
	}
	if hj.conn == nil {
		t.Fatal("ServeHTTP 命中 RF.Drop() 未触发 Hijack 断连")
	}
	raw, ok := global.GQEQUE_LOG_DB.Dequeue()
	if !ok {
		t.Fatal("ServeHTTP 命中 RF.Drop() 未写入日志队列")
	}
	if lg := raw.(*innerbean.WebLog); lg.STATUS_CODE != 444 || lg.STATUS != "连接关闭" {
		t.Fatalf("ServeHTTP 444 日志不符: code=%d status=%q", lg.STATUS_CODE, lg.STATUS)
	}
	waitDropNotifyMessage(t, global.GQEQUE_MESSAGE_DB)

	// 2. 仅记录模式（LogOnlyMode=1）：命中 RF.Drop() 不断开连接，正常回源
	site.Host.LogOnlyMode = 1
	hj2 := &hijackRecorder{ResponseRecorder: httptest.NewRecorder()}
	req2 := httptest.NewRequest(http.MethodGet, "http://drop-e2e.test/drop-e2e", nil)
	req2.RemoteAddr = "198.51.100.78:54322"
	waf.ServeHTTP(hj2, req2)
	if hj2.conn != nil {
		t.Fatal("LogOnlyMode=1 时命中 RF.Drop() 不应断开连接")
	}
	if hj2.Code != http.StatusOK || hj2.Body.String() != "BACKEND_OK" {
		t.Fatalf("LogOnlyMode=1 应正常放行回源，实际 code=%d body=%q", hj2.Code, hj2.Body.String())
	}
}
