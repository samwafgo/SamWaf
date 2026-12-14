package wafenginecore

import (
	"SamWaf/common/queue"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/detection"
	"SamWaf/model/wafenginmodel"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestCheckSql_MatchDetail_GoodsSpecification1c(t *testing.T) {
	body := `_csrf-backend=EQiydMEF1ySywIr45xfOc16cKOh-9Va8&Goods%5Bbarcode%5D=00&Goods%5Bspecification%5D=4.5*0.066---1%E6%96%A4&Goods%5Bprice%5D=0.00`
	r := httptest.NewRequest(http.MethodPost, "http://xxxx.com/admin/goods/update?id=1", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	wl := &innerbean.WebLog{
		REQ_UUID:    "test-goods-1c",
		URL:         "/admin/goods/update?id=1",
		RawQuery:    "id=1",
		BODY:        body,
		SrcByteBody: []byte(body),
	}
	waf := &WafEngine{}
	res := waf.CheckSql(r, wl, url.Values{}, nil, nil)
	if !res.IsBlock {
		t.Fatalf("期望 4.5*0.066---1斤 命中 SQLi 拦截")
	}
	if res.MatchDetail == nil {
		t.Fatalf("期望回填 MatchDetail，实际 nil")
	}
	md := res.MatchDetail
	if md.Module != "SQLI" || md.Location != "form" || md.Field != "Goods[specification]" || md.Target != "value" {
		t.Fatalf("归因定位错误: %+v", md)
	}
	if md.Engine != "libinjection" || md.Fingerprint != "1c" {
		t.Fatalf("引擎/指纹错误: %+v", md)
	}
	if !md.AllowFieldEligible {
		t.Fatalf("正常表单字段值命中应允许一键字段加白: %+v", md)
	}
	if md.Sample != "4.5*0.066---1斤" {
		t.Fatalf("期望保留脱敏后片段 4.5*0.066---1斤，实际 %q", md.Sample)
	}
}

func TestCheckSql_MatchDetail_SensitiveAndAmbiguous(t *testing.T) {
	waf := &WafEngine{}

	t.Run("SensitiveFieldMasked", func(t *testing.T) {
		body := `user_password=1234--secret`
		r := httptest.NewRequest(http.MethodPost, "http://xxxx.com/api/login", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		wl := &innerbean.WebLog{REQ_UUID: "test-mask", BODY: body, SrcByteBody: []byte(body)}
		res := waf.CheckSql(r, wl, url.Values{}, nil, nil)
		if !res.IsBlock || res.MatchDetail == nil {
			t.Fatalf("期望命中 SQLi 且回填 MatchDetail")
		}
		if res.MatchDetail.Sample != detection.MaskedSampleValue {
			t.Fatalf("密码字段必须脱敏为 %q，实际 %q", detection.MaskedSampleValue, res.MatchDetail.Sample)
		}
		if !res.MatchDetail.AllowFieldEligible {
			t.Fatalf("密码字段仍应允许按字段加白")
		}
	})

	t.Run("AmbiguousRequestNotEligible", func(t *testing.T) {
		body := `Goods%5Bspecification%5D=4.5*0.066---1%E6%96%A4&pad=%`
		r := httptest.NewRequest(http.MethodPost, "http://xxxx.com/admin/goods/update?id=1", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		wl := &innerbean.WebLog{REQ_UUID: "test-amb", BODY: body, SrcByteBody: []byte(body)}
		res := waf.CheckSql(r, wl, url.Values{}, nil, nil)
		if !res.IsBlock || res.MatchDetail == nil {
			t.Fatalf("期望畸形请求命中 SQLi 且回填 MatchDetail")
		}
		if res.MatchDetail.AllowFieldEligible {
			t.Fatalf("畸形请求禁止一键字段加白: %+v", res.MatchDetail)
		}
	})

	t.Run("ObserveModeWritesWebLogMatchDetail", func(t *testing.T) {
		oldMode := global.GCONFIG_BODY_DETECT_MODE
		global.GCONFIG_BODY_DETECT_MODE = "observe"
		defer func() { global.GCONFIG_BODY_DETECT_MODE = oldMode }()

		body := `{"spec":"4.5*0.066---1斤"}`
		r := httptest.NewRequest(http.MethodPost, "http://xxxx.com/api/goods", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		wl := &innerbean.WebLog{REQ_UUID: "test-obs", BODY: body, SrcByteBody: []byte(body)}
		res := waf.CheckSql(r, wl, url.Values{}, nil, nil)
		if res.IsBlock {
			t.Fatalf("observe 模式不应拦截 JSON 深检")
		}
		if wl.MatchDetail == "" {
			t.Fatalf("observe 模式命中后应写入 weblog.MatchDetail")
		}
		var parsed detection.MatchDetail
		if err := json.Unmarshal([]byte(wl.MatchDetail), &parsed); err != nil {
			t.Fatalf("MatchDetail 不是合法 JSON: %v", err)
		}
		if parsed.Module != "SQLI" || parsed.Location != "json" || parsed.Field != "spec" || parsed.Fingerprint != "1c" || !parsed.AllowFieldEligible {
			t.Fatalf("observe 归因内容不符: %+v", parsed)
		}
	})
}

func TestCheckXssRceDir_MatchDetail(t *testing.T) {
	waf := &WafEngine{}

	t.Run("XSS_QueryField", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "http://xxxx.com/search?kw=%3Cscript%3Ealert(1)%3C/script%3E", nil)
		wl := &innerbean.WebLog{REQ_UUID: "test-xss", RawQuery: r.URL.RawQuery}
		res := waf.CheckXss(r, wl, url.Values{}, nil, nil)
		if !res.IsBlock || res.MatchDetail == nil {
			t.Fatalf("期望命中 XSS 并回填 MatchDetail")
		}
		if res.MatchDetail.Module != "XSS" || res.MatchDetail.Location != "query" || res.MatchDetail.Field != "kw" || !res.MatchDetail.AllowFieldEligible {
			t.Fatalf("XSS 归因错误: %+v", res.MatchDetail)
		}
	})

	t.Run("DIR_QueryField", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "http://xxxx.com/download?file=../../etc/passwd", nil)
		wl := &innerbean.WebLog{REQ_UUID: "test-dir", RawQuery: r.URL.RawQuery}
		res := waf.CheckDirTraversal(r, wl, url.Values{}, nil, nil)
		if !res.IsBlock || res.MatchDetail == nil {
			t.Fatalf("期望命中目录穿越并回填 MatchDetail")
		}
		if res.MatchDetail.Module != "DIR" || res.MatchDetail.Location != "query" || res.MatchDetail.Field != "file" || !res.MatchDetail.AllowFieldEligible {
			t.Fatalf("DIR 归因错误: %+v", res.MatchDetail)
		}
	})

	t.Run("RCE_FormField", func(t *testing.T) {
		body := `cmd=%3Bcat+%2Fetc%2Fpasswd`
		r := httptest.NewRequest(http.MethodPost, "http://xxxx.com/api/run", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		wl := &innerbean.WebLog{REQ_UUID: "test-rce", BODY: body, SrcByteBody: []byte(body)}
		res := waf.CheckRce(r, wl, url.Values{}, nil, nil)
		if !res.IsBlock || res.MatchDetail == nil {
			t.Fatalf("期望命中 RCE 并回填 MatchDetail")
		}
		if res.MatchDetail.Module != "RCE" || res.MatchDetail.Location != "form" || res.MatchDetail.Field != "cmd" || !res.MatchDetail.AllowFieldEligible {
			t.Fatalf("RCE 归因错误: %+v", res.MatchDetail)
		}
	})
}

func TestEndToEnd_GoodsSpec1c_QuickAllowFieldRule(t *testing.T) {
	oldChain := global.GCONFIG_RULE_CHAIN_MODE
	oldDesensitize := global.GCONFIG_RECORD_LOG_DESENSITIZE
	oldMsgQ := global.GQEQUE_MESSAGE_DB
	oldLogQ := global.GQEQUE_LOG_DB
	global.GCONFIG_RULE_CHAIN_MODE = 1
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 0
	global.GQEQUE_MESSAGE_DB = queue.NewQueue()
	global.GQEQUE_LOG_DB = queue.NewQueue()
	t.Cleanup(func() {
		global.GCONFIG_RULE_CHAIN_MODE = oldChain
		global.GCONFIG_RECORD_LOG_DESENSITIZE = oldDesensitize
		global.GQEQUE_MESSAGE_DB = oldMsgQ
		global.GQEQUE_LOG_DB = oldLogQ
	})

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()

	waf := newNotifyClassificationEngine(t, model.HostsDefense{
		DEFENSE_SQLI: 1,
	})
	waf.UpdateHost(notifyClassificationHostCode, func(h *wafenginmodel.HostSafe) {
		h.PathRules = nil
		h.TargetHost = origin.URL
	})

	body := `_csrf-backend=EQiydMEF&Goods%5Bspecification%5D=4.5*0.066---1%E6%96%A4&Goods%5Bprice%5D=0.00`
	send := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://notify.test"+path, strings.NewReader(body))
		req.Host = "notify.test"
		req.RequestURI = path
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		waf.ServeHTTP(rec, req)
		return rec
	}

	// 1. 加白前：/admin/goods/update?id=1 被拦 403，且入队日志带有完整 MatchDetail
	if rec := send("/admin/goods/update?id=1"); rec.Code != http.StatusForbidden {
		t.Fatalf("加白前期望 403，实际 %d", rec.Code)
	}
	foundMD := false
	for !global.GQEQUE_LOG_DB.Empty() {
		if item, ok := global.GQEQUE_LOG_DB.Dequeue(); ok {
			if lg, ok := item.(*innerbean.WebLog); ok && lg.MatchDetail != "" {
				var parsed detection.MatchDetail
				if err := json.Unmarshal([]byte(lg.MatchDetail), &parsed); err != nil {
					t.Fatalf("入队 MatchDetail JSON 非法: %v", err)
				}
				if parsed.Module == "SQLI" && parsed.Field == "Goods[specification]" && parsed.Fingerprint == "1c" && parsed.AllowFieldEligible {
					foundMD = true
				}
			}
		}
	}
	if !foundMD {
		t.Fatalf("加白前拦截日志未在队列中看到预期的 MatchDetail")
	}

	// 2. 挂载 QuickAllowField 生成的精确路径规则（不含 Retract）
	quickRule := `rule R9f8e7d6c5b4a "误报加白-SQLI-/admin/goods/update" salience 10 {
    when
        (MF.URL == "/admin/goods/update" || MF.URL.HasPrefix("/admin/goods/update?"))
    then
        RF.AllowField("SQLI", "Goods[specification]");
}`
	waf.UpdateHost(notifyClassificationHostCode, func(h *wafenginmodel.HostSafe) {
		h.Rule = buildRuleHelperForTest(t, quickRule)
	})

	// 3. 加白后：/admin/goods/update?id=2 放行 200
	if rec := send("/admin/goods/update?id=2"); rec.Code != http.StatusOK {
		for !global.GQEQUE_LOG_DB.Empty() {
			if item, ok := global.GQEQUE_LOG_DB.Dequeue(); ok {
				if lg, ok := item.(*innerbean.WebLog); ok {
					t.Logf("LOG: URL=%q ACTION=%q RULE=%q MatchDetail=%s", lg.URL, lg.ACTION, lg.RULE, lg.MatchDetail)
				}
			}
		}
		t.Fatalf("加白后 /admin/goods/update?id=2 期望 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// 4. 同一路径但其他参数带真实 SQLi（id=1' OR '1'='1）：仍必须拦截 403
	if rec := send("/admin/goods/update?id=1%27%20OR%20%271%27=%271"); rec.Code != http.StatusForbidden {
		t.Fatalf("非豁免参数 id 注入仍必须拦截 403，实际 %d", rec.Code)
	}

	// 5. 相似前缀路径 /admin/goods/update_all：精确路径不得误放行，仍拦截 403
	if rec := send("/admin/goods/update_all?id=2"); rec.Code != http.StatusForbidden {
		t.Fatalf("相似前缀路径 /admin/goods/update_all 不得被精确路径规则误放行，实际 %d", rec.Code)
	}
}
