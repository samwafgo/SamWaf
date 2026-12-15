package wafenginecore

import (
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"SamWaf/wafspecial"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func buildHostSafeWithSpecial(t *testing.T, special map[string]string) *wafenginmodel.HostSafe {
	t.Helper()
	def := model.HostsDefense{
		DEFENSE_DIR_TRAVERSAL: 1,
		DEFENSE_RCE:           1,
		SPECIAL_RULES:         special,
	}
	raw, err := json.Marshal(def)
	if err != nil {
		t.Fatalf("marshal HostsDefense: %v", err)
	}
	return &wafenginmodel.HostSafe{
		Host: model.Hosts{
			Code:         "test-special-host",
			DEFENSE_JSON: string(raw),
		},
	}
}

func TestCheckSpecialRequest_FastjsonAndNemesIIS(t *testing.T) {
	wafspecial.SetGlobalPolicy(nil, wafspecial.UpgradePolicyRecommended)
	waf := &WafEngine{}
	hostSafe := buildHostSafeWithSpecial(t, nil)

	// 1. Fastjson Body 拦截（不受全局 observe 降级）
	body := `{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://127.0.0.1:1/j","autoCommit":true}`
	req := httptest.NewRequest(http.MethodPost, "http://xxxx.com/api/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	logBean := &innerbean.WebLog{
		METHOD: http.MethodPost,
		URL:    "/api/login",
		BODY:   body,
	}
	res := waf.CheckSpecialRequest(req, logBean, nil, hostSafe, nil)
	if !res.IsBlock || !strings.HasPrefix(res.Title, "专项防护:SAMWAF-100001") {
		t.Fatalf("expected SAMWAF-100001 block, got %+v", res)
	}

	// 2. NemesIIS 纯路径 ..%20/ 未逃根变体拦截
	req2 := httptest.NewRequest(http.MethodGet, "http://xxxx.com/abc/..%20/v.aspx", nil)
	logBean2 := &innerbean.WebLog{
		METHOD: http.MethodGet,
		URL:    "/abc/..%20/v.aspx",
	}
	res2 := waf.CheckSpecialRequest(req2, logBean2, nil, hostSafe, nil)
	if !res2.IsBlock || !strings.HasPrefix(res2.Title, "专项防护:SAMWAF-200001") {
		t.Fatalf("expected SAMWAF-200001 block, got %+v", res2)
	}

	// 3. URL 编码 GET 查询参数中的 JNDI 注入（经 RawQuery 解码后拦截）
	reqJndi := httptest.NewRequest(http.MethodGet, "http://xxxx.com/?q=%24%7Bjndi%3Aldap%3A%2F%2F127.0.0.1%3A1%2Fprobe%7D", nil)
	logJndi := &innerbean.WebLog{
		METHOD:   http.MethodGet,
		URL:      "/?q=%24%7Bjndi%3Aldap%3A%2F%2F127.0.0.1%3A1%2Fprobe%7D",
		RawQuery: "q=${jndi:ldap://127.0.0.1:1/probe}",
	}
	resJndi := waf.CheckSpecialRequest(reqJndi, logJndi, nil, hostSafe, nil)
	if !resJndi.IsBlock || !strings.HasPrefix(resJndi.Title, "专项防护:SAMWAF-100002") {
		t.Fatalf("expected SAMWAF-100002 block on URL-encoded query, got %+v", resJndi)
	}

	// 4. 单站点覆写为 observe 时放行但记录观察标签
	hostObs := buildHostSafeWithSpecial(t, map[string]string{"SAMWAF-200001": wafspecial.ActionObserve})
	logBean3 := &innerbean.WebLog{
		METHOD: http.MethodGet,
		URL:    "/abc/..%20/v.aspx",
	}
	res3 := waf.CheckSpecialRequest(req2, logBean3, nil, hostObs, nil)
	if res3.IsBlock {
		t.Fatalf("expected observe mode not to block, got %+v", res3)
	}
	if !strings.Contains(logBean3.RULE, "专项防护:SAMWAF-200001") || !strings.Contains(logBean3.RULE, "(观察)") {
		t.Fatalf("expected observe rule tag in weblog.RULE, got %q", logBean3.RULE)
	}
}

func TestCheckSpecialResponse_SafeMask(t *testing.T) {
	wafspecial.SetGlobalPolicy(nil, wafspecial.UpgradePolicyRecommended)
	waf := &WafEngine{}
	hostBlock := buildHostSafeWithSpecial(t, map[string]string{"SAMWAF-300001": wafspecial.ActionBlock})

	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
	}
	raw := []byte(`{"code":90000,"message":"autoType is not support. com.sun.rowset.JdbcRowSetImpl","success":false}`)
	logBean := &innerbean.WebLog{}
	masked, ok := waf.CheckSpecialResponse(resp, raw, logBean, hostBlock)
	if !ok {
		t.Fatalf("expected response to be masked")
	}
	if strings.Contains(string(masked), "JdbcRowSetImpl") {
		t.Fatalf("masked body still leaks class name: %s", string(masked))
	}
	if !strings.HasPrefix(logBean.RULE, "专项防护:SAMWAF-300001") {
		t.Fatalf("unexpected weblog.RULE: %q", logBean.RULE)
	}
}
