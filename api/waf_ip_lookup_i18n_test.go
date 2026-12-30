package api

import (
	"SamWaf/model/response"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode"

	"github.com/gin-gonic/gin"
)

func hanInLookupTest(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestIPLookupResultLocalization(t *testing.T) {
	raw := &response.IPLookupResp{
		IP:        "223.5.5.5",
		Location:  "中国 浙江省 杭州市 阿里云",
		QueryNote: "输入的是网段 223.5.5.0/24，已按其中的 223.5.5.0 查询",
		Hits: []response.IPLookupHit{
			{SourceName: "IP白名单", Scope: "全局", Detail: "被IP白名单引用，命中即放行"},
			{SourceName: "IP黑名单", Scope: "example.com", Detail: "被IP黑名单引用，命中即拦截"},
			{SourceName: "IP组", Scope: "my group", Detail: "该组未被任何黑/白名单引用"},
			{SourceName: "IP组", Scope: "my group", Detail: "同时被黑白名单引用，白名单优先，实际放行；同时被「记录日志时排除IP」引用（全局、site-a）：组内IP的正常请求不记访问日志"},
			{SourceName: "威胁情报排除名单", Scope: "已落地集合", Detail: "该地址已被误报排除名单豁免，威胁情报不会拦截它（其它名单仍可能拦截）"},
			{SourceName: "威胁情报IP", Scope: "FireHOL Level1", Detail: "落地层：WAF应用层"},
			{SourceName: "威胁情报IP", Scope: "FireHOL Level1", Detail: "该地址在渠道「FireHOL Level1」原始快照内，已被内置规则自动豁免，威胁情报不会拦截它（其它名单仍可能拦截）"},
			{SourceName: "威胁情报IP(已停用)", Scope: "FireHOL Level1", Detail: "该渠道当前已停用，历史快照仍收录该地址，当前不会拦截"},
			{SourceName: "IP失败封禁", Scope: "全局", Detail: "5分钟内失败3次触发封禁，剩余12分钟"},
			{SourceName: "IP失败封禁", Scope: "全局", Detail: "近5分钟失败3次，未触发封禁规则"},
			{SourceName: "IP失败封禁", Scope: "全局", Detail: "有失败记录"},
			{SourceName: "CC封禁", Scope: "本站点", Detail: "CC防护触发的临时封禁，剩余2小时15分钟"},
			{SourceName: "规则封禁", Scope: "本站点", Detail: "自定义规则 RF.Ban 触发的临时封禁，剩余45秒，站点 example.com"},
			{SourceName: "防火墙IP封禁", Scope: "手动封禁", Detail: "manual reason 到期时间：2026-12-30 10:00:00"},
			{SourceName: "CDN回源IP", Scope: "Cloudflare", Detail: "该IP属于CDN回源节点，不是真实访客IP"},
			{SourceName: "日志排除", Scope: "全局", Detail: "命中「记录日志时排除IP」，该IP的正常请求不记访问日志（安全事件照常记录）"},
			{SourceName: "日志排除", Scope: "site-a", Detail: "通过IP组 grp1 被「记录日志时排除IP」命中，该IP的正常请求不记访问日志（安全事件照常记录）"},
		},
		HistoryThreatTags: []response.IPLookupHistoryTag{
			{Tag: "威胁情报IP", Count: 2},
			{Tag: "威胁情报IP:FireHOL Level1", Count: 5},
		},
	}
	origJSON, _ := json.Marshal(raw)

	zh := localizeIPLookupResult("zh_CN", raw)
	if zh != raw {
		t.Fatalf("zh must return the same object byte-for-byte")
	}
	after, _ := json.Marshal(raw)
	if string(after) != string(origJSON) {
		t.Fatalf("source result mutated: %s != %s", after, origJSON)
	}

	for _, lang := range []string{"en_US", "ru_RU"} {
		got := localizeIPLookupResult(lang, raw)
		if hanInLookupTest(got.Location) || hanInLookupTest(got.QueryNote) {
			t.Fatalf("%s query/location has Han: %q / %q", lang, got.Location, got.QueryNote)
		}
		if !strings.Contains(got.Location, "Zhejiang") && !strings.Contains(got.Location, "Чжэцзян") {
			t.Fatalf("%s location translation bad: %q", lang, got.Location)
		}
		if !strings.Contains(got.Location, "Alibaba Cloud") {
			t.Fatalf("%s location ISP bad: %q", lang, got.Location)
		}
		if !strings.Contains(got.QueryNote, "223.5.5.0/24") || !strings.Contains(got.QueryNote, "223.5.5.0") {
			t.Fatalf("%s query note lost IPs: %q", lang, got.QueryNote)
		}
		for i, h := range got.Hits {
			if hanInLookupTest(h.SourceName) || hanInLookupTest(h.Detail) {
				t.Fatalf("%s hit[%d] has Han: source=%q scope=%q detail=%q", lang, i, h.SourceName, h.Scope, h.Detail)
			}
			if strings.Contains(h.Detail, "Operation failed") || strings.Contains(h.Detail, "Не удалось выполнить операцию") {
				t.Fatalf("%s hit[%d] generic fallback: %q", lang, i, h.Detail)
			}
		}
		// Пользовательские имена не потеряны.
		if got.Hits[1].Scope != "example.com" || got.Hits[5].Scope != "FireHOL Level1" {
			t.Fatalf("%s user scope changed: %q / %q", lang, got.Hits[1].Scope, got.Hits[5].Scope)
		}
		if !strings.Contains(got.Hits[6].Detail, "FireHOL Level1") || !strings.Contains(got.Hits[12].Detail, "example.com") || !strings.Contains(got.Hits[16].Detail, "grp1") {
			t.Fatalf("%s user names lost in composite details: %q / %q / %q", lang, got.Hits[6].Detail, got.Hits[12].Detail, got.Hits[16].Detail)
		}
		if !strings.Contains(got.Hits[8].Detail, "5") || !strings.Contains(got.Hits[8].Detail, "3") || !strings.Contains(got.Hits[8].Detail, "12") {
			t.Fatalf("%s failure ban numbers lost: %q", lang, got.Hits[8].Detail)
		}
		if !strings.Contains(got.Hits[11].Detail, "2") || !strings.Contains(got.Hits[11].Detail, "15") {
			t.Fatalf("%s cc duration lost: %q", lang, got.Hits[11].Detail)
		}
		if !strings.Contains(got.Hits[12].Detail, "RF.Ban") || !strings.Contains(got.Hits[12].Detail, "45") {
			t.Fatalf("%s rule ban detail lost RF.Ban/45: %q", lang, got.Hits[12].Detail)
		}
		if !strings.Contains(got.Hits[13].Detail, "manual reason") {
			t.Fatalf("%s firewall reason lost: %q", lang, got.Hits[13].Detail)
		}
		if !strings.Contains(got.Hits[15].Detail, "access log") && !strings.Contains(got.Hits[15].Detail, "журнал доступа") {
			t.Fatalf("%s log exclusion detail bad: %q", lang, got.Hits[15].Detail)
		}
		if got.HistoryThreatTags[0].Tag == "威胁情报IP" || hanInLookupTest(got.HistoryThreatTags[0].Tag) || hanInLookupTest(got.HistoryThreatTags[1].Tag) {
			t.Fatalf("%s history tags bad: %q / %q", lang, got.HistoryThreatTags[0].Tag, got.HistoryThreatTags[1].Tag)
		}
		if !strings.HasSuffix(got.HistoryThreatTags[1].Tag, ":FireHOL Level1") {
			t.Fatalf("%s history tag channel lost: %q", lang, got.HistoryThreatTags[1].Tag)
		}
	}

	// Внутренний и диапазонный QueryNote и LAN location.
	rangeNote := "输入的是区间 223.5.5.0-223.5.5.255，已按起始的 223.5.5.0 查询"
	for _, lang := range []string{"en_US", "ru_RU"} {
		got := localizeIPLookupResult(lang, &response.IPLookupResp{Location: "内网 内网 内网", QueryNote: rangeNote})
		if hanInLookupTest(got.Location) || got.Location == "" {
			t.Fatalf("%s LAN location bad: %q", lang, got.Location)
		}
		if hanInLookupTest(got.QueryNote) || !strings.Contains(got.QueryNote, "223.5.5.0-223.5.5.255") || !strings.Contains(got.QueryNote, "223.5.5.0") {
			t.Fatalf("%s range query note bad: %q", lang, got.QueryNote)
		}
	}
	if z := localizeIPLookupResult("zh_CN", &response.IPLookupResp{Location: "内网 内网 内网"}); z.Location != "内网 内网 内网" {
		t.Fatalf("zh LAN changed: %q", z.Location)
	}

	// Dead site suffix on Scope; user site name preserved.
	dead := localizeIPLookupResult("en_US", &response.IPLookupResp{Hits: []response.IPLookupHit{{SourceName: "IP黑名单", Scope: "old.example.org(站点已不存在，该条不生效)", Detail: "x"}}})
	if hanInLookupTest(dead.Hits[0].Scope) || !strings.HasPrefix(dead.Hits[0].Scope, "old.example.org") {
		t.Fatalf("dead site scope bad: %q", dead.Hits[0].Scope)
	}
	globalSite := localizeIPLookupResult("ru_RU", &response.IPLookupResp{Hits: []response.IPLookupHit{{SourceName: "IP白名单", Scope: "全局网站", Detail: "x"}}})
	if hanInLookupTest(globalSite.Hits[0].Scope) {
		t.Fatalf("global site scope ru bad: %q", globalSite.Hits[0].Scope)
	}
}

func TestIPLookupHandlerErrorsLocalized(t *testing.T) {
	gin.SetMode(gin.TestMode)
	api := &WafIPLookupApi{}
	call := func(lang, ip string) map[string]interface{} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/wafhost/ip/lookup?ip="+url.QueryEscape(ip), nil)
		if lang != "" {
			req.Header.Set("X-Lang", lang)
		}
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = req
		c.Set("is_openapi", true)
		api.LookupApi(c)
		var out map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s response %q: %v", lang, rec.Body.String(), err)
		}
		return out
	}

	zh := call("zh_CN", "bad-input")
	if msg, _ := zh["msg"].(string); msg != "不是合法的IP地址或网段：bad-input" {
		t.Fatalf("zh bad input msg changed: %v", zh)
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		out := call(lang, "bad-input")
		msg, _ := out["msg"].(string)
		if msg == "" || hanInLookupTest(msg) || strings.Contains(msg, "bad-input") == false || msg == "Operation failed" || msg == "Не удалось выполнить операцию" {
			t.Fatalf("%s bad input msg bad: %q", lang, msg)
		}
		empty := call(lang, "")
		msgEmpty, _ := empty["msg"].(string)
		if msgEmpty == "" || hanInLookupTest(msgEmpty) || msgEmpty == "Operation failed" || msgEmpty == "Не удалось выполнить операцию" {
			t.Fatalf("%s empty input msg bad: %q", lang, msgEmpty)
		}
	}
	zhEmpty := call("zh_CN", "")
	if msg, _ := zhEmpty["msg"].(string); msg != "请输入要查询的IP" {
		t.Fatalf("zh empty msg changed: %q", msg)
	}
}

func TestIPLookupScopeSystemValuesLocalized(t *testing.T) {
	hanValues := []string{
		"环回地址",
		"本机网卡IP",
		"内网段自动豁免",
		"用户配置白名单",
		"管理端IP白名单",
		"当前活跃的管理会话IP",
		"主流搜索引擎官方IP段",
		"腾讯云 EdgeOne",
		"阿里云 CDN/DCDN",
	}
	for _, raw := range hanValues {
		if got := localizeLookupScope("zh_CN", raw); got != raw {
			t.Errorf("zh scope changed for %q: %q", raw, got)
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeLookupScope(lang, raw)
			if got == "" || got == raw || hanInLookupTest(got) {
				t.Errorf("%s scope %q bad: %q", lang, raw, got)
			}
		}
	}
	// Суффикс несуществующего сайта сохраняет перевод базового системного scope.
	deadRaw := "内网段自动豁免(站点已不存在，该条不生效)"
	for _, lang := range []string{"en_US", "ru_RU"} {
		got := localizeLookupScope(lang, deadRaw)
		if got == "" || got == deadRaw || hanInLookupTest(got) || !strings.Contains(got, "(") {
			t.Errorf("%s dead-suffix scope bad: %q", lang, got)
		}
		if !strings.Contains(got, "site") && !strings.Contains(got, "сайт") {
			t.Errorf("%s dead-suffix marker bad: %q", lang, got)
		}
	}
	if got := localizeLookupScope("zh_CN", deadRaw); got != deadRaw {
		t.Errorf("zh dead-suffix scope changed: %q", got)
	}
	// ASCII-бренды CDN не имеют перевода и сохраняются как есть.
	for _, raw := range []string{"Cloudflare", "Fastly", "AWS CloudFront", "Akamai"} {
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeLookupScope(lang, raw)
			if got != raw || hanInLookupTest(got) {
				t.Errorf("%s provider scope changed: %q -> %q", lang, raw, got)
			}
		}
	}
	// Пользовательское имя сайта/канала не переводится.
	for _, lang := range []string{"en_US", "ru_RU"} {
		if got := localizeLookupScope(lang, "my custom channel"); got != "my custom channel" {
			t.Errorf("%s custom scope changed: %q", lang, got)
		}
	}

	resp := &response.IPLookupResp{Hits: []response.IPLookupHit{
		{SourceName: "威胁情报排除名单", Scope: "内网段自动豁免", Detail: "x"},
		{SourceName: "CDN回源IP", Scope: "腾讯云 EdgeOne", Detail: "x"},
	}}
	got := localizeIPLookupResult("en_US", resp)
	for i, h := range got.Hits {
		if h.Scope == "" || hanInLookupTest(h.Scope) {
			t.Errorf("result hit[%d] scope has Han/empty: %q", i, h.Scope)
		}
	}
	if resp.Hits[0].Scope != "内网段自动豁免" || resp.Hits[1].Scope != "腾讯云 EdgeOne" {
		t.Fatalf("source result scope mutated: %+v", resp.Hits)
	}
}
