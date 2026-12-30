package api

import (
	"SamWaf/common/i18n"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/middleware"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	modelresp "SamWaf/model/response"
	"SamWaf/service/waf_service"
	"SamWaf/wafnotify/logfilewriter"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func be3TestDecodeMap(t *testing.T, raw json.RawMessage) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode object %s: %v", string(raw), err)
	}
	return m
}

func be3TestDecodeSlice(t *testing.T, raw json.RawMessage) []map[string]interface{} {
	t.Helper()
	var rows []map[string]interface{}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("decode array %s: %v", string(raw), err)
	}
	return rows
}

func be3TestString(t *testing.T, row map[string]interface{}, key string) string {
	t.Helper()
	v, ok := row[key].(string)
	if !ok {
		t.Fatalf("field %q is %T, want string in %+v", key, row[key], row)
	}
	return v
}

func be3TestBool(t *testing.T, row map[string]interface{}, key string) bool {
	t.Helper()
	v, ok := row[key].(bool)
	if !ok {
		t.Fatalf("field %q is %T, want bool in %+v", key, row[key], row)
	}
	return v
}

func TestBE3SysInfoWebVersionI18n(t *testing.T) {
	oldWeb, oldVersion, oldName, oldRelease := global.GWAF_WEB_VERSION, global.GWAF_RELEASE_VERSION, global.GWAF_RELEASE_VERSION_NAME, global.GWAF_RELEASE
	global.GWAF_WEB_VERSION = "本地构建"
	global.GWAF_RELEASE_VERSION = "v9.8.7"
	global.GWAF_RELEASE_VERSION_NAME = "20261230"
	global.GWAF_RELEASE = "true"
	t.Cleanup(func() {
		global.GWAF_WEB_VERSION, global.GWAF_RELEASE_VERSION, global.GWAF_RELEASE_VERSION_NAME, global.GWAF_RELEASE = oldWeb, oldVersion, oldName, oldRelease
	})

	sysApi := &WafSysInfoApi{}
	cases := []struct {
		lang     string
		webLabel string
	}{
		{"zh_CN", "本地构建"},
		{"en_US", "Local build"},
		{"ru_RU", "Локальная сборка"},
	}
	for _, tc := range cases {
		t.Run("version/"+tc.lang, func(t *testing.T) {
			resp := callI18nHandler(t, http.MethodGet, "/api/v1/sysinfo/version", nil, tc.lang, sysApi.SysVersionApi)
			data := be3TestDecodeMap(t, resp.Data)
			if got := be3TestString(t, data, "web_version"); got != tc.webLabel {
				t.Fatalf("web_version = %q, want %q", got, tc.webLabel)
			}
			if got := be3TestString(t, data, "version"); got != "v9.8.7" {
				t.Errorf("version = %q", got)
			}
			if got := be3TestString(t, data, "version_name"); got != "20261230" {
				t.Errorf("version_name = %q", got)
			}
			if got := be3TestString(t, data, "version_release"); got != "true" {
				t.Errorf("version_release = %q", got)
			}
			if tc.lang != "zh_CN" {
				if got := be3TestString(t, data, "web_version"); got == "" || hasHanRune(got) {
					t.Errorf("%s web_version empty or Han: %q", tc.lang, got)
				}
			}
		})
		t.Run("runtime/"+tc.lang, func(t *testing.T) {
			resp := callI18nHandler(t, http.MethodGet, "/api/v1/sysinfo/runtimeinfo", nil, tc.lang, sysApi.SysRuntimeInfoApi)
			data := be3TestDecodeMap(t, resp.Data)
			if got := be3TestString(t, data, "web_version"); got != tc.webLabel {
				t.Fatalf("web_version = %q, want %q", got, tc.webLabel)
			}
			if got := be3TestString(t, data, "version"); got != "v9.8.7" {
				t.Errorf("version = %q", got)
			}
			if got := be3TestString(t, data, "version_name"); got != "20261230" {
				t.Errorf("version_name = %q", got)
			}
			if got := be3TestString(t, data, "version_release"); got != "true" {
				t.Errorf("version_release = %q", got)
			}
			if tc.lang != "zh_CN" {
				if got := be3TestString(t, data, "web_version"); got == "" || hasHanRune(got) {
					t.Errorf("%s web_version empty or Han: %q", tc.lang, got)
				}
			}
		})
	}
}

func TestBE3TemplateVariablesI18n(t *testing.T) {
	rawVars := logfilewriter.GetTemplateVariables()
	if len(rawVars) != 23 {
		t.Fatalf("template variables = %d, want 23", len(rawVars))
	}
	api := &WafLogFileWriteApi{}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		t.Run(lang, func(t *testing.T) {
			resp := callI18nHandler(t, http.MethodGet, "/api/v1/logfilewrite/templatevariables", nil, lang, api.GetTemplateVariablesApi)
			var got []logfilewriter.TemplateVariable
			if err := json.Unmarshal(resp.Data, &got); err != nil {
				t.Fatalf("decode template variables: %v", err)
			}
			if len(got) != 23 {
				t.Fatalf("variables = %d, want 23", len(got))
			}
			for idx, raw := range rawVars {
				g := got[idx]
				if g.Name != raw.Name || g.Field != raw.Field {
					t.Errorf("[%d] identity changed: %+v want name=%q field=%q", idx, g, raw.Name, raw.Field)
				}
				if lang == "zh_CN" {
					if g.Desc != raw.Desc || g.Example != raw.Example {
						t.Errorf("[%d] zh changed: desc %q->%q example %q->%q", idx, raw.Desc, g.Desc, raw.Example, g.Example)
					}
					continue
				}
				wantDesc := i18n.TemplateVarDescLabel(lang, raw.Desc)
				wantExample := i18n.TemplateVarExampleLabel(lang, raw.Example)
				if g.Desc != wantDesc {
					t.Errorf("[%d] %s desc = %q, want %q", idx, lang, g.Desc, wantDesc)
				}
				if g.Example != wantExample {
					t.Errorf("[%d] %s example = %q, want %q", idx, lang, g.Example, wantExample)
				}
				if hasHanRune(g.Desc) || hasHanRune(g.Example) {
					t.Errorf("[%d] %s still has Han: desc=%q example=%q", idx, lang, g.Desc, g.Example)
				}
				if hasHanRune(raw.Desc) && g.Desc == raw.Desc {
					t.Errorf("[%d] %s desc not translated: %q", idx, lang, g.Desc)
				}
				if hasHanRune(raw.Example) && g.Example == raw.Example {
					t.Errorf("[%d] %s example not translated: %q", idx, lang, g.Example)
				}
			}
		})
	}
}

func TestBE3ThreatExcludeEffectiveRulesI18n(t *testing.T) {
	setupI18nHandlerDB(t, &model.ThreatIPExclude{})

	oldAutoLAN, oldWhitelist, oldManage, oldBots := global.GCONFIG_HOST_GUARD_AUTO_LAN, global.GCONFIG_HOST_GUARD_WHITELIST, global.GWAF_IP_WHITELIST, global.GCONFIG_THREAT_EXCLUDE_VERIFIED_BOTS
	global.GCONFIG_HOST_GUARD_AUTO_LAN = 0
	global.GCONFIG_HOST_GUARD_WHITELIST = ""
	global.GWAF_IP_WHITELIST = ""
	global.GCONFIG_THREAT_EXCLUDE_VERIFIED_BOTS = 0
	wafThreatIPExcludeService.Invalidate()
	t.Cleanup(func() {
		global.GCONFIG_HOST_GUARD_AUTO_LAN, global.GCONFIG_HOST_GUARD_WHITELIST = oldAutoLAN, oldWhitelist
		global.GWAF_IP_WHITELIST, global.GCONFIG_THREAT_EXCLUDE_VERIFIED_BOTS = oldManage, oldBots
		wafThreatIPExcludeService.Invalidate()
	})

	api := &WafThreatIPExcludeApi{}
	byLang := map[string]map[string]waf_service.EffectiveRule{}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		resp := callI18nHandler(t, http.MethodGet, "/api/v1/threatipexclude/effectiverules", nil, lang, api.EffectiveRulesApi)
		var rules []waf_service.EffectiveRule
		if err := json.Unmarshal(resp.Data, &rules); err != nil {
			t.Fatalf("%s decode rules: %v", lang, err)
		}
		if len(rules) == 0 {
			t.Fatalf("%s effective rules empty", lang)
		}
		m := make(map[string]waf_service.EffectiveRule, len(rules))
		for _, r := range rules {
			m[r.Entry] = r
		}
		byLang[lang] = m
	}

	zh := byLang["zh_CN"]
	loop, ok := zh["127.0.0.0/8"]
	if !ok {
		t.Fatalf("zh rules missing loopback 127.0.0.0/8: %+v", zh)
	}
	if loop.Reason != "环回地址" || loop.Source == "" || loop.Editable {
		t.Errorf("zh loopback rule unexpected: %+v", loop)
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		other := byLang[lang]
		if len(other) != len(zh) {
			t.Errorf("%s rule count = %d, want %d", lang, len(other), len(zh))
		}
		for entry, zr := range zh {
			or, ok := other[entry]
			if !ok {
				t.Errorf("%s missing entry %q", lang, entry)
				continue
			}
			if or.Source != zr.Source || or.Editable != zr.Editable || or.Entry != zr.Entry {
				t.Errorf("%s entry %q contract changed: %+v vs zh %+v", lang, entry, or, zr)
			}
			if hasHanRune(or.Reason) || or.Reason == "" {
				t.Errorf("%s entry %q reason empty or Han: %q", lang, entry, or.Reason)
			}
		}
		if got := other["127.0.0.0/8"].Reason; got != i18n.ThreatExcludeReasonLabel(lang, loop.Reason) {
			t.Errorf("%s loopback reason = %q, want %q", lang, got, i18n.ThreatExcludeReasonLabel(lang, loop.Reason))
		}
	}
}

func TestBE3SystemConfigOptionsI18n(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.SystemConfig{})
	const (
		dnsOptions  = "119.29.29.29|腾讯DNS,8.8.8.8|谷歌DNS"
		maskOptions = "0|关闭脱敏,1|开启脱敏"
		dnsRemark   = "DNS服务器"
		maskRemark  = "请求记录是否进行脱敏处理（1开启脱敏 0关闭脱敏）"
		dnsItem     = "dns_server"
		maskItem    = "record_log_desensitize"
	)
	rows := []model.SystemConfig{
		{
			BaseOrm:   baseorm.BaseOrm{Id: "sys-dns", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
			ItemClass: "system", Item: dnsItem, Value: "119.29.29.29", ItemType: "options", Options: dnsOptions, Remarks: dnsRemark,
		},
		{
			BaseOrm:   baseorm.BaseOrm{Id: "sys-mask", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
			ItemClass: "record", Item: maskItem, Value: "1", ItemType: "options", Options: maskOptions, Remarks: maskRemark,
		},
	}
	for _, r := range rows {
		if err := db.Create(&r).Error; err != nil {
			t.Fatalf("seed SystemConfig: %v", err)
		}
	}
	api := &WafSystemConfigApi{}
	body := map[string]interface{}{"pageIndex": 1, "pageSize": 10}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		resp := callI18nHandler(t, http.MethodPost, "/api/v1/systemconfig/list", body, lang, api.GetListApi)
		pageRows, _, _, _ := parseI18nPageRows(t, resp.Data)
		byID := i18nRowsByID(t, pageRows)
		for _, id := range []string{"sys-dns", "sys-mask"} {
			row, ok := byID[id]
			if !ok {
				t.Fatalf("%s missing row %s", lang, id)
			}
			wantOptions, wantRemark := dnsOptions, dnsRemark
			wantValue := "119.29.29.29"
			if id == "sys-mask" {
				wantOptions, wantRemark, wantValue = maskOptions, maskRemark, "1"
			}
			if got := i18nString(t, row, "value"); got != wantValue {
				t.Errorf("%s %s value = %q, want %q", lang, id, got, wantValue)
			}
			if lang == "zh_CN" {
				if got := i18nString(t, row, "options"); got != wantOptions {
					t.Errorf("zh %s options = %q, want %q", id, got, wantOptions)
				}
				if got := i18nString(t, row, "remarks"); got != wantRemark {
					t.Errorf("zh %s remarks = %q, want %q", id, got, wantRemark)
				}
				continue
			}
			gotOptions := i18nString(t, row, "options")
			wantLocalizedOptions := i18n.SystemConfigOptions(lang, wantOptions)
			if gotOptions != wantLocalizedOptions {
				t.Errorf("%s %s options = %q, want %q", lang, id, gotOptions, wantLocalizedOptions)
			}
			if hasHanRune(gotOptions) {
				t.Errorf("%s %s options has Han: %q", lang, id, gotOptions)
			}
			gotRemark := i18nString(t, row, "remarks")
			if gotRemark == wantRemark || hasHanRune(gotRemark) {
				t.Errorf("%s %s remarks not translated: %q", lang, id, gotRemark)
			}
			// values before "|" must survive byte-for-byte
			for _, pair := range strings.Split(gotOptions, ",") {
				parts := strings.SplitN(pair, "|", 2)
				if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
					t.Errorf("%s %s malformed option %q", lang, id, pair)
				}
			}
			if id == "sys-dns" {
				if !strings.Contains(gotOptions, "119.29.29.29|") || !strings.Contains(gotOptions, "8.8.8.8|") {
					t.Errorf("%s dns option values lost: %q", lang, gotOptions)
				}
			} else if !strings.Contains(gotOptions, "0|") || !strings.Contains(gotOptions, "1|") {
				t.Errorf("%s mask option values lost: %q", lang, gotOptions)
			}
		}
	}
}

func TestBE3HostGlobalLabelI18n(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.Hosts{})
	if err := db.AutoMigrate(&model.StatsSiteDay{}); err != nil {
		t.Fatalf("migrate StatsSiteDay: %v", err)
	}
	oldStatsDB := global.GWAF_LOCAL_STATS_DB
	global.GWAF_LOCAL_STATS_DB = db
	t.Cleanup(func() { global.GWAF_LOCAL_STATS_DB = oldStatsDB })

	host := model.Hosts{
		BaseOrm:     baseorm.BaseOrm{Id: "host-global", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
		Code:        "global-code",
		Host:        "全局网站",
		Port:        0,
		GLOBAL_HOST: 1,
	}
	if err := db.Create(&host).Error; err != nil {
		t.Fatalf("seed host: %v", err)
	}
	api := &WafHostAPi{}
	listBody := map[string]interface{}{"pageIndex": 1, "pageSize": 10}
	expected := map[string]string{
		"zh_CN": "全局网站",
		"en_US": "All sites (global)",
		"ru_RU": "Все сайты (глобально)",
	}
	expectedLabel := map[string]string{
		"zh_CN": "全局网站:0",
		"en_US": "All sites (global)",
		"ru_RU": "Все сайты (глобально)",
	}
	const rawPreHost = "全局网站:0"
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		t.Run("list/"+lang, func(t *testing.T) {
			resp := callI18nHandler(t, http.MethodPost, "/api/v1/wafhost/host/list", listBody, lang, api.GetListApi)
			rows, total, _, _ := parseI18nPageRows(t, resp.Data)
			if total != 1 || len(rows) != 1 {
				t.Fatalf("rows=%d total=%d, want 1", len(rows), total)
			}
			row := rows[0]
			if got := i18nString(t, row, "host"); got != expected[lang] {
				t.Errorf("%s host = %q, want %q", lang, got, expected[lang])
			}
			if got := i18nString(t, row, "code"); got != "global-code" {
				t.Errorf("%s code = %q", lang, got)
			}
			if got := i18nNumber(t, row, "port"); got != 0 {
				t.Errorf("%s port = %v", lang, got)
			}
			if got := i18nNumber(t, row, "global_host"); got != 1 {
				t.Errorf("%s global_host = %v", lang, got)
			}
			if lang != "zh_CN" && hasHanRune(i18nString(t, row, "host")) {
				t.Errorf("%s host still has Han", lang)
			}
		})
		t.Run("all/"+lang, func(t *testing.T) {
			resp := callI18nHandler(t, http.MethodGet, "/api/v1/wafhost/host/all", nil, lang, api.GetAllListApi)
			rows := be3TestDecodeSlice(t, resp.Data)
			if len(rows) != 1 {
				t.Fatalf("%s all hosts rows = %d, want 1", lang, len(rows))
			}
			row := rows[0]
			if got := be3TestString(t, row, "label"); got != expectedLabel[lang] {
				t.Errorf("%s label = %q, want %q", lang, got, expectedLabel[lang])
			}
			if got := be3TestString(t, row, "pre_host"); got != rawPreHost {
				t.Errorf("%s pre_host = %q, want raw %q", lang, got, rawPreHost)
			}
			if got := be3TestString(t, row, "value"); got != "global-code" {
				t.Errorf("%s value = %q", lang, got)
			}
			if got := i18nNumber(t, row, "global_host"); got != 1 {
				t.Errorf("%s global_host = %v", lang, got)
			}
			if lang != "zh_CN" && hasHanRune(be3TestString(t, row, "label")) {
				t.Errorf("%s label still has Han: %+v", lang, row)
			}
		})
	}
}

func TestBE3RecommendLayerProxyReasonI18n(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.Hosts{})
	host := model.Hosts{
		BaseOrm: baseorm.BaseOrm{Id: "host-proxy", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
		Code:    "host-proxy",
		Host:    "proxy.example",
		Port:    80,
		IPMode:  "proxy",
	}
	if err := db.Create(&host).Error; err != nil {
		t.Fatalf("seed proxy host: %v", err)
	}
	const zhReason = "该站点为代理模式，系统防火墙只能看到上游代理IP，封真实客户端无效，建议在WAF应用层封禁"
	api := &WafBlockIpApi{}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		t.Run(lang, func(t *testing.T) {
			resp := callI18nHandler(t, http.MethodGet, "/api/v1/wafhost/ipblock/recommendlayer?host_code=host-proxy", nil, lang, api.GetRecommendLayerApi)
			data := be3TestDecodeMap(t, resp.Data)
			if got := be3TestString(t, data, "layer"); got != "waf" {
				t.Errorf("%s layer = %q, want waf", lang, got)
			}
			reason := be3TestString(t, data, "reason")
			if lang == "zh_CN" {
				if reason != zhReason {
					t.Errorf("zh reason = %q, want %q", reason, zhReason)
				}
				return
			}
			want := i18n.FirewallRecommendReasonLabel(lang, zhReason)
			if reason != want {
				t.Errorf("%s reason = %q, want %q", lang, reason, want)
			}
			if reason == zhReason || reason == "" || hasHanRune(reason) {
				t.Errorf("%s reason not translated properly: %q", lang, reason)
			}
		})
	}
}

func TestBE3RuleVersionNameI18n(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.Rules{})
	rules := []model.Rules{
		{
			BaseOrm:         baseorm.BaseOrm{Id: "rule-init", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
			HostCode:        "host-1",
			RuleCode:        "RULE-INIT",
			RuleName:        "SQL注入防护",
			RuleVersionName: "初版",
			RuleVersion:     1,
			RuleStatus:      1,
		},
		{
			BaseOrm:         baseorm.BaseOrm{Id: "rule-user", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
			HostCode:        "host-1",
			RuleCode:        "RULE-USER",
			RuleName:        "My custom rule",
			RuleVersionName: "v2-user",
			RuleVersion:     2,
			RuleStatus:      1,
		},
	}
	for _, r := range rules {
		if err := db.Create(&r).Error; err != nil {
			t.Fatalf("seed rule: %v", err)
		}
	}
	api := &WafRuleAPi{}
	body := map[string]interface{}{"pageIndex": 1, "pageSize": 10}
	expectedVersion := map[string]string{
		"zh_CN": "初版",
		"en_US": "Initial version",
		"ru_RU": "Начальная версия",
	}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		t.Run(lang, func(t *testing.T) {
			resp := callI18nHandler(t, http.MethodPost, "/api/v1/wafhost/rule/list", body, lang, api.GetListApi)
			rows, total, _, _ := parseI18nPageRows(t, resp.Data)
			if total != 2 || len(rows) != 2 {
				t.Fatalf("rows=%d total=%d, want 2", len(rows), total)
			}
			byID := i18nRowsByID(t, rows)
			initRule := byID["rule-init"]
			if initRule == nil {
				t.Fatalf("missing rule-init: %+v", byID)
			}
			if got := i18nString(t, initRule, "rule_version_name"); got != expectedVersion[lang] {
				t.Errorf("%s init version = %q, want %q", lang, got, expectedVersion[lang])
			}
			if got := i18nString(t, initRule, "rule_code"); got != "RULE-INIT" {
				t.Errorf("%s init rule_code = %q", lang, got)
			}
			if got := i18nString(t, initRule, "rule_name"); got != "SQL注入防护" {
				t.Errorf("%s init rule_name = %q", lang, got)
			}
			userRule := byID["rule-user"]
			if userRule == nil {
				t.Fatalf("missing rule-user: %+v", byID)
			}
			if got := i18nString(t, userRule, "rule_version_name"); got != "v2-user" {
				t.Errorf("%s user version mutated: %q", lang, got)
			}
			if got := i18nString(t, userRule, "rule_code"); got != "RULE-USER" {
				t.Errorf("%s user rule_code = %q", lang, got)
			}
			if got := i18nString(t, userRule, "rule_name"); got != "My custom rule" {
				t.Errorf("%s user rule_name = %q", lang, got)
			}
			if lang != "zh_CN" && hasHanRune(i18nString(t, initRule, "rule_version_name")) {
				t.Errorf("%s init version still has Han", lang)
			}

			detailResp := callI18nHandler(t, http.MethodGet, "/api/v1/wafhost/rule/detail?code=RULE-INIT", nil, lang, api.GetDetailApi)
			detail := be3TestDecodeMap(t, detailResp.Data)
			if got := be3TestString(t, detail, "rule_version_name"); got != expectedVersion[lang] {
				t.Errorf("%s detail init version = %q, want %q", lang, got, expectedVersion[lang])
			}
			if got := be3TestString(t, detail, "rule_code"); got != "RULE-INIT" {
				t.Errorf("%s detail rule_code = %q", lang, got)
			}
			detailUserResp := callI18nHandler(t, http.MethodGet, "/api/v1/wafhost/rule/detail?code=RULE-USER", nil, lang, api.GetDetailApi)
			detailUser := be3TestDecodeMap(t, detailUserResp.Data)
			if got := be3TestString(t, detailUser, "rule_version_name"); got != "v2-user" {
				t.Errorf("%s detail user version mutated: %q", lang, got)
			}

			byHostResp := callI18nHandler(t, http.MethodPost, "/api/v1/wafhost/rule/listByHostCode", map[string]interface{}{
				"host_code": "host-1", "pageIndex": 1, "pageSize": 10,
			}, lang, api.GetListByHostCodeApi)
			byHostRows, byHostTotal, _, _ := parseI18nPageRows(t, byHostResp.Data)
			if byHostTotal != 2 || len(byHostRows) != 2 {
				t.Fatalf("%s listByHostCode rows=%d total=%d, want 2", lang, len(byHostRows), byHostTotal)
			}
			byHost := i18nRowsByID(t, byHostRows)
			hostInit := byHost["rule-init"]
			hostUser := byHost["rule-user"]
			if hostInit == nil || hostUser == nil {
				t.Fatalf("%s listByHostCode missing seeded rules: %+v", lang, byHost)
			}
			if got := i18nString(t, hostInit, "rule_version_name"); got == "" || got != expectedVersion[lang] {
				t.Errorf("%s listByHostCode init version = %q, want %q", lang, got, expectedVersion[lang])
			}
			if got := i18nString(t, hostInit, "rule_name"); got != "SQL注入防护" {
				t.Errorf("%s listByHostCode init rule_name = %q", lang, got)
			}
			if got := i18nString(t, hostUser, "rule_version_name"); got != "v2-user" {
				t.Errorf("%s listByHostCode user version mutated: %q", lang, got)
			}
			if lang != "zh_CN" && hasHanRune(i18nString(t, hostInit, "rule_version_name")) {
				t.Errorf("%s listByHostCode init version still Han", lang)
			}
		})
	}
}

func TestBE3SslBindHostsI18n(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.SslConfig{}, &model.Hosts{})
	ssl := model.SslConfig{
		BaseOrm:  baseorm.BaseOrm{Id: "ssl-1", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
		SerialNo: "SN-1",
		Domains:  "example.com",
		ValidTo:  customtype.JsonTime(time.Now().Add(48 * time.Hour)),
	}
	if err := db.Create(&ssl).Error; err != nil {
		t.Fatalf("seed ssl: %v", err)
	}
	host := model.Hosts{
		BaseOrm:   baseorm.BaseOrm{Id: "host-ssl", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
		Code:      "host-ssl",
		Host:      "全局网站",
		Port:      0,
		Ssl:       1,
		BindSslId: "ssl-1",
	}
	if err := db.Create(&host).Error; err != nil {
		t.Fatalf("seed host: %v", err)
	}
	api := &WafSslConfigApi{}
	expectedBind := map[string]string{
		"zh_CN": "全局网站:0(SSL)",
		"en_US": "All sites (global)(SSL)",
		"ru_RU": "Все сайты (глобально)(SSL)",
	}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		t.Run(lang, func(t *testing.T) {
			resp := callI18nHandler(t, http.MethodGet, "/api/v1/sslconfig/detail?id=ssl-1", nil, lang, api.GetSslConfigDetailApi)
			data := be3TestDecodeMap(t, resp.Data)
			if got := be3TestString(t, data, "serial_no"); got != "SN-1" {
				t.Errorf("%s serial_no = %q", lang, got)
			}
			if got := be3TestString(t, data, "domains"); got != "example.com" {
				t.Errorf("%s domains = %q", lang, got)
			}
			var bindHosts []string
			if err := json.Unmarshal(resp.Data, &struct {
				BindHosts *[]string `json:"bind_hosts"`
			}{BindHosts: &bindHosts}); err != nil {
				t.Fatalf("%s decode bind_hosts: %v", lang, err)
			}
			if len(bindHosts) != 1 || bindHosts[0] != expectedBind[lang] {
				t.Errorf("%s bind_hosts = %v, want [%q]", lang, bindHosts, expectedBind[lang])
			}
			if !strings.HasSuffix(bindHosts[0], "(SSL)") {
				t.Errorf("%s bind host lost (SSL) suffix: %q", lang, bindHosts[0])
			}
			if lang != "zh_CN" && (hasHanRune(bindHosts[0]) || hasHanRune(be3TestString(t, data, "expiration_info"))) {
				t.Errorf("%s bind_hosts/expiration_info still has Han: %v %q", lang, bindHosts, be3TestString(t, data, "expiration_info"))
			}
			if exp := be3TestString(t, data, "expiration_info"); exp == "" {
				t.Errorf("%s expiration_info empty", lang)
			}

			listResp := callI18nHandler(t, http.MethodPost, "/api/v1/sslconfig/list", map[string]interface{}{
				"pageIndex": 1, "pageSize": 10,
			}, lang, api.GetSslConfigListApi)
			rows, total, _, _ := parseI18nPageRows(t, listResp.Data)
			if total < 1 || len(rows) < 1 {
				t.Fatalf("%s sslconfig/list rows=%d total=%d", lang, len(rows), total)
			}
			var row map[string]interface{}
			for _, r := range rows {
				if i18nString(t, r, "id") == "ssl-1" {
					row = r
					break
				}
			}
			if row == nil {
				t.Fatalf("%s sslconfig/list missing ssl-1: %+v", lang, rows)
			}
			if got := i18nString(t, row, "serial_no"); got != "SN-1" {
				t.Errorf("%s list serial_no = %q", lang, got)
			}
			if got := i18nString(t, row, "domains"); got != "example.com" {
				t.Errorf("%s list domains = %q", lang, got)
			}
			var listBindHosts []string
			rawBind, _ := json.Marshal(row["bind_hosts"])
			if err := json.Unmarshal(rawBind, &listBindHosts); err != nil {
				t.Fatalf("%s decode list bind_hosts: %v", lang, err)
			}
			if len(listBindHosts) != 1 || listBindHosts[0] != expectedBind[lang] {
				t.Errorf("%s list bind_hosts = %v, want [%q]", lang, listBindHosts, expectedBind[lang])
			}
			if !strings.HasSuffix(listBindHosts[0], "(SSL)") {
				t.Errorf("%s list bind host lost (SSL) suffix: %q", lang, listBindHosts[0])
			}
			if exp := i18nString(t, row, "expiration_info"); exp == "" || (lang != "zh_CN" && hasHanRune(exp)) {
				t.Errorf("%s list expiration_info empty/Han: %q", lang, exp)
			}
		})
	}
}

func TestBE3AccountRemarksAndAreaI18n(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.Account{})
	accounts := []model.Account{
		{
			BaseOrm:       baseorm.BaseOrm{Id: "acc-init", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
			LoginAccount:  "admin",
			Role:          "superAdmin",
			Status:        1,
			Remarks:       "系统初始化生成",
			LastLoginArea: "内网",
		},
		{
			BaseOrm:       baseorm.BaseOrm{Id: "acc-custom", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
			LoginAccount:  "ops",
			Role:          "auditAdmin",
			Status:        1,
			Remarks:       "my admin",
			LastLoginArea: "内网",
		},
	}
	for _, a := range accounts {
		if err := db.Create(&a).Error; err != nil {
			t.Fatalf("seed account: %v", err)
		}
	}
	api := &WafAccountApi{}
	body := map[string]interface{}{"pageIndex": 1, "pageSize": 10}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		t.Run(lang, func(t *testing.T) {
			resp := callI18nHandler(t, http.MethodPost, "/api/v1/wafhost/account/list", body, lang, api.GetListApi)
			rows, total, _, _ := parseI18nPageRows(t, resp.Data)
			if total != 2 || len(rows) != 2 {
				t.Fatalf("rows=%d total=%d, want 2", len(rows), total)
			}
			byID := i18nRowsByID(t, rows)
			initAcc := byID["acc-init"]
			customAcc := byID["acc-custom"]
			if initAcc == nil || customAcc == nil {
				t.Fatalf("missing seeded account: %+v", byID)
			}
			if got := i18nString(t, initAcc, "login_account"); got != "admin" {
				t.Errorf("%s init login_account = %q", lang, got)
			}
			if got := i18nString(t, initAcc, "role"); got != "superAdmin" {
				t.Errorf("%s init role = %q", lang, got)
			}
			detailResp := callI18nHandler(t, http.MethodGet, "/api/v1/wafhost/account/detail?id=acc-init", nil, lang, api.GetDetailApi)
			detail := be3TestDecodeMap(t, detailResp.Data)
			if got := be3TestString(t, detail, "login_account"); got != "admin" {
				t.Errorf("%s detail login_account = %q", lang, got)
			}
			if got := be3TestString(t, detail, "role"); got != "superAdmin" {
				t.Errorf("%s detail role = %q", lang, got)
			}
			detRemarks := be3TestString(t, detail, "remarks")
			detArea := be3TestString(t, detail, "last_login_area")
			if detRemarks == "" {
				t.Errorf("%s detail remarks empty", lang)
			}
			if detArea == "" {
				t.Errorf("%s detail last_login_area empty", lang)
			}
			if lang == "zh_CN" {
				if detRemarks != "系统初始化生成" || detArea != "内网" {
					t.Errorf("zh detail remarks/area = %q/%q", detRemarks, detArea)
				}
			} else {
				if detRemarks == "系统初始化生成" || hasHanRune(detRemarks) || detRemarks != i18n.AccountRemarksLabel(lang, "系统初始化生成") {
					t.Errorf("%s detail remarks not translated: %q", lang, detRemarks)
				}
				if detArea == "内网" || hasHanRune(detArea) || detArea != i18n.LocationLabel(lang, "内网") {
					t.Errorf("%s detail area not translated: %q", lang, detArea)
				}
			}
			customDetailResp := callI18nHandler(t, http.MethodGet, "/api/v1/wafhost/account/detail?id=acc-custom", nil, lang, api.GetDetailApi)
			customDetail := be3TestDecodeMap(t, customDetailResp.Data)
			if got := be3TestString(t, customDetail, "remarks"); got != "my admin" {
				t.Errorf("%s detail custom remarks mutated: %q", lang, got)
			}
			if got := be3TestString(t, customDetail, "last_login_area"); got == "" || (lang != "zh_CN" && (got == "内网" || hasHanRune(got))) {
				t.Errorf("%s detail custom area not translated: %q", lang, got)
			}
			if lang == "zh_CN" {
				if got := i18nString(t, initAcc, "remarks"); got != "系统初始化生成" {
					t.Errorf("zh init remarks = %q", got)
				}
				if got := i18nString(t, initAcc, "last_login_area"); got != "内网" {
					t.Errorf("zh init area = %q", got)
				}
				if got := i18nString(t, customAcc, "remarks"); got != "my admin" {
					t.Errorf("zh custom remarks = %q", got)
				}
				return
			}
			initRemarks := i18nString(t, initAcc, "remarks")
			if initRemarks == "系统初始化生成" || hasHanRune(initRemarks) || initRemarks != i18n.AccountRemarksLabel(lang, "系统初始化生成") {
				t.Errorf("%s init remarks not translated: %q", lang, initRemarks)
			}
			initArea := i18nString(t, initAcc, "last_login_area")
			if initArea == "内网" || hasHanRune(initArea) || initArea != i18n.LocationLabel(lang, "内网") {
				t.Errorf("%s init area not translated: %q", lang, initArea)
			}
			if got := i18nString(t, customAcc, "remarks"); got != "my admin" {
				t.Errorf("%s custom remarks mutated: %q", lang, got)
			}
			if got := i18nString(t, customAcc, "login_account"); got != "ops" || i18nString(t, customAcc, "role") != "auditAdmin" {
				t.Errorf("%s custom identity changed: %+v", lang, customAcc)
			}
			if hasHanRune(i18nString(t, customAcc, "last_login_area")) {
				t.Errorf("%s custom area still has Han: %q", lang, i18nString(t, customAcc, "last_login_area"))
			}
		})
	}
}

func TestBE3AntiCCRuleDefaultsI18n(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.AntiCCRule{}, &model.Hosts{})
	host := model.Hosts{
		BaseOrm: baseorm.BaseOrm{Id: "host-cc", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
		Code:    "host-cc",
		Host:    "cc.example",
		Port:    80,
	}
	if err := db.Create(&host).Error; err != nil {
		t.Fatalf("seed host: %v", err)
	}
	rules := []model.AntiCCRule{
		{
			BaseOrm:  baseorm.BaseOrm{Id: "cc-1", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
			HostCode: "host-cc", RuleCode: "CC-000001", RuleName: "动态接口频次", Priority: 10, IsEnable: 1,
			Remarks: "排除静态资源后按IP限频，超限转人机验证",
		},
		{
			BaseOrm:  baseorm.BaseOrm{Id: "cc-2", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
			HostCode: "host-cc", RuleCode: "CC-000002", RuleName: "全站兜底", Priority: 20, IsEnable: 1,
			Remarks: "含静态资源的整站兜底阈值，仅封禁本站点",
		},
		{
			BaseOrm:  baseorm.BaseOrm{Id: "cc-3", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
			HostCode: "host-cc", RuleCode: "CC-000003", RuleName: "My rule", Priority: 30, IsEnable: 1,
			Remarks: "my custom note",
		},
	}
	for _, r := range rules {
		if err := db.Create(&r).Error; err != nil {
			t.Fatalf("seed AntiCCRule: %v", err)
		}
	}
	api := &WafAntiCCRuleApi{}
	body := map[string]interface{}{"pageIndex": 1, "pageSize": 10}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		t.Run(lang, func(t *testing.T) {
			resp := callI18nHandler(t, http.MethodPost, "/api/v1/wafhost/anticcrule/list", body, lang, api.GetListApi)
			rows, total, _, _ := parseI18nPageRows(t, resp.Data)
			if total != 3 || len(rows) != 3 {
				t.Fatalf("rows=%d total=%d, want 3", len(rows), total)
			}
			byID := i18nRowsByID(t, rows)
			for idx, raw := range rules {
				row, ok := byID[raw.Id]
				if !ok {
					t.Fatalf("%s missing rule %s", lang, raw.Id)
				}
				if got := i18nString(t, row, "host_code"); got != raw.HostCode {
					t.Errorf("%s %s host_code = %q", lang, raw.Id, got)
				}
				if got := i18nString(t, row, "rule_code"); got != raw.RuleCode {
					t.Errorf("%s %s rule_code = %q", lang, raw.Id, got)
				}
				if got := i18nNumber(t, row, "priority"); got != float64(raw.Priority) {
					t.Errorf("%s %s priority = %v", lang, raw.Id, got)
				}
				// order must be preserved (priority asc => cc-1, cc-2, cc-3)
				if got := rows[idx]["id"]; got != raw.Id {
					t.Errorf("%s order[%d] = %v, want %s", lang, idx, got, raw.Id)
				}
				gotName := i18nString(t, row, "rule_name")
				gotRemarks := i18nString(t, row, "remarks")
				if lang == "zh_CN" {
					if gotName != raw.RuleName || gotRemarks != raw.Remarks {
						t.Errorf("zh %s changed: name %q->%q remarks %q->%q", raw.Id, raw.RuleName, gotName, raw.Remarks, gotRemarks)
					}
					continue
				}
				if raw.Id == "cc-3" {
					if gotName != raw.RuleName || gotRemarks != raw.Remarks {
						t.Errorf("%s custom rule mutated: name=%q remarks=%q", lang, gotName, gotRemarks)
					}
					continue
				}
				if gotName != i18n.AntiCCRuleLabel(lang, raw.RuleName) || gotRemarks != i18n.AntiCCRuleLabel(lang, raw.Remarks) {
					t.Errorf("%s %s not translated: name=%q remarks=%q", lang, raw.Id, gotName, gotRemarks)
				}
				if gotName == raw.RuleName || gotRemarks == raw.Remarks || hasHanRune(gotName) || hasHanRune(gotRemarks) {
					t.Errorf("%s %s defaults left untranslated: name=%q remarks=%q", lang, raw.Id, gotName, gotRemarks)
				}
			}
		})
	}
}

func TestBE3CDNProviderNamesI18n(t *testing.T) {
	setupI18nHandlerDB(t, &model.CDNProvider{}, &model.Hosts{})
	api := &WafCDNIPApi{}
	type view struct {
		Provider string `json:"provider"`
		Name     string `json:"name"`
		Header   string `json:"header"`
		Tier     string `json:"tier"`
	}
	byLang := map[string]map[string]view{}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		resp := callI18nHandler(t, http.MethodGet, "/api/v1/cdnip/list", nil, lang, api.GetListApi)
		var list []view
		if err := json.Unmarshal(resp.Data, &list); err != nil {
			t.Fatalf("%s decode cdn providers: %v", lang, err)
		}
		if len(list) != 6 {
			t.Fatalf("%s providers = %d, want 6", lang, len(list))
		}
		m := make(map[string]view, len(list))
		for _, v := range list {
			m[v.Provider] = v
		}
		byLang[lang] = m
	}
	zh := byLang["zh_CN"]
	if zh["edgeone"].Name != "腾讯云 EdgeOne" || zh["aliyun"].Name != "阿里云 CDN/DCDN" {
		t.Errorf("zh provider names changed: edgeone=%q aliyun=%q", zh["edgeone"].Name, zh["aliyun"].Name)
	}
	if zh["edgeone"].Header != "EO-Connecting-IP" || zh["edgeone"].Tier != "A_auth" {
		t.Errorf("zh edgeone metadata changed: %+v", zh["edgeone"])
	}
	if zh["aliyun"].Header != "Ali-Cdn-Real-Ip" || zh["aliyun"].Tier != "A_auth" {
		t.Errorf("zh aliyun metadata changed: %+v", zh["aliyun"])
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		other := byLang[lang]
		if len(other) != len(zh) {
			t.Fatalf("%s providers=%d, want %d", lang, len(other), len(zh))
		}
		for code, zv := range zh {
			ov, ok := other[code]
			if !ok {
				t.Errorf("%s missing provider %s", lang, code)
				continue
			}
			if ov.Provider != zv.Provider || ov.Header != zv.Header || ov.Tier != zv.Tier {
				t.Errorf("%s %s metadata changed: %+v vs zh %+v", lang, code, ov, zv)
			}
			if ov.Name == "" || hasHanRune(ov.Name) {
				t.Errorf("%s %s name empty or Han: %q", lang, code, ov.Name)
			}
			if want := i18n.CDNProviderName(lang, zv.Name); ov.Name != want {
				t.Errorf("%s %s name = %q, want %q", lang, code, ov.Name, want)
			}
		}
		if other["edgeone"].Name != "Tencent Cloud EdgeOne" {
			t.Errorf("%s edgeone name = %q", lang, other["edgeone"].Name)
		}
		if other["aliyun"].Name != "Alibaba Cloud CDN/DCDN" {
			t.Errorf("%s aliyun name = %q", lang, other["aliyun"].Name)
		}
	}
}

func TestBE3FirewallCapabilityI18n(t *testing.T) {
	api := &WafFirewallIPBlockApi{}
	responses := map[string]map[string]interface{}{}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		resp := callI18nHandler(t, http.MethodGet, "/api/v1/firewall/ipblock/capability", nil, lang, api.GetCapabilityApi)
		responses[lang] = be3TestDecodeMap(t, resp.Data)
	}
	zhAvailable := be3TestBool(t, responses["zh_CN"], "available")
	zhMessage := be3TestString(t, responses["zh_CN"], "message")
	for _, lang := range []string{"en_US", "ru_RU"} {
		gotAvailable := be3TestBool(t, responses[lang], "available")
		if gotAvailable != zhAvailable {
			t.Errorf("%s available = %v, want %v", lang, gotAvailable, zhAvailable)
		}
		gotMessage := be3TestString(t, responses[lang], "message")
		if zhMessage == "" {
			if gotMessage != "" {
				t.Errorf("%s message = %q, want empty because zh message is empty", lang, gotMessage)
			}
			continue
		}
		want := localizeHostGuardReason(lang, zhMessage)
		if gotMessage != want {
			t.Errorf("%s message = %q, want %q", lang, gotMessage, want)
		}
		if gotMessage == zhMessage || hasHanRune(gotMessage) {
			t.Errorf("%s message not translated: %q", lang, gotMessage)
		}
	}

	const inner = "iptables not found"
	const zhWrapped = "当前环境无系统防火墙能力(iptables not found)，回退WAF应用层封禁"
	if got := i18n.FirewallNoCapabilityReason("zh_CN", inner); got != zhWrapped {
		t.Errorf("zh FirewallNoCapabilityReason = %q, want %q", got, zhWrapped)
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		got := i18n.FirewallNoCapabilityReason(lang, inner)
		if got == zhWrapped || got == "" || hasHanRune(got) || !strings.Contains(got, inner) {
			t.Errorf("%s FirewallNoCapabilityReason bad: %q", lang, got)
		}
	}
}

func TestBE3HostConnLabelsI18n(t *testing.T) {
	oldEnabled, oldCache := global.GCONFIG_HOST_CONN_ENABLED, global.GCONFIG_HOST_CONN_CACHE_SEC
	global.GCONFIG_HOST_CONN_ENABLED = 1
	global.GCONFIG_HOST_CONN_CACHE_SEC = 300
	wafHostConnService.InvalidateSnapshot()
	t.Cleanup(func() {
		global.GCONFIG_HOST_CONN_ENABLED, global.GCONFIG_HOST_CONN_CACHE_SEC = oldEnabled, oldCache
		wafHostConnService.InvalidateSnapshot()
	})

	// unit part: deterministic fixture covers label/location translation and immutability
	fixture := modelresp.HostConnSummary{
		Total: 7, Established: 5, Listen: 1, GuardConns: 2,
		SSHPorts: []int{22},
		TopPorts: []modelresp.HostConnPortStat{
			{Port: 22, Count: 2, IsGuard: true, Label: "SSH"},
			{Port: 8080, Count: 3, IsGuard: false, Label: "其他"},
		},
		TopIPs: []modelresp.HostConnIPStat{
			{RemoteIP: "10.0.0.5", Count: 4, Location: "内网"},
			{RemoteIP: "203.0.113.9", Count: 1, Location: "未知"},
		},
	}
	if got := localizeHostConnSummary("zh_CN", fixture); !reflect.DeepEqual(got, fixture) {
		t.Errorf("zh unit summary changed: %+v", got)
	}
	enUnit := localizeHostConnSummary("en_US", fixture)
	if enUnit.TopPorts[0].Label != "SSH" || enUnit.TopPorts[1].Label != "Other" ||
		enUnit.TopIPs[0].Location != "Local network" || enUnit.TopIPs[1].Location != "Unknown" {
		t.Errorf("en unit summary labels wrong: %+v", enUnit)
	}
	ruUnit := localizeHostConnSummary("ru_RU", fixture)
	if ruUnit.TopPorts[0].Label != "SSH" || ruUnit.TopPorts[1].Label != "Прочие" ||
		ruUnit.TopIPs[0].Location != "Локальная сеть" || ruUnit.TopIPs[1].Location != "Неизвестно" {
		t.Errorf("ru unit summary labels wrong: %+v", ruUnit)
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		got := localizeHostConnSummary(lang, fixture)
		if got.Total != fixture.Total || got.Established != fixture.Established || got.Listen != fixture.Listen || got.GuardConns != fixture.GuardConns {
			t.Errorf("%s numeric summary changed: %+v", lang, got)
		}
		if !reflect.DeepEqual(got.SSHPorts, fixture.SSHPorts) {
			t.Errorf("%s ssh ports changed: %v", lang, got.SSHPorts)
		}
		for i := range fixture.TopPorts {
			if got.TopPorts[i].Port != fixture.TopPorts[i].Port || got.TopPorts[i].Count != fixture.TopPorts[i].Count || got.TopPorts[i].IsGuard != fixture.TopPorts[i].IsGuard {
				t.Errorf("%s top port[%d] numbers changed: %+v", lang, i, got.TopPorts[i])
			}
		}
		for i := range fixture.TopIPs {
			if got.TopIPs[i].RemoteIP != fixture.TopIPs[i].RemoteIP || got.TopIPs[i].Count != fixture.TopIPs[i].Count {
				t.Errorf("%s top ip[%d] numbers changed: %+v", lang, i, got.TopIPs[i])
			}
		}
	}
	if fixture.TopPorts[1].Label != "其他" || fixture.TopIPs[0].Location != "内网" {
		t.Errorf("localizeHostConnSummary mutated source fixture: %+v", fixture)
	}

	// handler part: real /proc snapshot; assertion holds even when list is empty
	type listPage struct {
		List      []modelresp.HostConnItem  `json:"list"`
		Total     int64                     `json:"total"`
		PageIndex int                       `json:"pageIndex"`
		PageSize  int                       `json:"pageSize"`
		Summary   modelresp.HostConnSummary `json:"summary"`
	}
	api := &WafHostConnApi{}
	body := map[string]interface{}{"pageIndex": 1, "pageSize": 100}
	pages := map[string]listPage{}
	summaries := map[string]modelresp.HostConnSummary{}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		listResp := callI18nHandler(t, http.MethodPost, "/api/v1/hostconn/list", body, lang, api.GetListApi)
		var page listPage
		if err := json.Unmarshal(listResp.Data, &page); err != nil {
			t.Fatalf("%s decode hostconn list: %v", lang, err)
		}
		pages[lang] = page

		summaryResp := callI18nHandler(t, http.MethodGet, "/api/v1/hostconn/summary", nil, lang, api.GetSummaryApi)
		var summary modelresp.HostConnSummary
		if err := json.Unmarshal(summaryResp.Data, &summary); err != nil {
			t.Fatalf("%s decode hostconn summary: %v", lang, err)
		}
		summaries[lang] = summary
	}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		page := pages[lang]
		if page.PageIndex != 1 || page.PageSize != 100 || len(page.List) > 100 || page.Total < int64(len(page.List)) {
			t.Errorf("%s page metadata inconsistent: total=%d index=%d size=%d len=%d", lang, page.Total, page.PageIndex, page.PageSize, len(page.List))
		}
		if lang != "zh_CN" {
			for i, g := range page.List {
				if hasHanRune(g.Location) {
					t.Errorf("%s list[%d] location has Han: %q", lang, i, g.Location)
				}
			}
			for i, gp := range page.Summary.TopPorts {
				if hasHanRune(gp.Label) {
					t.Errorf("%s list summary top port[%d] label has Han: %q", lang, i, gp.Label)
				}
			}
			for i, gi := range page.Summary.TopIPs {
				if hasHanRune(gi.Location) {
					t.Errorf("%s list summary top ip[%d] location has Han: %q", lang, i, gi.Location)
				}
			}
		}
		summary := summaries[lang]
		if lang != "zh_CN" {
			for i, gp := range summary.TopPorts {
				if hasHanRune(gp.Label) {
					t.Errorf("%s summary top port[%d] label has Han: %q", lang, i, gp.Label)
				}
			}
			for i, gi := range summary.TopIPs {
				if hasHanRune(gi.Location) {
					t.Errorf("%s summary top ip[%d] location has Han: %q", lang, i, gi.Location)
				}
			}
		}
	}
}

func TestBE3HostConnUnavailableI18n(t *testing.T) {
	oldEnabled, oldCache := global.GCONFIG_HOST_CONN_ENABLED, global.GCONFIG_HOST_CONN_CACHE_SEC
	global.GCONFIG_HOST_CONN_ENABLED = 0
	global.GCONFIG_HOST_CONN_CACHE_SEC = 300
	wafHostConnService.InvalidateSnapshot()
	t.Cleanup(func() {
		global.GCONFIG_HOST_CONN_ENABLED, global.GCONFIG_HOST_CONN_CACHE_SEC = oldEnabled, oldCache
		wafHostConnService.InvalidateSnapshot()
	})

	const zhDisabled = "远程连接看板已在系统配置中关闭"
	expected := map[string]string{
		"zh_CN": zhDisabled,
		"en_US": "Remote connections dashboard is disabled in system configuration",
		"ru_RU": "Панель удалённых подключений отключена в системных настройках",
	}
	api := &WafHostConnApi{}
	body := map[string]interface{}{"pageIndex": 1, "pageSize": 10}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		t.Run(lang+"/list", func(t *testing.T) {
			resp := callI18nHandler(t, http.MethodPost, "/api/v1/hostconn/list", body, lang, api.GetListApi)
			var page struct {
				Summary modelresp.HostConnSummary `json:"summary"`
			}
			if err := json.Unmarshal(resp.Data, &page); err != nil {
				t.Fatalf("%s decode hostconn list: %v", lang, err)
			}
			got := page.Summary.Unavailable
			if got == "" || got != expected[lang] {
				t.Errorf("%s list unavailable = %q, want %q", lang, got, expected[lang])
			}
			if lang != "zh_CN" && (hasHanRune(got) || got == zhDisabled) {
				t.Errorf("%s list unavailable still Han/Chinese: %q", lang, got)
			}
		})
		t.Run(lang+"/summary", func(t *testing.T) {
			resp := callI18nHandler(t, http.MethodGet, "/api/v1/hostconn/summary", nil, lang, api.GetSummaryApi)
			var summary modelresp.HostConnSummary
			if err := json.Unmarshal(resp.Data, &summary); err != nil {
				t.Fatalf("%s decode hostconn summary: %v", lang, err)
			}
			got := summary.Unavailable
			if got == "" || got != expected[lang] {
				t.Errorf("%s summary unavailable = %q, want %q", lang, got, expected[lang])
			}
			if lang != "zh_CN" && (hasHanRune(got) || got == zhDisabled) {
				t.Errorf("%s summary unavailable still Han/Chinese: %q", lang, got)
			}
		})
	}
	// Ошибка сбора: переводится только префикс, текст ошибки ОС сохраняется.
	for _, lang := range []string{"en_US", "ru_RU"} {
		got := localizeHostConnSummary(lang, modelresp.HostConnSummary{Unavailable: "采集连接表失败：permission denied"}).Unavailable
		if got == "" || hasHanRune(got) || !strings.Contains(got, "permission denied") || got == "采集连接表失败：permission denied" {
			t.Errorf("%s collect-fail unavailable = %q", lang, got)
		}
	}
	if got := localizeHostConnSummary("zh_CN", modelresp.HostConnSummary{Unavailable: "采集连接表失败：permission denied"}).Unavailable; got != "采集连接表失败：permission denied" {
		t.Errorf("zh collect-fail unavailable changed: %q", got)
	}
}

func TestBE3LocalCertStatusHandlerI18n(t *testing.T) {
	t.Setenv("SamWafIDE", "1")
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatalf("chdir temp: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })

	api := &WafVpConfigApi{}
	var zhProblem string
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		resp := callI18nHandler(t, http.MethodGet, "/api/v1/ssl/localcert/status", nil, lang, api.GetLocalCertStatusApi)
		data := be3TestDecodeMap(t, resp.Data)
		problem := be3TestString(t, data, "cert_problem")
		if problem == "" {
			t.Fatalf("%s cert_problem is empty (missing cert expected)", lang)
		}
		if usable, ok := data["cert_usable"].(bool); !ok || usable {
			t.Errorf("%s cert_usable = %v, want false", lang, data["cert_usable"])
		}
		if !strings.Contains(problem, "domain.crt") {
			t.Errorf("%s cert_problem lost filename: %q", lang, problem)
		}
		if lang == "zh_CN" {
			zhProblem = problem
			if !strings.HasPrefix(problem, "读取证书文件失败(domain.crt):") || hasHanRune(problem) == false {
				t.Errorf("zh cert_problem not raw Chinese: %q", problem)
			}
			continue
		}
		if problem == zhProblem || hasHanRune(problem) || problem == "" {
			t.Errorf("%s cert_problem not translated/empty: %q", lang, problem)
		}
	}
}

func TestBE3LocalCertProblemI18n(t *testing.T) {
	const raw = "读取证书文件失败(domain.crt): open domain.crt: no such file or directory"
	if got := i18n.LocalCertProblemLabel("zh_CN", raw); got != raw {
		t.Fatalf("zh cert problem changed: %q", got)
	}
	cases := []struct {
		lang string
		want string
	}{
		{"en_US", "Failed to read certificate file (domain.crt): open domain.crt: no such file or directory"},
		{"ru_RU", "Не удалось прочитать файл сертификата (domain.crt): open domain.crt: no such file or directory"},
	}
	for _, tc := range cases {
		got := i18n.LocalCertProblemLabel(tc.lang, raw)
		if got != tc.want {
			t.Errorf("%s cert problem = %q, want %q", tc.lang, got, tc.want)
		}
		if got == raw || hasHanRune(got) {
			t.Errorf("%s cert problem not translated cleanly: %q", tc.lang, got)
		}
		if !strings.Contains(got, "domain.crt") || !strings.Contains(got, "open domain.crt: no such file or directory") {
			t.Errorf("%s cert problem lost file/OS detail: %q", tc.lang, got)
		}
	}
}

func TestBE3MiddlewareMessagesI18n(t *testing.T) {
	oldCanManage, oldOpPassword, oldLogDB := global.GWAF_CAN_APP_MANAGE, global.GWAF_APP_OP_PASSWORD, global.GWAF_LOCAL_LOG_DB
	global.GWAF_CAN_APP_MANAGE = false
	global.GWAF_APP_OP_PASSWORD = ""
	global.GWAF_LOCAL_LOG_DB = nil
	t.Cleanup(func() {
		global.GWAF_CAN_APP_MANAGE, global.GWAF_APP_OP_PASSWORD, global.GWAF_LOCAL_LOG_DB = oldCanManage, oldOpPassword, oldLogDB
	})

	invoke := func(t *testing.T, handler gin.HandlerFunc, lang string) (int, map[string]interface{}) {
		t.Helper()
		gin.SetMode(gin.TestMode)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/app/test", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-Lang", lang)
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = req
		handler(c)
		var body map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s decode middleware response %q: %v", lang, rec.Body.String(), err)
		}
		return rec.Code, body
	}

	const zhManage = "应用管理功能未开启，请在 conf/config.yml 中设置 application_manage: true 后重启"
	const zhOp = "应用操作密码错误或未设置"
	manageExpected := map[string]string{
		"zh_CN": zhManage,
		"en_US": i18n.AppManageDisabledMessage("en_US"),
		"ru_RU": i18n.AppManageDisabledMessage("ru_RU"),
	}
	opExpected := map[string]string{
		"zh_CN": zhOp,
		"en_US": i18n.AppOperationPasswordMessage("en_US"),
		"ru_RU": i18n.AppOperationPasswordMessage("ru_RU"),
	}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		t.Run("manage/"+lang, func(t *testing.T) {
			status, body := invoke(t, middleware.AppManageEnabled(), lang)
			if status != http.StatusForbidden {
				t.Errorf("status = %d, want 403", status)
			}
			if got := i18nNumber(t, body, "code"); got != 403 {
				t.Errorf("code = %v, want 403", got)
			}
			msg := i18nString(t, body, "msg")
			if msg != manageExpected[lang] {
				t.Errorf("%s msg = %q, want %q", lang, msg, manageExpected[lang])
			}
			if lang == "zh_CN" {
				if msg != zhManage {
					t.Errorf("zh msg = %q, want raw %q", msg, zhManage)
				}
			} else if msg == zhManage || msg == "" || hasHanRune(msg) {
				t.Errorf("%s msg not translated: %q", lang, msg)
			}
		})
		t.Run("oppassword/"+lang, func(t *testing.T) {
			status, body := invoke(t, middleware.AppOpPasswordRequired(), lang)
			if status != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401", status)
			}
			if got := i18nNumber(t, body, "code"); got != -2 {
				t.Errorf("code = %v, want -2", got)
			}
			msg := i18nString(t, body, "msg")
			if msg != opExpected[lang] {
				t.Errorf("%s msg = %q, want %q", lang, msg, opExpected[lang])
			}
			if lang == "zh_CN" {
				if msg != zhOp {
					t.Errorf("zh msg = %q, want raw %q", msg, zhOp)
				}
			} else if msg == zhOp || msg == "" || hasHanRune(msg) {
				t.Errorf("%s msg not translated: %q", lang, msg)
			}
		})
	}
	if i18n.AppManageDisabledMessage("en_US") == i18n.AppManageDisabledMessage("ru_RU") {
		t.Error("en/ru AppManageDisabledMessage are identical")
	}
	if i18n.AppOperationPasswordMessage("en_US") == i18n.AppOperationPasswordMessage("ru_RU") {
		t.Error("en/ru AppOperationPasswordMessage are identical")
	}
}
