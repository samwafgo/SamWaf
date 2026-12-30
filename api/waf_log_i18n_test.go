package api

import (
	"SamWaf/innerbean"
	"SamWaf/model"
	modelresp "SamWaf/model/response"
	"SamWaf/utils"
	"reflect"
	"strings"
	"testing"
)

func TestLocalizeWebLogForAPI(t *testing.T) {
	raw := innerbean.WebLog{
		METHOD: "GET", URL: "https://example.test/", HEADER: "Authorization: Bearer secret-token-123\r\nUser-Agent: curl",
		RULE: "目录穿越漏洞", ACTION: "阻止", STATUS: "阻止访问",
		GUEST_IDENTIFICATION: "可疑用户", COUNTRY: "俄罗斯", PROVINCE: "浙江省",
		BODY: "【已脱敏】token=[MASKED]",
	}

	zh := LocalizeWebLogForAPI(utils.LangZH, raw)
	if !reflect.DeepEqual(zh, raw) {
		t.Fatalf("zh_CN row must be byte-for-byte unchanged: %+v", zh)
	}

	cases := []struct {
		lang     string
		country  string
		province string
		prefix   string
		rule     string
	}{
		{utils.LangEN, "Russia", "Zhejiang", "[Redacted]", "Directory traversal vulnerability"},
		{utils.LangRU, "Россия", "Чжэцзян", "【Скрыто】", "Уязвимость обхода каталога"},
	}
	for _, tc := range cases {
		got := LocalizeWebLogForAPI(tc.lang, raw)
		if got.RULE_RAW != raw.RULE || got.ACTION_RAW != raw.ACTION {
			t.Fatalf("%s raw fields: rule_raw=%q action_raw=%q", tc.lang, got.RULE_RAW, got.ACTION_RAW)
		}
		if got.RULE != tc.rule {
			t.Fatalf("%s rule = %q, want %q", tc.lang, got.RULE, tc.rule)
		}
		assertNoHanDeep(t, tc.lang+" rule", got.RULE)
		assertNoHanDeep(t, tc.lang+" action", got.ACTION)
		assertNoHanDeep(t, tc.lang+" status", got.STATUS)
		assertNoHanDeep(t, tc.lang+" guest", got.GUEST_IDENTIFICATION)
		if got.ACTION_CODE != "block" {
			t.Fatalf("%s action_code = %q", tc.lang, got.ACTION_CODE)
		}
		if got.COUNTRY != tc.country || got.PROVINCE != tc.province {
			t.Fatalf("%s geo = %q/%q, want %q/%q", tc.lang, got.COUNTRY, got.PROVINCE, tc.country, tc.province)
		}
		if got.BODY != tc.prefix+"token=[MASKED]" {
			t.Fatalf("%s body = %q", tc.lang, got.BODY)
		}
		if strings.Contains(got.BODY, "secret-token-123") {
			t.Fatalf("%s body leaked secret", tc.lang)
		}
		out := GenerateRawHTTPRequest(got)
		if strings.Contains(out, "secret-token-123") {
			t.Fatalf("%s raw HTTP leaked secret: %q", tc.lang, out)
		}
		if !strings.Contains(out, "Authorization: [MASKED]") || !strings.Contains(out, tc.prefix+"token=[MASKED]") {
			t.Fatalf("%s masking/prefix broken: %q", tc.lang, out)
		}
	}
}

func TestLocalizeWebLogRowsForAPI(t *testing.T) {
	rows := []innerbean.WebLog{{RULE: "SQL注入", ACTION: "放行"}, {RULE: "XSS跨站注入", ACTION: "阻止"}}
	before := append([]innerbean.WebLog(nil), rows...)
	LocalizeWebLogRowsForAPI(utils.LangZH, rows)
	if !reflect.DeepEqual(rows, before) {
		t.Fatal("zh_CN rows changed")
	}
	LocalizeWebLogRowsForAPI(utils.LangEN, rows)
	for _, r := range rows {
		assertNoHanDeep(t, "rows rule", r.RULE)
		assertNoHanDeep(t, "rows action", r.ACTION)
		if r.RULE_RAW == "" || r.ACTION_RAW == "" || r.ACTION_CODE == "" {
			t.Fatalf("raw/code fields missing: %+v", r)
		}
	}
}

func TestLocalizeIPTagsForAPI(t *testing.T) {
	all := []model.AllIPTag{{Label: "SQL注入 (12)", Value: "SQL注入", Count: 12}}
	en := LocalizeAllIPTagsForAPI(utils.LangEN, all)
	if en[0].Value != "SQL注入" {
		t.Fatalf("value must stay raw: %+v", en[0])
	}
	assertNoHanDeep(t, "alliptag label", en[0].Label)
	if en[0].Label != "SQL injection (12)" {
		t.Fatalf("label = %q", en[0].Label)
	}
	zh := LocalizeAllIPTagsForAPI(utils.LangZH, all)
	if !reflect.DeepEqual(zh, all) {
		t.Fatalf("zh tags changed: %+v", zh)
	}

	attacks := []model.AttackIPTag{{IP: "1.2.3.4", IpTotalTag: "目录穿越漏洞,SQL注入"}}
	LocalizeAttackIPTagsForAPI(utils.LangRU, attacks)
	assertNoHanDeep(t, "attack ip tags", attacks[0].IpTotalTag)
	if !strings.Contains(attacks[0].IpTotalTag, ", ") {
		t.Fatalf("separator lost: %q", attacks[0].IpTotalTag)
	}
	zhAttacks := []model.AttackIPTag{{IP: "1.2.3.4", IpTotalTag: "目录穿越漏洞,SQL注入"}}
	LocalizeAttackIPTagsForAPI(utils.LangZH, zhAttacks)
	if zhAttacks[0].IpTotalTag != "目录穿越漏洞,SQL注入" {
		t.Fatalf("zh attack tags changed: %q", zhAttacks[0].IpTotalTag)
	}
}

func TestLocalizeWafIPStatsForAPI(t *testing.T) {
	data := modelresp.WafIPStats{
		AttackIPOfRange: []model.StatsIPCountMore{{
			IP: "1.2.3.4", IPBelong: "俄罗斯", Count: 3,
			IPTag: []model.IPTag{{IP: "1.2.3.4", IPTag: "SQL注入", Cnt: 2}},
		}},
	}
	zh := localizeWafIPStatsForAPI(utils.LangZH, data)
	if got, ok := zh.(modelresp.WafIPStats); !ok || len(got.AttackIPOfRange) != 1 {
		t.Fatalf("zh must return original struct, got %T", zh)
	}
	out := localizeWafIPStatsForAPI(utils.LangEN, data)
	ginH, ok := out.(map[string]interface{})
	if !ok {
		t.Fatalf("expected gin.H map, got %T", out)
	}
	rows, ok := ginH["AttackIPOfRange"].([]interface{})
	if !ok || len(rows) != 1 {
		t.Fatalf("AttackIPOfRange = %#v", ginH["AttackIPOfRange"])
	}
	row := rows[0].(map[string]interface{})
	if row["ip_belong"] != "Russia" {
		t.Fatalf("ip_belong = %v", row["ip_belong"])
	}
	tags := row["ip_tags"].([]interface{})
	tag := tags[0].(map[string]interface{})
	if tag["ip_tag_raw"] != "SQL注入" || tag["ip_tag"] != "SQL injection" {
		t.Fatalf("tag = %#v", tag)
	}
}
