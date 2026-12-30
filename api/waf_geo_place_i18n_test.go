package api

import (
	"SamWaf/innerbean"
	"SamWaf/iplocation"
	"SamWaf/model"
	"testing"
)

func TestIPLookupCityDistrictNoHanAndZhExact(t *testing.T) {
	result := &iplocation.IPLocationResult{
		Country: "中国", Region: "华东", Province: "浙江省", City: "杭州市",
		ISP: "阿里云", District: "西湖区",
	}
	zh := buildIPLookupResponse("zh_CN", "223.5.5.5", "IPv4", "ip2region", "legacy", result, "CN", false)
	if zh["city"] != "杭州市" || zh["province"] != "浙江省" || zh["district"] != "西湖区" || zh["isp"] != "阿里云" {
		t.Fatalf("zh lookup fields changed: %+v", zh)
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		resp := buildIPLookupResponse(lang, "223.5.5.5", "IPv4", "ip2region", "legacy", result, "CN", false)
		assertNoHanDeep(t, lang+" lookup", resp)
	}
	if result.City != "杭州市" || result.District != "西湖区" {
		t.Fatalf("original result mutated: %+v", result)
	}

	cityResult := &iplocation.IPLocationResult{Country: "英国", Province: "英格兰", City: "伦敦", ISP: "未知"}
	for _, lang := range []string{"en_US", "ru_RU"} {
		resp := buildIPLookupResponse(lang, "1.2.3.4", "IPv4", "ip2region", "legacy", cityResult, "GB", false)
		assertNoHanDeep(t, lang+" london lookup", resp)
	}
}

func TestLocalizeWebLogCityAndProvince(t *testing.T) {
	rows := []innerbean.WebLog{
		{PROVINCE: "浙江省", CITY: "杭州市", COUNTRY: "中国", COUNTRY_CODE: "CN"},
		{CITY: "伦敦", COUNTRY: "英国", COUNTRY_CODE: "GB"},
		{CITY: "不存在城市名某某", COUNTRY: "内网"},
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		for _, row := range rows {
			got := LocalizeWebLogForAPI(lang, row)
			assertNoHanDeep(t, lang+" weblog", map[string]string{
				"COUNTRY": got.COUNTRY, "PROVINCE": got.PROVINCE, "CITY": got.CITY,
			})
		}
	}
	zh := LocalizeWebLogForAPI("zh_CN", rows[0])
	if zh.PROVINCE != "浙江省" || zh.CITY != "杭州市" || zh.COUNTRY != "中国" {
		t.Errorf("zh weblog geo changed: %+v", zh)
	}

	// batch path must apply the exact same logic
	batch := append([]innerbean.WebLog(nil), rows...)
	LocalizeWebLogRowsForAPI("ru_RU", batch)
	for i, r := range batch {
		single := LocalizeWebLogForAPI("ru_RU", rows[i])
		if r.CITY != single.CITY || r.PROVINCE != single.PROVINCE || r.COUNTRY != single.COUNTRY {
			t.Errorf("batch differs from single at %d: %+v vs %+v", i, r, single)
		}
	}
}

func TestLocalizeAccessAndRuleGeoFields(t *testing.T) {
	sessions := []model.AccessSession{{Country: "中国", City: "杭州市"}, {Country: "英国", City: "伦敦"}}
	audits := []model.SecurityAuditLog{{Country: "中国", City: "杭州市"}, {Country: "英国", City: "伦敦"}}
	for _, lang := range []string{"en_US", "ru_RU"} {
		ls := localizeAccessSessionsForAPI(lang, sessions)
		la := localizeSecurityAuditLogsForAPI(lang, audits)
		for i := range ls {
			assertNoHanDeep(t, lang+" access session", ls[i])
			assertNoHanDeep(t, lang+" access audit", la[i])
		}
		if ls[0].City != la[0].City || ls[0].City == "" {
			t.Errorf("expected translated non-empty city, got %q", ls[0].City)
		}
	}
	if sessions[0].City != "杭州市" || audits[0].City != "杭州市" {
		t.Errorf("input slices mutated: %v %v", sessions[0], audits[0])
	}
	if zh := localizeAccessSessionsForAPI("zh_CN", sessions); zh[0].City != "杭州市" || zh[0].Country != "中国" {
		t.Errorf("zh access session changed: %+v", zh[0])
	}
	if zh := localizeSecurityAuditLogsForAPI("zh_CN", audits); zh[0].City != "杭州市" || zh[0].Country != "中国" {
		t.Errorf("zh audit changed: %+v", zh[0])
	}
}
