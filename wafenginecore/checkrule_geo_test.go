package wafenginecore

import (
	"SamWaf/innerbean"
	"testing"
)

// 地区封禁没有独立模块，走的是自定义规则。地区库缺失时 COUNTRY 会是"未知"，
// `MF.COUNTRY != "中国"` 恒成立，会把访客整片误杀。这批用例锁住"地区不可判定即放行"的语义。

func TestIsGeoRule(t *testing.T) {
	cases := []struct {
		name string
		grl  string
		want bool
	}{
		{"COUNTRY 比较", `rule R1 "x" { when MF.COUNTRY != "中国" then RF.Deny(); }`, true},
		{"COUNTRY_CODE 比较", `rule R1 "x" { when MF.COUNTRY_CODE != "CN" then RF.Deny(); }`, true},
		{"RF.MatchCountry 调用", `rule R1 "x" { when RF.MatchCountry(MF.COUNTRY_CODE, "CN") == false then RF.Deny(); }`, true},
		{"RF.MatchProvince 调用", `rule R1 "x" { when RF.MatchProvince(MF.COUNTRY_CODE, MF.PROVINCE, "广东") == true then RF.Deny(); }`, true},
		{"PROVINCE 比较", `rule R1 "x" { when MF.PROVINCE == "广东" then RF.Deny(); }`, true},
		{"CITY 比较", `rule R1 "x" { when MF.CITY == "深圳" then RF.Allow(); }`, true},
		{"带空格的写法", `rule R1 "x" { when MF . COUNTRY != "中国" then RF.Deny(); }`, true},
		{"组合条件里含地区", `rule R1 "x" { when MF.COUNTRY != "中国" && MF.URL.HasPrefix("/login") == true then RF.Deny(); }`, true},
		{"与地区无关", `rule R1 "x" { when MF.URL == "/admin" then RF.Deny(); }`, false},
		// 规则描述/字符串字面量里出现 COUNTRY 只是文字，不是条件，不能算地区规则
		{"字符串里出现COUNTRY", `rule R1 "按 COUNTRY 统计" { when MF.URL == "/x?a=MF.COUNTRY" then RF.Deny(); }`, false},
		{"前缀不完整不算", `rule R1 "x" { when MF.COUNTRYCODE == "CN" then RF.Deny(); }`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := isGeoRule(c.grl); got != c.want {
				t.Fatalf("isGeoRule=%v want=%v\n%s", got, c.want, c.grl)
			}
		})
	}
}

// 地区不可判定时，"拦截海外访问"这条官方模板规则必须不生效（放行）
func TestGeoUnresolvedDropsOverseasDenyRule(t *testing.T) {
	rh := buildRuleHelper(t, `
rule Rtest001 "拦截海外访问" salience 10 {
    when MF.COUNTRY != "中国"
    then RF.Deny();
}`)

	// 地区可判定：正常命中并拦截
	logResolved := &innerbean.WebLog{URL: "/", COUNTRY: "未知", GeoUnresolved: false}
	if res := matchRules(rh, logResolved, ""); !res.Matched {
		t.Fatal("地区可判定时应命中拦截规则")
	}

	// 地区不可判定：同样的请求必须不再命中
	logUnresolved := &innerbean.WebLog{URL: "/", COUNTRY: "未知", GeoUnresolved: true}
	if res := matchRules(rh, logUnresolved, ""); res.Matched {
		t.Fatalf("地区不可判定时应放行，却命中了: %s", res.Title)
	}
}

// 剔除只针对地区规则，非地区规则不受影响
func TestGeoUnresolvedKeepsNonGeoRule(t *testing.T) {
	rh := buildRuleHelper(t, `
rule Rtest001 "拦截后台路径" salience 10 {
    when MF.URL == "/admin"
    then RF.Deny();
}`)

	log := &innerbean.WebLog{URL: "/admin", COUNTRY: "未知", GeoUnresolved: true}
	if res := matchRules(rh, log, ""); !res.Matched {
		t.Fatal("非地区规则不应被地区标志位影响")
	}
}

// 地区放行规则也一并剔除：语义是"这条规则这次不参与判定"，
// 而不是"这次判成了放行"——否则会反过来让本该被别的规则拦下的请求溜过去。
func TestGeoUnresolvedDropsGeoAllowRuleToo(t *testing.T) {
	rh := buildRuleHelper(t, `
rule Rtest001 "国内放行" salience 10 {
    when MF.COUNTRY == "未知"
    then RF.Allow();
}`)

	log := &innerbean.WebLog{URL: "/", COUNTRY: "未知", GeoUnresolved: true}
	if res := matchRules(rh, log, ""); res.Matched {
		t.Fatalf("地区不可判定时地区放行规则也应剔除，却命中了: %s", res.Title)
	}
}

func TestGeoRuleExcludePrivateIP(t *testing.T) {
	rh := buildRuleHelper(t, `
rule Rtest002 "拦截海外访问(排除内网)" salience 10 {
    when MF.COUNTRY != "中国" && RF.IsPrivateIP(MF.SRC_IP) == false
    then RF.Deny();
}`)

	if res := matchRules(rh, &innerbean.WebLog{URL: "/", SRC_IP: "192.168.1.10", COUNTRY: "内网"}, ""); res.Matched {
		t.Fatalf("内网 IP 应被排除，却命中了: %s", res.Title)
	}
	if res := matchRules(rh, &innerbean.WebLog{URL: "/", SRC_IP: "223.5.5.5", COUNTRY: "中国"}, ""); res.Matched {
		t.Fatalf("中国公网 IP 应放行，却命中了: %s", res.Title)
	}
	if res := matchRules(rh, &innerbean.WebLog{URL: "/", SRC_IP: "8.8.8.8", COUNTRY: "美国"}, ""); !res.Matched {
		t.Fatal("境外公网 IP 应命中拦截规则")
	}
}

func TestGeoRuleCountryCodeAndMatchFuncs(t *testing.T) {
	rh := buildRuleHelper(t, `
rule Rtest003 "按ISO国家码拦截非中国公网" salience 10 {
    when MF.COUNTRY_CODE != "CN" && RF.IsPrivateIP(MF.SRC_IP) == false
    then RF.Deny();
}`)

	// 内网 IP 不应拦截
	if res := matchRules(rh, &innerbean.WebLog{URL: "/", SRC_IP: "10.0.0.5", COUNTRY: "内网", COUNTRY_CODE: ""}, ""); res.Matched {
		t.Fatalf("内网 IP 应放行，却命中了: %s", res.Title)
	}
	// 中国公网 IP（无论 IP 库语言是中文还是英文，只要 COUNTRY_CODE=CN 即放行）
	if res := matchRules(rh, &innerbean.WebLog{URL: "/", SRC_IP: "223.5.5.5", COUNTRY: "China", COUNTRY_CODE: "CN"}, ""); res.Matched {
		t.Fatalf("COUNTRY_CODE=CN 应放行，却命中了: %s", res.Title)
	}
	// 境外公网 IP 命中拦截
	if res := matchRules(rh, &innerbean.WebLog{URL: "/", SRC_IP: "8.8.8.8", COUNTRY: "United States", COUNTRY_CODE: "US"}, ""); !res.Matched {
		t.Fatal("COUNTRY_CODE=US 应命中拦截规则")
	}
	// 地区不可判定时，COUNTRY_CODE 规则同样必须安全放行
	if res := matchRules(rh, &innerbean.WebLog{URL: "/", SRC_IP: "8.8.8.8", COUNTRY: "未知", COUNTRY_CODE: "", GeoUnresolved: true}, ""); res.Matched {
		t.Fatalf("地区不可判定时 COUNTRY_CODE 规则应放行，却命中了: %s", res.Title)
	}

	// RF.MatchCountry 兼容 ISO 码及中/英/俄国家名
	rhCountry := buildRuleHelper(t, `
rule Rtest004 "MatchCountry 兼容多语言" salience 10 {
    when RF.MatchCountry(MF.COUNTRY, "RU") == true || RF.MatchCountry(MF.COUNTRY_CODE, "Россия") == true
    then RF.Deny();
}`)
	for _, sample := range []*innerbean.WebLog{
		{URL: "/", COUNTRY: "俄罗斯", COUNTRY_CODE: ""},
		{URL: "/", COUNTRY: "Russia", COUNTRY_CODE: ""},
		{URL: "/", COUNTRY: "Россия", COUNTRY_CODE: ""},
		{URL: "/", COUNTRY: "", COUNTRY_CODE: "RU"},
	} {
		if res := matchRules(rhCountry, sample, ""); !res.Matched {
			t.Fatalf("MatchCountry 未命中样本 %+v", sample)
		}
	}
	if res := matchRules(rhCountry, &innerbean.WebLog{URL: "/", COUNTRY: "中国", COUNTRY_CODE: "CN"}, ""); res.Matched {
		t.Fatal("MatchCountry 不应误命中中国")
	}

	// RF.MatchProvince 兼容中国省简称/全称/拼音
	rhProv := buildRuleHelper(t, `
rule Rtest005 "MatchProvince 兼容别名" salience 10 {
    when RF.MatchProvince(MF.COUNTRY_CODE, MF.PROVINCE, "广东") == true
    then RF.Deny();
}`)
	for _, prov := range []string{"广东", "广东省", "Guangdong"} {
		if res := matchRules(rhProv, &innerbean.WebLog{URL: "/", COUNTRY_CODE: "CN", PROVINCE: prov}, ""); !res.Matched {
			t.Fatalf("MatchProvince 未命中省份 %q", prov)
		}
	}
	if res := matchRules(rhProv, &innerbean.WebLog{URL: "/", COUNTRY_CODE: "CN", PROVINCE: "浙江"}, ""); res.Matched {
		t.Fatal("MatchProvince 不应误命中浙江")
	}
}
