package waf_service

import (
	"SamWaf/global"
	"SamWaf/wafenginecore/ipset"
	"net"
	"net/netip"
	"testing"
)

func TestThreatExcludeVerifiedBotsAndSupernetDeduction(t *testing.T) {
	oldFlag := global.GCONFIG_THREAT_EXCLUDE_VERIFIED_BOTS
	defer func() {
		global.GCONFIG_THREAT_EXCLUDE_VERIFIED_BOTS = oldFlag
	}()

	// 模拟 USTC 威胁情报原始快照：
	// - 40.77.167.25（必应官方单 IP，落在 40.77.167.0/24）
	// - 52.167.144.0/24（必应官方整段）
	// - 40.77.166.0/23（超网：同时覆盖 40.77.166.0/24 非必应 + 40.77.167.0/24 必应官方段）
	// - 185.220.101.42（真实恶意肉鸡 IP）
	rawSnapshot := []string{
		"40.77.167.25",
		"52.167.144.0/24",
		"40.77.166.0/23",
		"185.220.101.42",
	}

	// 构造含官方爬虫段的 ExcludeSet
	global.GCONFIG_THREAT_EXCLUDE_VERIFIED_BOTS = 1
	p1 := netip.MustParsePrefix("40.77.167.0/24")
	p2 := netip.MustParsePrefix("52.167.144.0/24")
	pat1, _ := ipset.ParsePatternLenient(p1.String())
	pat2, _ := ipset.ParsePatternLenient(p2.String())
	set := &ExcludeSet{
		entries: []excludeEntry{
			{Raw: p1.String(), Reason: ThreatExcludeReasonVerifiedBot, pat: pat1, exact: true},
			{Raw: p2.String(), Reason: ThreatExcludeReasonVerifiedBot, pat: pat2, exact: true},
		},
		botPrefixes: []netip.Prefix{p1, p2},
		fast:        ipset.BuildMatchSet([]string{p1.String(), p2.String()}),
	}

	res := set.Filter(rawSnapshot)
	if res.Excluded != 3 {
		t.Fatalf("期望剔除/扣减 3 条（单IP + /24 + 超网/23），实际 Excluded=%d, Effective=%v", res.Excluded, res.Effective)
	}

	// 编译过滤后的有效集，验证每个 IP 的真实拦截结果
	effMatch := ipset.BuildMatchSet(res.Effective)
	if effMatch.Contains(net.ParseIP("40.77.167.25")) {
		t.Fatalf("真必应 IP 40.77.167.25 不应再命中威胁情报黑名单，Effective=%v", res.Effective)
	}
	if effMatch.Contains(net.ParseIP("52.167.144.88")) {
		t.Fatalf("真必应 /24 段内 IP 不应再命中威胁情报黑名单，Effective=%v", res.Effective)
	}
	if !effMatch.Contains(net.ParseIP("40.77.166.10")) {
		t.Fatalf("超网 40.77.166.0/23 扣减掉必应 40.77.167.0/24 后，非必应部分 40.77.166.10 仍应保持拦截，Effective=%v", res.Effective)
	}
	if !effMatch.Contains(net.ParseIP("185.220.101.42")) {
		t.Fatalf("真实恶意肉鸡 185.220.101.42 必须保持拦截，Effective=%v", res.Effective)
	}
}
