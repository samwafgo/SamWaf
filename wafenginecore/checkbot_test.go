package wafenginecore

import (
	"SamWaf/cache"
	"SamWaf/enums"
	"SamWaf/global"
	"SamWaf/innerbean"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCheckBot_NormalCacheDoesNotPoisonBingbot(t *testing.T) {
	oldCache := global.GCACHE_WAFCACHE
	global.GCACHE_WAFCACHE = cache.InitWafCache()
	defer func() { global.GCACHE_WAFCACHE = oldCache }()

	waf := &WafEngine{}
	bingIP := "40.77.167.25"

	// 1. 同一个微软出口 IP 先带着普通浏览器 UA 访问，被写入 CACHE_DNS_NORMAL_IP
	reqNormal := httptest.NewRequest(http.MethodGet, "http://xxxx.com/", nil)
	logNormal := &innerbean.WebLog{
		SRC_IP:     bingIP,
		USER_AGENT: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
	}
	waf.CheckBot(reqNormal, logNormal, nil, nil, nil)
	if logNormal.IsBot != 0 {
		t.Fatalf("普通 UA 不应判为爬虫: %+v", logNormal)
	}
	if !global.GCACHE_WAFCACHE.IsKeyExist(enums.CACHE_DNS_NORMAL_IP + bingIP) {
		t.Fatalf("普通 UA 请求后应写入 CACHE_DNS_NORMAL_IP")
	}

	// 2. 紧接着同一个 IP 带着 bingbot/2.0 与 BingPreview 访问，绝不能被正常缓存短路！
	for _, ua := range []string{
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) BingPreview/1.0b",
	} {
		reqBot := httptest.NewRequest(http.MethodGet, "http://xxxx.com/BingSiteAuth.xml", nil)
		logBot := &innerbean.WebLog{
			SRC_IP:     bingIP,
			USER_AGENT: ua,
		}
		res := waf.CheckBot(reqBot, logBot, nil, nil, nil)
		if res.IsBlock {
			t.Fatalf("官方 Bingbot 不应被拦截: %+v", res)
		}
		if logBot.IsBot != 1 || logBot.BotVerifyStrong != 1 || logBot.RISK_LEVEL != 0 || logBot.GUEST_IDENTIFICATION != "Bing爬虫" {
			t.Fatalf("UA=%q 期望强验证通过(IsBot=1,BotVerifyStrong=1,Bing爬虫)，实际 IsBot=%d Strong=%d Risk=%d Guest=%q",
				ua, logBot.IsBot, logBot.BotVerifyStrong, logBot.RISK_LEVEL, logBot.GUEST_IDENTIFICATION)
		}
	}

	// 3. 即使之前写过旧的「查询超时」负缓存，官方 CIDR 仍应 0ms 强验证直通
	global.GCACHE_WAFCACHE.SetWithTTl(enums.CACHE_DNS_BOT_IP+bingIP, "corrupted", time.Minute)
	logBot2 := &innerbean.WebLog{
		SRC_IP:     bingIP,
		USER_AGENT: "Mozilla/5.0 (compatible; adidxbot/2.0)",
	}
	waf.CheckBot(httptest.NewRequest(http.MethodGet, "http://xxxx.com/", nil), logBot2, nil, nil, nil)
	if logBot2.IsBot != 1 || logBot2.BotVerifyStrong != 1 {
		t.Fatalf("官方 CIDR 应绕过旧 DNS 负缓存直接强验证通过: %+v", logBot2)
	}
}
