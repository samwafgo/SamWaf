package wafenginecore

import (
	"SamWaf/enums"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model/detection"
	"SamWaf/model/wafenginmodel"
	"SamWaf/wafbot"
	"net/http"
	"net/url"
	"time"
)

// botDNSFailCacheSeconds 「查询超时 / 查询失败」这类结果的负缓存时长。
//
// 这类结果原先完全不入缓存，导致 DNS 查不通的 IP 每来一个请求就重查一次；
// 补上正向解析后就是每请求两次查询。用一个远短于正常结果的 TTL 缓存它：
// 太长会把一次 DNS 抖动的错误结论锁住很久，不存则等于持续空转。
const botDNSFailCacheSeconds = 60

// isDNSUncertain 判断是不是「没查出结论」的那两种结果
func isDNSUncertain(name string) bool {
	return name == "查询超时" || name == "查询失败"
}

// IdentifyBot 只读执行爬虫身份识别并将结论写入 weblogbean（不执行任何阻断动作）。
// 与 CheckBot 的伪爬虫拦截处置解耦，使得无论 rule_chain_mode 为默认编排还是规则优先编排，
// 自定义规则的 IsSafeBot() 与规则级安全蜘蛛豁免均能拿到准确的身份结论，且单请求仅执行一次。
func (waf *WafEngine) IdentifyBot(r *http.Request, weblogbean *innerbean.WebLog) {
	if weblogbean == nil || weblogbean.BotIdentified {
		return
	}
	weblogbean.BotIdentified = true

	// 先判断 UA 是否命中已启用爬虫关键字，避免同一出口 IP 先发普通请求被写入
	// CACHE_DNS_NORMAL_IP 后，后续真爬虫请求被缓存短路跳过识别。
	isPotentialBotUA := wafbot.MatchAnyBotUA(weblogbean.USER_AGENT)
	if !isPotentialBotUA {
		if global.GCACHE_WAFCACHE != nil {
			if global.GCACHE_WAFCACHE.IsKeyExist(enums.CACHE_DNS_NORMAL_IP + weblogbean.SRC_IP) {
				return
			}
			global.GCACHE_WAFCACHE.SetWithTTl(enums.CACHE_DNS_NORMAL_IP+weblogbean.SRC_IP, weblogbean.SRC_IP, time.Duration(global.GCONFIG_RECORD_DNS_NORMAL_EXPIRE_HOURS)*time.Hour)
		}
		return
	}

	// 优先走内存官方/手动 CIDR 匹配（0ms、免 DNS、不受旧 DNS 超时/失败缓存影响）
	if cidrResult, ok := wafbot.MatchByCIDROnly(weblogbean.USER_AGENT, weblogbean.SRC_IP); ok {
		weblogbean.IsBot = 1
		if cidrResult.StrongVerified {
			weblogbean.BotVerifyStrong = 1
		}
		weblogbean.GUEST_IDENTIFICATION = cidrResult.BotName
		return
	}

	// 检查是否是bot已经cache（仅针对未命中 CIDR、走 FCrDNS 兜底的路径）
	isBotCacheExist := global.GCACHE_WAFCACHE != nil && global.GCACHE_WAFCACHE.IsKeyExist(enums.CACHE_DNS_BOT_IP+weblogbean.SRC_IP)
	botResult := wafbot.BotResult{}
	if !isBotCacheExist {
		botResult = wafbot.DetermineNormalSearch(weblogbean.USER_AGENT, weblogbean.SRC_IP)
	} else {
		if err := global.GCACHE_WAFCACHE.GetAs(enums.CACHE_DNS_BOT_IP+weblogbean.SRC_IP, &botResult); err != nil {
			botResult = wafbot.DetermineNormalSearch(weblogbean.USER_AGENT, weblogbean.SRC_IP)
		}
	}
	if botResult.IsBot {
		weblogbean.IsBot = 1
		if botResult.StrongVerified {
			weblogbean.BotVerifyStrong = 1
		}
		weblogbean.GUEST_IDENTIFICATION = botResult.BotName
		if !botResult.IsNormalBot {
			weblogbean.RISK_LEVEL = 1
			weblogbean.BotFakeBlocked = true
			weblogbean.BotFakeTitle = botResult.BotName
		}
		if !isBotCacheExist {
			cacheBotResult(weblogbean.SRC_IP, botResult)
		}
		return
	}

	// 如果不是bot 加入到正常cache里面
	if global.GCACHE_WAFCACHE != nil {
		global.GCACHE_WAFCACHE.SetWithTTl(enums.CACHE_DNS_NORMAL_IP+weblogbean.SRC_IP, weblogbean.SRC_IP, time.Duration(global.GCONFIG_RECORD_DNS_NORMAL_EXPIRE_HOURS)*time.Hour)
	}
}

/*
*
检测爬虫（复用 IdentifyBot 的识别结论，仅负责伪爬虫拦截处置）
*/
func (waf *WafEngine) CheckBot(r *http.Request, weblogbean *innerbean.WebLog, formValue url.Values, hostTarget *wafenginmodel.HostSafe, globalHostTarget *wafenginmodel.HostSafe) detection.Result {
	result := detection.Result{
		JumpGuardResult: false,
		IsBlock:         false,
		Title:           "",
		Content:         "",
	}
	if !weblogbean.BotIdentified {
		waf.IdentifyBot(r, weblogbean)
	}
	if weblogbean.BotFakeBlocked {
		weblogbean.RISK_LEVEL = 1
		if global.GCONFIG_RECORD_SPIDER_DENY == 1 {
			result.IsBlock = true
		} else {
			result.IsBlock = false
		}
		result.Title = weblogbean.BotFakeTitle
		result.Content = "请正确访问"
		return result
	}
	return result
}

// cacheBotResult 写入爬虫判定缓存。
// 有结论的按正常有效期存；没查出结论的（超时/失败）只存很短一段时间，
// 既避免每请求重复查询，也不会把一次 DNS 抖动的结论长期钉死。
func cacheBotResult(ip string, botResult wafbot.BotResult) {
	if ip == "" || global.GCACHE_WAFCACHE == nil {
		return
	}
	ttl := time.Duration(global.GCONFIG_RECORD_DNS_BOT_EXPIRE_HOURS) * time.Hour
	if isDNSUncertain(botResult.BotName) {
		ttl = botDNSFailCacheSeconds * time.Second
	}
	global.GCACHE_WAFCACHE.SetWithTTl(enums.CACHE_DNS_BOT_IP+ip, botResult, ttl)
}
