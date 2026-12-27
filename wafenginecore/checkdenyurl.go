package wafenginecore

import (
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model/detection"
	"SamWaf/model/wafenginmodel"
	"net/http"
	"net/url"
)

/*
*
检测不允许访问的 url
返回是否满足条件
*/
func (waf *WafEngine) CheckDenyURL(r *http.Request, weblogbean *innerbean.WebLog, formValue url.Values, hostTarget *wafenginmodel.HostSafe, globalHostTarget *wafenginmodel.HostSafe) detection.Result {
	result := detection.Result{
		JumpGuardResult: false,
		IsBlock:         false,
		Title:           "",
		Content:         "",
	}

	// 原始请求目标与规范化后的路径都参与比对（不区分大小写），规则含 ? 时路径候选带上查询串
	cand := buildURLMatchCandidates(r, weblogbean.URL)

	//url黑名单策略-(局部)
	if hostTarget.UrlBlockLists != nil {
		for i := 0; i < len(hostTarget.UrlBlockLists); i++ {
			if cand.denyHit(hostTarget.UrlBlockLists[i].CompareType, hostTarget.UrlBlockLists[i].Url) {
				weblogbean.RISK_LEVEL = 1
				result.IsBlock = true
				result.Title = "URL黑名单"
				result.Content = "您的访问被阻止了URL限制"
				return result
			}
		}
	}

	//url黑名单策略-(全局)
	//注意：全局网站可能还没登记进路由快照（未初始化/正在重载），必须判空，否则解引用 panic
	globalHost := waf.rt().HostTarget[global.GWAF_GLOBAL_HOST_NAME]
	if globalHost != nil && globalHost.Host.GUARD_STATUS == 1 && globalHost.UrlBlockLists != nil {
		for i := 0; i < len(globalHost.UrlBlockLists); i++ {
			if cand.denyHit(globalHost.UrlBlockLists[i].CompareType, globalHost.UrlBlockLists[i].Url) {
				weblogbean.RISK_LEVEL = 1
				result.IsBlock = true
				result.Title = "【全局】URL黑名单"
				result.Content = "您的访问被阻止了URL限制"
				return result
			}
		}
	}
	return result
}
