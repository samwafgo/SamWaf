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
检测允许的URL
返回是否满足条件
*/
func (waf *WafEngine) CheckAllowURL(r *http.Request, weblogbean *innerbean.WebLog, formValue url.Values, hostTarget *wafenginmodel.HostSafe, globalHostTarget *wafenginmodel.HostSafe) detection.Result {
	result := detection.Result{
		JumpGuardResult: false,
		IsBlock:         false,
		Title:           "",
		Content:         "",
	}

	// 按规范化后的路径比对（不区分大小写），规则含 ? 时才比对查询串
	cand := buildURLMatchCandidates(r, weblogbean.URL)

	//url白名单策略（局部）
	if hostTarget.UrlWhiteLists != nil {
		for i := 0; i < len(hostTarget.UrlWhiteLists); i++ {
			if cand.allowHit(hostTarget.UrlWhiteLists[i].CompareType, hostTarget.UrlWhiteLists[i].Url) {
				result.JumpGuardResult = true
				break
			}
		}
	}

	//url白名单策略（全局）
	//注意：全局网站可能还没登记进路由快照（未初始化/正在重载），必须判空，否则解引用 panic
	globalHost := waf.rt().HostTarget[global.GWAF_GLOBAL_HOST_NAME]
	if globalHost != nil && globalHost.Host.GUARD_STATUS == 1 && globalHost.UrlWhiteLists != nil {
		for i := 0; i < len(globalHost.UrlWhiteLists); i++ {
			if cand.allowHit(globalHost.UrlWhiteLists[i].CompareType, globalHost.UrlWhiteLists[i].Url) {
				result.JumpGuardResult = true
				break
			}
		}
	}
	return result
}
