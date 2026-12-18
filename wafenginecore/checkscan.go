package wafenginecore

import (
	"SamWaf/innerbean"
	"SamWaf/libinjection-go"
	"SamWaf/model/detection"
	"SamWaf/model/wafenginmodel"
	"net/http"
	"net/url"
)

/*
*
检测扫描工具
*/
func (waf *WafEngine) CheckSan(r *http.Request, weblogbean *innerbean.WebLog, formValue url.Values, hostTarget *wafenginmodel.HostSafe, globalHostTarget *wafenginmodel.HostSafe) detection.Result {
	result := detection.Result{
		JumpGuardResult: false,
		IsBlock:         false,
		Title:           "",
		Content:         "",
	}
	if ok, m := libinjection.IsScanInspect(weblogbean); ok {
		weblogbean.RISK_LEVEL = 1

		result.IsBlock = true
		result.Title = "扫描工具"
		result.Content = "请正确访问"
		target := "raw"
		if m.Field != "" {
			target = "value"
		}
		result.MatchDetail = detection.NewMatchDetail("SCAN", m.Location, m.Field, target, "scantool", m.Fingerprint, m.Sample, false)
		return result
	}
	return result
}
