package wafenginecore

import (
	"SamWaf/innerbean"
	"SamWaf/libinjection-go"
	"SamWaf/model/detection"
	"SamWaf/model/wafenginmodel"
	"SamWaf/wafenginecore/wafhttpcore"
	"net/http"
	"net/url"
	"regexp"
)

// reXSSExecSignal 可执行 XSS 上下文信号：真标签开(<字母/!/‌/)、事件处理器 on\w+=、js/data 伪协议。
// 用于给请求体逐值 XSS 加“第二信号”(D)：libinjection 命中 + 含执行信号才判，避免散文里孤立的
// < 或引号(如 JS 错误上报 token '<')被 libinjection 单信号误判。
var reXSSExecSignal = regexp.MustCompile(`(?i)<[a-z!/]|on\w+\s*=|javascript:|srcdoc\s*=|data:text/html`)

/*
*
检测xss
*/
func (waf *WafEngine) CheckXss(r *http.Request, weblogbean *innerbean.WebLog, formValue url.Values, hostTarget *wafenginmodel.HostSafe, globalHostTarget *wafenginmodel.HostSafe) detection.Result {
	result := detection.Result{
		JumpGuardResult: false,
		IsBlock:         false,
		Title:           "",
		Content:         "",
	}
	ensureWebLogBodyClassified(r, weblogbean, &formValue)
	// 查询串/表单串检测：按参数拆分逐值检测，畸形 query 回退整串兜底且拒绝字段豁免
	xssHit := false
	queryValues, queryAmbiguous := extractQueryParamsForDetect(r, weblogbean)
	if queryAmbiguous {
		xssHit = libinjection.IsXSSInQueryValues(weblogbean.RawQuery)
	}
	if !xssHit {
		for rawKey, vals := range queryValues {
			if isFieldAllowedByRule(weblogbean, "XSS", rawKey, queryAmbiguous) {
				continue
			}
			dk := wafhttpcore.NormalizeForDetection(rawKey)
			// 兼顾无 "=" 裸查询串与参数名 XSS（多信号避免误报 style/href 等正常参数名）
			if bodyValueIsXSS(dk) {
				xssHit = true
				break
			}
			for _, v := range vals {
				// 原始逐值 IsXSS + S1 二期叠 HTML 实体/unicode 解码后多信号判
				if libinjection.IsXSSSingleValue(v) || bodyValueIsXSS(v) {
					xssHit = true
					break
				}
			}
			if xssHit {
				break
			}
		}
	}
	if !xssHit && !weblogbean.IsUrlEncodedForm && weblogbean.POST_FORM != "" {
		xssHit = libinjection.IsXSSInQueryValues(weblogbean.POST_FORM)
	}
	if xssHit {
		weblogbean.RISK_LEVEL = 2
		result.IsBlock = true
		result.Title = "XSS跨站注入"
		result.Content = "请正确访问"
		return result
	}
	// 请求体+头部深度检测（formValue/JSON 逐值 + 自定义头 S1-4）：受 body_detect_mode 门控 + 结构化跳过(C) + 多信号(D) + 字段排除(E) + 规则字段放行
	if bodyDetectEnabled() && (waf.bodyXSSHit(weblogbean, formValue, weblogbean.BodyFields, weblogbean.BodyValues) || headerXSSHit(r)) {
		if bodyDetectBlocking() {
			weblogbean.RISK_LEVEL = 2
			result.IsBlock = true
			result.Title = "XSS跨站注入"
			result.Content = "请正确访问"
			return result
		}
		markBodyObserve(weblogbean, "XSS跨站注入")
	}
	return result
}

// bodyXSSHit 请求体逐值 XSS：按字段排除(E) + 规则字段放行 + 跳过结构化数据值(C) + libinjection 命中且含执行信号(D)
func (waf *WafEngine) bodyXSSHit(weblogbean *innerbean.WebLog, formValue url.Values, bodyFields, bodyValues []string) bool {
	ambiguous := weblogbean != nil && weblogbean.HasAmbiguousBodyType
	for key, vals := range formValue {
		if isBodyFieldExcluded(key) || isFieldAllowedByRule(weblogbean, "XSS", key, ambiguous) { // E：已知富文本或规则豁免字段跳过
			continue
		}
		if bodyValueIsXSS(key) {
			return true
		}
		for _, v := range vals {
			if bodyValueIsXSS(v) {
				return true
			}
		}
	}
	for i, v := range bodyValues {
		field := fieldAt(bodyFields, i)
		if isBodyFieldExcluded(field) || isFieldAllowedByRule(weblogbean, "XSS", field, ambiguous) { // E
			continue
		}
		if bodyValueIsXSS(v) {
			return true
		}
	}
	return false
}

func bodyValueIsXSS(v string) bool {
	dv := wafhttpcore.NormalizeForXSSDetection(v) // S1 二期：叠 HTML 实体/unicode 解码
	if wafhttpcore.IsStructuredDataValue(dv) {    // C：结构化数据(嵌套JSON/URL)不判 XSS
		return false
	}
	return libinjection.IsXSSSingleValue(dv) && reXSSExecSignal.MatchString(dv) // D：多信号
}
