package wafenginecore

import (
	"SamWaf/innerbean"
	"SamWaf/model/detection"
	"SamWaf/model/wafenginmodel"
	"SamWaf/wafdefenserce"
	"SamWaf/wafenginecore/wafhttpcore"
	"net/http"
	"net/url"
)

/*
*
检测Rce
*/
func (waf *WafEngine) CheckRce(r *http.Request, weblogbean *innerbean.WebLog, formValue url.Values, hostTarget *wafenginmodel.HostSafe, globalHostTarget *wafenginmodel.HostSafe) detection.Result {
	result := detection.Result{
		JumpGuardResult: false,
		IsBlock:         false,
		Title:           "",
		Content:         "",
	}
	ensureWebLogBodyClassified(r, weblogbean, &formValue)

	// multipart 与确认二进制体不把文件原始字节整块送入命令检测（multipart 文本字段走下方 formValue/BodyValues）
	hasRceFieldAllow := hasRuleAllowedFields(weblogbean, "RCE")
	isCompleteJSON := wafhttpcore.IsJSONBody(weblogbean.BODY) && weblogbean.BodyJSONComplete
	skipWholeStructuredBody := hasRceFieldAllow && !weblogbean.HasAmbiguousBodyType &&
		(weblogbean.IsUrlEncodedForm || isCompleteJSON)

	rawBody := weblogbean.BODY
	if weblogbean.IsMultipart || weblogbean.IsBinaryBody || skipWholeStructuredBody {
		rawBody = ""
	}

	// 既有检测（查询串多轮解码 + 原始 cookie/非二进制body + 逐个表单字段）：始终强制拦截
	var isRce bool
	var RceName string
	var matchDetail *detection.MatchDetail
	var checkedRawCookies bool
	var checkedRawBody bool
	var checkedJSONValues bool
	queryValues, queryAmbiguous := extractQueryParamsForDetect(r, weblogbean)
	urlPath := weblogbean.URL
	if r != nil && r.URL != nil {
		urlPath = r.URL.EscapedPath()
	}
	if hasRceFieldAllow && !queryAmbiguous && len(queryValues) > 0 {
		// 规则指定了 RCE 字段豁免且查询串无歧义：URL 仅检路径部分，查询串按参数逐项检测
		if ok, name := wafdefenserce.DetermineRCE(urlPath); ok {
			isRce, RceName = ok, name
			matchDetail = detection.NewMatchDetail("RCE", "path", "", "raw", "rce_rule", name, urlPath, false)
		} else {
			checkedRawCookies = true
			if ok, name := wafdefenserce.DetermineRCE(weblogbean.COOKIES); ok {
				isRce, RceName = ok, name
				matchDetail = detection.NewMatchDetail("RCE", "cookie", "", "raw", "rce_rule", name, weblogbean.COOKIES, false)
			}
		}
		if !isRce {
			for rawKey, vals := range queryValues {
				if isFieldAllowedByRule(weblogbean, "RCE", rawKey, false) {
					continue
				}
				dk := wafhttpcore.NormalizeForDetection(rawKey)
				if ok, name := wafdefenserce.DetermineRCE(dk); ok {
					isRce, RceName = ok, name
					matchDetail = detection.NewMatchDetail("RCE", "query", rawKey, "key", "rce_rule", name, dk, false)
					break
				}
				for _, v := range vals {
					if ok, name := wafdefenserce.DetermineRCE(v); ok {
						isRce, RceName = ok, name
						matchDetail = detection.NewMatchDetail("RCE", "query", rawKey, "value", "rce_rule", name, v, false)
						break
					}
				}
				if isRce {
					break
				}
			}
		}
		if !isRce && rawBody != "" {
			checkedRawBody = true
			if ok, name := wafdefenserce.DetermineRCE(rawBody); ok {
				isRce, RceName = ok, name
				matchDetail = detection.NewMatchDetail("RCE", "body", "", "raw", "rce_rule", name, rawBody, weblogbean.HasAmbiguousBodyType)
			}
		}
	} else {
		// 先定位无歧义 query 参数，便于准确归因字段；再走原有整串兜底确保零漏报
		if !queryAmbiguous && len(queryValues) > 0 {
			for rawKey, vals := range queryValues {
				dk := wafhttpcore.NormalizeForDetection(rawKey)
				if ok, name := wafdefenserce.DetermineRCE(dk); ok {
					isRce, RceName = ok, name
					matchDetail = detection.NewMatchDetail("RCE", "query", rawKey, "key", "rce_rule", name, dk, false)
					break
				}
				for _, v := range vals {
					if ok, name := wafdefenserce.DetermineRCE(v); ok {
						isRce, RceName = ok, name
						matchDetail = detection.NewMatchDetail("RCE", "query", rawKey, "value", "rce_rule", name, v, false)
						break
					}
				}
				if isRce {
					break
				}
			}
		}
		if !isRce {
			if ok, name := wafdefenserce.DetermineRCE(urlPath); ok {
				isRce, RceName = ok, name
				matchDetail = detection.NewMatchDetail("RCE", "path", "", "raw", "rce_rule", name, urlPath, false)
			} else if (weblogbean.RawQuery != "" || weblogbean.URL != urlPath) && func() bool {
				ok, name := wafdefenserce.DetermineRCE(weblogbean.RawQuery, weblogbean.URL)
				if ok {
					isRce, RceName = ok, name
					matchDetail = detection.NewMatchDetail("RCE", "query", "", "raw", "rce_rule", name, weblogbean.RawQuery, queryAmbiguous)
				}
				return ok
			}() {
				// 已在条件内命中
			} else {
				checkedRawCookies = true
				if ok, name := wafdefenserce.DetermineRCE(weblogbean.COOKIES); ok {
					isRce, RceName = ok, name
					matchDetail = detection.NewMatchDetail("RCE", "cookie", "", "raw", "rce_rule", name, weblogbean.COOKIES, false)
				}
			}
		}
	}
	// 当 JSON 因 RCE 字段豁免跳过第一阶段整串 rawBody 时，必须在第一阶段强制检测 JSON 键名与非豁免值，
	// 防止在默认 body_detect_mode=observe 下发生安全降级。
	if !isRce && skipWholeStructuredBody && isCompleteJSON {
		for _, k := range weblogbean.BodyJSONKeys {
			if ok, name := wafdefenserce.DetermineRCE(k); ok {
				isRce, RceName = ok, name
				matchDetail = detection.NewMatchDetail("RCE", "json", k, "key", "rce_rule", name, k, weblogbean.HasAmbiguousBodyType)
				break
			}
		}
		if !isRce {
			checkedJSONValues = true
			for i, v := range weblogbean.BodyValues {
				field := fieldAt(weblogbean.BodyFields, i)
				if isBodyFieldExcluded(field) || isFieldAllowedByRule(weblogbean, "RCE", field, weblogbean.HasAmbiguousBodyType) {
					continue
				}
				if ok, name := wafdefenserce.DetermineRCE(v); ok {
					isRce, RceName = ok, name
					matchDetail = detection.NewMatchDetail("RCE", "json", field, "value", "rce_rule", name, v, weblogbean.HasAmbiguousBodyType)
					break
				}
			}
		}
	}
	if !isRce {
		for key, values := range formValue {
			if isBodyFieldExcluded(key) || isFieldAllowedByRule(weblogbean, "RCE", key, weblogbean.HasAmbiguousBodyType) { // E
				continue
			}
			dk := wafhttpcore.NormalizeForDetection(key)
			if ok, name := wafdefenserce.DetermineRCE(dk); ok {
				isRce, RceName = ok, name
				matchDetail = detection.NewMatchDetail("RCE", "form", key, "key", "rce_rule", name, dk, weblogbean.HasAmbiguousBodyType)
				break
			}
			for _, v := range values {
				if ok, name := wafdefenserce.DetermineRCE(v); ok {
					isRce, RceName = ok, name
					matchDetail = detection.NewMatchDetail("RCE", "form", key, "value", "rce_rule", name, v, weblogbean.HasAmbiguousBodyType)
					break
				}
			}
			if isRce {
				break
			}
		}
	}
	// 非跳过整串的 rawBody 兜底（放到 formValue 之后，优先保留字段级归因，覆盖率不变）
	if !isRce && !checkedRawBody && rawBody != "" {
		checkedRawBody = true
		if ok, name := wafdefenserce.DetermineRCE(rawBody); ok {
			isRce, RceName = ok, name
			matchDetail = detection.NewMatchDetail("RCE", "body", "", "raw", "rce_rule", name, rawBody, weblogbean.HasAmbiguousBodyType)
		}
	}
	if !isRce && len(weblogbean.MultipartPlainFiles) > 0 {
		for _, pf := range weblogbean.MultipartPlainFiles {
			if ok, name := wafdefenserce.DetermineRCE(pf); ok {
				isRce, RceName = ok, name
				matchDetail = detection.NewMatchDetail("RCE", "multipart_file", "", "raw", "rce_rule", name, pf, weblogbean.HasAmbiguousBodyType)
				break
			}
		}
	}
	if isRce {
		weblogbean.RISK_LEVEL = 3
		result.IsBlock = true
		result.Title = "RCE:" + RceName
		result.Content = "请正确访问"
		result.MatchDetail = matchDetail
		return result
	}
	// 请求体深度检测（S1 新增：cookie/body 解码副本 + JSON 逐值）：受 body_detect_mode 门控
	if bodyDetectEnabled() {
		decodedBody := weblogbean.BodyDecoded
		if weblogbean.IsMultipart || weblogbean.IsBinaryBody || skipWholeStructuredBody {
			decodedBody = ""
		}
		var hit bool
		var name string
		var bodyDetail *detection.MatchDetail
		if weblogbean.CookiesDecoded != "" && (!checkedRawCookies || weblogbean.CookiesDecoded != weblogbean.COOKIES) {
			if ok, n := wafdefenserce.DetermineRCE(weblogbean.CookiesDecoded); ok {
				hit, name = ok, n
				bodyDetail = detection.NewMatchDetail("RCE", "cookie", "", "raw", "rce_rule", n, weblogbean.CookiesDecoded, false)
			}
		}
		if !hit && !checkedJSONValues {
			for i, v := range weblogbean.BodyValues {
				field := fieldAt(weblogbean.BodyFields, i)
				if isBodyFieldExcluded(field) || isFieldAllowedByRule(weblogbean, "RCE", field, weblogbean.HasAmbiguousBodyType) { // E
					continue
				}
				if ok, n := wafdefenserce.DetermineRCE(v); ok {
					hit, name = ok, n
					bodyDetail = detection.NewMatchDetail("RCE", "json", field, "value", "rce_rule", n, v, weblogbean.HasAmbiguousBodyType)
					break
				}
			}
		}
		if !hit && decodedBody != "" && (!checkedRawBody || decodedBody != rawBody) {
			if ok, n := wafdefenserce.DetermineRCE(decodedBody); ok {
				hit, name = ok, n
				bodyDetail = detection.NewMatchDetail("RCE", "body", "", "raw", "rce_rule", n, decodedBody, weblogbean.HasAmbiguousBodyType)
			}
		}
		if !hit { // 头位命令注入(S1-4)
			if md := headerRCEInspect(r); md != nil {
				hit = true
				name = md.Fingerprint
				bodyDetail = md
			}
		}
		if hit {
			if bodyDetectBlocking() {
				weblogbean.RISK_LEVEL = 3
				result.IsBlock = true
				result.Title = "RCE:" + name
				result.Content = "请正确访问"
				result.MatchDetail = bodyDetail
				return result
			}
			markBodyObserveWithDetail(weblogbean, "RCE:"+name, bodyDetail)
		}
	}
	return result
}
