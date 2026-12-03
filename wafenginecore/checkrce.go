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
	queryValues, queryAmbiguous := extractQueryParamsForDetect(r, weblogbean)
	if hasRceFieldAllow && !queryAmbiguous && len(queryValues) > 0 {
		// 规则指定了 RCE 字段豁免且查询串无歧义：URL 仅检路径部分，查询串按参数逐项检测
		urlPath := weblogbean.URL
		if r != nil && r.URL != nil {
			urlPath = r.URL.EscapedPath()
		}
		isRce, RceName = wafdefenserce.DetermineRCE(urlPath, weblogbean.COOKIES, rawBody)
		if !isRce {
			for rawKey, vals := range queryValues {
				if isFieldAllowedByRule(weblogbean, "RCE", rawKey, false) {
					continue
				}
				dk := wafhttpcore.NormalizeForDetection(rawKey)
				if ok, name := wafdefenserce.DetermineRCE(dk); ok {
					isRce, RceName = ok, name
					break
				}
				for _, v := range vals {
					if ok, name := wafdefenserce.DetermineRCE(v); ok {
						isRce, RceName = ok, name
						break
					}
				}
				if isRce {
					break
				}
			}
		}
	} else {
		isRce, RceName = wafdefenserce.DetermineRCE(weblogbean.RawQuery, weblogbean.URL,
			weblogbean.COOKIES, rawBody)
	}
	// 当 JSON 因 RCE 字段豁免跳过第一阶段整串 rawBody 时，必须在第一阶段强制检测 JSON 键名与非豁免值，
	// 防止在默认 body_detect_mode=observe 下发生安全降级。
	if !isRce && skipWholeStructuredBody && isCompleteJSON {
		for _, k := range weblogbean.BodyJSONKeys {
			if ok, name := wafdefenserce.DetermineRCE(k); ok {
				isRce, RceName = ok, name
				break
			}
		}
		if !isRce {
			for i, v := range weblogbean.BodyValues {
				field := fieldAt(weblogbean.BodyFields, i)
				if isBodyFieldExcluded(field) || isFieldAllowedByRule(weblogbean, "RCE", field, weblogbean.HasAmbiguousBodyType) {
					continue
				}
				if ok, name := wafdefenserce.DetermineRCE(v); ok {
					isRce, RceName = ok, name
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
				break
			}
			for _, v := range values {
				if ok, name := wafdefenserce.DetermineRCE(v); ok {
					isRce, RceName = ok, name
					break
				}
			}
			if isRce {
				break
			}
		}
	}
	if !isRce && len(weblogbean.MultipartPlainFiles) > 0 {
		for _, pf := range weblogbean.MultipartPlainFiles {
			if ok, name := wafdefenserce.DetermineRCE(pf); ok {
				isRce, RceName = ok, name
				break
			}
		}
	}
	if isRce {
		weblogbean.RISK_LEVEL = 3
		result.IsBlock = true
		result.Title = "RCE:" + RceName
		result.Content = "请正确访问"
		return result
	}
	// 请求体深度检测（S1 新增：cookie/body 解码副本 + JSON 逐值）：受 body_detect_mode 门控
	if bodyDetectEnabled() {
		decodedBody := weblogbean.BodyDecoded
		if weblogbean.IsMultipart || weblogbean.IsBinaryBody || skipWholeStructuredBody {
			decodedBody = ""
		}
		hit, name := wafdefenserce.DetermineRCE(weblogbean.CookiesDecoded, decodedBody)
		if !hit {
			for i, v := range weblogbean.BodyValues {
				field := fieldAt(weblogbean.BodyFields, i)
				if isBodyFieldExcluded(field) || isFieldAllowedByRule(weblogbean, "RCE", field, weblogbean.HasAmbiguousBodyType) { // E
					continue
				}
				if ok, n := wafdefenserce.DetermineRCE(v); ok {
					hit, name = ok, n
					break
				}
			}
		}
		if !hit { // 头位命令注入(S1-4)
			hit, name = headerRCEHit(r)
		}
		if hit {
			if bodyDetectBlocking() {
				weblogbean.RISK_LEVEL = 3
				result.IsBlock = true
				result.Title = "RCE:" + name
				result.Content = "请正确访问"
				return result
			}
			markBodyObserve(weblogbean, "RCE:"+name)
		}
	}
	return result
}
