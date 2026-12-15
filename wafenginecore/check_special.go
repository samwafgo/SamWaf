package wafenginecore

import (
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/detection"
	"SamWaf/model/wafenginmodel"
	"SamWaf/wafenginecore/wafhttpcore"
	"SamWaf/wafspecial"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

func parseSpecialRulesOverrides(hostTarget *wafenginmodel.HostSafe) map[string]string {
	if hostTarget == nil || hostTarget.Host.DEFENSE_JSON == "" {
		return nil
	}
	var def model.HostsDefense
	if err := json.Unmarshal([]byte(hostTarget.Host.DEFENSE_JSON), &def); err != nil {
		return nil
	}
	return def.SPECIAL_RULES
}

func buildMultipartFieldsText(weblogbean *innerbean.WebLog, formValue url.Values) string {
	if !weblogbean.IsMultipart && len(formValue) == 0 {
		return ""
	}
	var b strings.Builder
	for k, vals := range formValue {
		b.WriteString(k)
		b.WriteByte('=')
		for _, v := range vals {
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	for i, v := range weblogbean.BodyValues {
		if f := fieldAt(weblogbean.BodyFields, i); f != "" {
			b.WriteString(f)
			b.WriteByte('=')
		}
		b.WriteString(v)
		b.WriteByte('\n')
	}
	return b.String()
}

// CheckSpecialRequest 内置专项防护（请求阶段）：独立于全局 body_detect_mode，按规则三态(off/observe/block)执行。
func (waf *WafEngine) CheckSpecialRequest(r *http.Request, weblogbean *innerbean.WebLog, formValue url.Values, hostTarget *wafenginmodel.HostSafe, globalHostTarget *wafenginmodel.HostSafe) detection.Result {
	result := detection.Result{
		JumpGuardResult: false,
		IsBlock:         false,
		Title:           "",
		Content:         "",
	}
	ensureWebLogBodyClassified(r, weblogbean, &formValue)

	urlPath := ""
	if r != nil && r.URL != nil {
		urlPath = wafhttpcore.NormalizeForDetection(r.URL.EscapedPath())
	}
	var getHeader func(string) string
	if r != nil {
		getHeader = r.Header.Get
	}

	in := wafspecial.RequestInput{
		Method:          weblogbean.METHOD,
		URLPathDecoded:  urlPath,
		RawQueryDecoded: weblogbean.RawQuery,
		RawURL:          weblogbean.URL,
		RawHeader:       weblogbean.HEADER,
		GetHeader:       getHeader,
		BodyDecoded:     weblogbean.BodyDecoded,
		IsBinaryBody:    weblogbean.IsBinaryBody,
		IsMultipart:     weblogbean.IsMultipart,
		MultipartFields: buildMultipartFieldsText(weblogbean, formValue),
	}

	overrides := parseSpecialRulesOverrides(hostTarget)
	res := wafspecial.EvalRequest(in, overrides)
	if !res.Hit {
		return result
	}
	if res.Action == wafspecial.ActionBlock {
		weblogbean.RISK_LEVEL = res.RiskLevel
		result.IsBlock = true
		result.Title = res.LogLabel
		result.Content = "请正确访问"
		return result
	}
	// observe 模式：放行但在日志记录专项防护观察标签，便于风险日志归组排查
	if weblogbean.RULE == "" {
		weblogbean.RULE = res.LogLabel
	}
	return result
}

// CheckSpecialResponse 内置专项防护（响应阶段）：检测框架报错/堆栈/凭证泄露，拦截态执行同格式脱敏替换。
func (waf *WafEngine) CheckSpecialResponse(resp *http.Response, orgContentBytes []byte, weblogbean *innerbean.WebLog, hostTarget *wafenginmodel.HostSafe) ([]byte, bool) {
	if resp == nil || len(orgContentBytes) == 0 {
		return nil, false
	}
	overrides := parseSpecialRulesOverrides(hostTarget)
	if !wafspecial.HasActiveResponseRules(overrides) {
		return nil, false
	}
	res := wafspecial.EvalResponse(wafspecial.ResponseInput{
		ContentType: resp.Header.Get("Content-Type"),
		Body:        orgContentBytes,
	}, overrides)
	if !res.Hit {
		return nil, false
	}
	if weblogbean != nil {
		if weblogbean.RULE == "" {
			weblogbean.RULE = res.LogLabel
		}
		if res.RiskLevel > weblogbean.RISK_LEVEL {
			weblogbean.RISK_LEVEL = res.RiskLevel
		}
	}
	if res.Action == wafspecial.ActionBlock && len(res.MaskedBody) > 0 {
		return res.MaskedBody, true
	}
	return nil, false
}
