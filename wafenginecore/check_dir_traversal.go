package wafenginecore

import (
	"SamWaf/innerbean"
	"SamWaf/model/detection"
	"SamWaf/model/wafenginmodel"
	"SamWaf/wafenginecore/wafhttpcore"
	"net/http"
	"net/url"
	"strings"
)

// CheckDirTraversal 目录穿越 / 绝对路径 LFI 检测(D4+D6)。
// 归一化后判"逃出根"而非字面 ../，并叠敏感文件表接住裸绝对路径；站内相对路径不误拦。
func (waf *WafEngine) CheckDirTraversal(r *http.Request, weblogbean *innerbean.WebLog, formValue url.Values, hostTarget *wafenginmodel.HostSafe, globalHostTarget *wafenginmodel.HostSafe) detection.Result {
	result := detection.Result{
		JumpGuardResult: false,
		IsBlock:         false,
		Title:           "",
		Content:         "",
	}
	ensureWebLogBodyClassified(r, weblogbean, &formValue)

	block := func(md *detection.MatchDetail) detection.Result {
		weblogbean.RISK_LEVEL = 2
		result.IsBlock = true
		result.Title = "目录穿越漏洞"
		result.Content = "请正确访问"
		result.MatchDetail = md
		return result
	}

	// 1) 始终检测：URL 路径 + 查询值(逃根判定+敏感文件，低误报，非请求体不受开关影响)
	if wafhttpcore.HasTraversalOrLFI(r.URL.EscapedPath()) {
		return block(detection.NewMatchDetail("DIR", "path", "", "raw", "dir_lfi", "", r.URL.EscapedPath(), false))
	}
	queryValues, queryAmbiguous := extractQueryParamsForDetect(r, weblogbean)
	if queryAmbiguous {
		// 畸形/分号分隔查询串：按 '&' 与 ';' 拆分全部键值兜底检测，防分号拼接掩盖逃根深度
		for _, seg := range strings.FieldsFunc(weblogbean.RawQuery, func(c rune) bool { return c == '&' || c == ';' }) {
			k, v, hasEq := strings.Cut(seg, "=")
			if wafhttpcore.HasTraversalOrLFI(k) || (hasEq && wafhttpcore.HasTraversalOrLFI(v)) {
				return block(detection.NewMatchDetail("DIR", "query", "", "raw", "dir_lfi", "", seg, true))
			}
		}
	}
	for rawKey, values := range queryValues {
		if isFieldAllowedByRule(weblogbean, "DIR", rawKey, queryAmbiguous) {
			continue
		}
		dk := wafhttpcore.NormalizeForDetection(rawKey)
		if wafhttpcore.HasTraversalOrLFI(dk) {
			return block(detection.NewMatchDetail("DIR", "query", rawKey, "key", "dir_lfi", "", dk, queryAmbiguous))
		}
		for _, v := range values {
			if wafhttpcore.HasTraversalOrLFI(v) {
				return block(detection.NewMatchDetail("DIR", "query", rawKey, "value", "dir_lfi", "", v, queryAmbiguous))
			}
		}
	}

	// 2) 请求体深检(表单值/JSON 体/非二进制整串)：受 body_detect_mode 门控(observe 默认只观察不拦)，与 CheckXss 一致
	if bodyDetectEnabled() {
		hit := false
		var bodyDetail *detection.MatchDetail
		isCompleteJSON := wafhttpcore.IsJSONBody(weblogbean.BODY) && weblogbean.BodyJSONComplete
		skipWholeStructuredBody := hasRuleAllowedFields(weblogbean, "DIR") && !weblogbean.HasAmbiguousBodyType &&
			(weblogbean.IsUrlEncodedForm || isCompleteJSON)
		if !hit && skipWholeStructuredBody && isCompleteJSON {
			for _, k := range weblogbean.BodyJSONKeys {
				if wafhttpcore.HasTraversalOrLFI(k) {
					hit = true
					bodyDetail = detection.NewMatchDetail("DIR", "json", k, "key", "dir_lfi", "", k, weblogbean.HasAmbiguousBodyType)
					break
				}
			}
		}
		if !hit {
			for key, values := range formValue {
				if isBodyFieldExcluded(key) || isFieldAllowedByRule(weblogbean, "DIR", key, weblogbean.HasAmbiguousBodyType) { // E：已知富文本或规则豁免字段跳过
					continue
				}
				dk := wafhttpcore.NormalizeForDetection(key)
				if wafhttpcore.HasTraversalOrLFI(dk) {
					hit = true
					bodyDetail = detection.NewMatchDetail("DIR", "form", key, "key", "dir_lfi", "", dk, weblogbean.HasAmbiguousBodyType)
					break
				}
				for _, v := range values {
					if wafhttpcore.HasTraversalOrLFI(v) {
						hit = true
						bodyDetail = detection.NewMatchDetail("DIR", "form", key, "value", "dir_lfi", "", v, weblogbean.HasAmbiguousBodyType)
						break
					}
				}
				if hit {
					break
				}
			}
		}
		if !hit {
			for i, v := range weblogbean.BodyValues {
				field := fieldAt(weblogbean.BodyFields, i)
				if isBodyFieldExcluded(field) || isFieldAllowedByRule(weblogbean, "DIR", field, weblogbean.HasAmbiguousBodyType) { // E
					continue
				}
				if wafhttpcore.HasTraversalOrLFI(v) {
					hit = true
					bodyDetail = detection.NewMatchDetail("DIR", "json", field, "value", "dir_lfi", "", v, weblogbean.HasAmbiguousBodyType)
					break
				}
			}
		}
		if !hit && !weblogbean.IsMultipart && !weblogbean.IsBinaryBody && !skipWholeStructuredBody {
			if wafhttpcore.HasTraversalOrLFI(weblogbean.BodyDecoded) {
				hit = true
				bodyDetail = detection.NewMatchDetail("DIR", "body", "", "raw", "dir_lfi", "", weblogbean.BodyDecoded, weblogbean.HasAmbiguousBodyType)
			}
		}
		if hit {
			if bodyDetectBlocking() {
				return block(bodyDetail)
			}
			markBodyObserveWithDetail(weblogbean, "目录穿越/LFI", bodyDetail)
		}
	}

	return result
}
