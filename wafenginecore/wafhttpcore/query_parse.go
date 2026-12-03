package wafhttpcore

import (
	"net/url"
	"strings"
)

// ParseRawQueryForDetection 基于未整串解码的原始 r.URL.RawQuery 拆分参数，
// 并对每个键名和值分别做多轮 URL 解码归一化。
// 返回值 ambiguous=true 表示查询串存在非法百分号转义或非法分号分隔等格式畸形，
// 调用方应回退整串兜底检测并拒绝字段级放行豁免（Fail-Closed）。
func ParseRawQueryForDetection(rawQuery string) (url.Values, bool) {
	if rawQuery == "" {
		return nil, false
	}
	parsed, err := url.ParseQuery(rawQuery)
	out := make(url.Values, len(parsed))
	if err == nil {
		for k, vals := range parsed {
			// 保留单轮标准解码后的原始键名 k（供字段级放行精确匹配，防双编码键名借豁免绕过），
			// 检测侧仍会对 NormalizeForDetection(k) 与已多轮解码的 vals 做恶意检测。
			for _, v := range vals {
				out.Add(k, NormalizeForDetection(v))
			}
		}
		return out, false
	}

	// 存在畸形转义或分号分隔：按 '&' 宽松拆参补全已可解析字段，并显式标记 ambiguous=true
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, v, hasEq := strings.Cut(pair, "=")
		dk := NormalizeForDetection(PercentDecodeLoose(strings.ReplaceAll(k, "+", " ")))
		if !hasEq {
			out.Add(dk, "")
			continue
		}
		dv := NormalizeForDetection(PercentDecodeLoose(strings.ReplaceAll(v, "+", " ")))
		out.Add(dk, dv)
	}
	return out, true
}
