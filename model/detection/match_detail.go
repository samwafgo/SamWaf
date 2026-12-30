package detection

import (
	"encoding/json"
	"strings"
	"unicode"
)

const (
	// MaxMatchSampleRunes 归因片段最大保留字符数（按 rune 计，防止切断多字节 UTF-8）
	MaxMatchSampleRunes = 128
	// MaxMatchDetailBytes 归因 JSON 落库最大字节数
	MaxMatchDetailBytes = 512
	// MaskedSampleValue 敏感字段命中时的脱敏占位符
	MaskedSampleValue = "[MASKED]"
)

// MatchDetail 单次检测命中的结构化归因摘要（序列化为 JSON 写入日志）。
type MatchDetail struct {
	Module             string `json:"module"`               // 归一化模块码：SQLI / XSS / RCE / DIR
	Location           string `json:"location"`             // 命中位置：query / form / json / header / path / body / cookie / multipart_file
	Field              string `json:"field,omitempty"`      // 命中参数/字段/请求头名（如 Goods[specification]）
	Target             string `json:"target,omitempty"`     // value / key / raw（区分字段值、键名或整串）
	Engine             string `json:"engine,omitempty"`     // 命中引擎：libinjection / keyword / rce_rule / dir_lfi
	Fingerprint        string `json:"fp,omitempty"`         // 特征/指纹/规则标识（如 1c、comment_guard、rce 规则名）
	Sample             string `json:"sample,omitempty"`     // 脱敏并截断后的命中片段（<=128 rune）
	Ambiguous          bool   `json:"ambiguous,omitempty"`  // 本位置是否存在协议歧义
	AllowFieldEligible bool   `json:"allow_field_eligible"` // 是否满足一键按字段加白前提（权威判定）
}

var sensitiveFieldSubstrings = []string{
	"pass", "pwd", "secret", "token", "csrf", "auth",
	"cookie", "session", "sign", "credit", "card", "idcard", "apikey", "api_key", "private",
}

// NewMatchDetail 构造标准化 MatchDetail，自动完成 sample 脱敏截断与 AllowFieldEligible 权威判定。
func NewMatchDetail(module, location, field, target, engine, fp, rawSample string, ambiguous bool) *MatchDetail {
	m := &MatchDetail{
		Module:      strings.ToUpper(strings.TrimSpace(module)),
		Location:    strings.ToLower(strings.TrimSpace(location)),
		Field:       strings.TrimSpace(field),
		Target:      strings.ToLower(strings.TrimSpace(target)),
		Engine:      strings.TrimSpace(engine),
		Fingerprint: strings.TrimSpace(fp),
		Ambiguous:   ambiguous,
	}
	// 内部合成键（含 NUL 控制字节）不外显原值，也不允许加白
	if hasControlChar(field) {
		m.Field = ""
	}
	m.Sample = FormatMatchSample(m.Field, rawSample)
	m.AllowFieldEligible = ComputeAllowFieldEligible(m)
	return m
}

// ComputeAllowFieldEligible 判断该次命中是否允许走一键按字段加白。
// 必须同时满足：支持 AllowField 的模块、字段级作用域(query/form/json)、命中字段值(value)、非空合法字段名、无协议歧义。
func ComputeAllowFieldEligible(m *MatchDetail) bool {
	if m == nil || m.Ambiguous {
		return false
	}
	switch m.Module {
	case "SQLI", "XSS", "RCE", "DIR":
	default:
		return false
	}
	switch m.Location {
	case "query", "form", "json":
	default:
		return false
	}
	if m.Target != "value" {
		return false
	}
	if m.Field == "" || len(m.Field) > 128 || hasControlChar(m.Field) {
		return false
	}
	return true
}

var nonSensitiveStandardHeaders = map[string]struct{}{
	"signature-agent": {},
	"signature-input": {},
}

// IsSensitiveFieldName 判断字段名是否属于敏感凭据类字段。
func IsSensitiveFieldName(field string) bool {
	if field == "" {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(field))
	if _, ok := nonSensitiveStandardHeaders[low]; ok {
		return false
	}
	for _, kw := range sensitiveFieldSubstrings {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// FormatMatchSample 对命中片段进行敏感字段掩码、控制字符折叠与按 rune 截断。
func FormatMatchSample(field, raw string) string {
	if raw == "" {
		return ""
	}
	if IsSensitiveFieldName(field) {
		return MaskedSampleValue
	}
	var b strings.Builder
	b.Grow(len(raw))
	lastSpace := false
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\t' {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
		lastSpace = false
	}
	cleaned := strings.TrimSpace(b.String())
	return truncateRunes(cleaned, MaxMatchSampleRunes)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "..."
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// MarshalJSONCompact 序列化为紧凑 JSON，保证总字节数不超过 MaxMatchDetailBytes。
// 超长时优先收缩 Sample，保住 module/location/field/fp/allow_field_eligible 等结构字段完整。
func (m *MatchDetail) MarshalJSONCompact() string {
	if m == nil {
		return ""
	}
	clone := *m
	data, err := json.Marshal(&clone)
	if err != nil {
		return ""
	}
	if len(data) <= MaxMatchDetailBytes {
		return string(data)
	}
	if clone.Sample != "" && clone.Sample != MaskedSampleValue {
		runes := []rune(clone.Sample)
		for limit := len(runes) / 2; limit >= 0; limit /= 2 {
			if limit == 0 {
				clone.Sample = ""
			} else {
				clone.Sample = string(runes[:limit]) + "..."
			}
			data, err = json.Marshal(&clone)
			if err == nil && len(data) <= MaxMatchDetailBytes {
				return string(data)
			}
			if limit == 0 {
				break
			}
		}
	}
	clone.Sample = ""
	if len(clone.Field) > 128 {
		clone.Field = truncateRunes(clone.Field, 128)
		clone.AllowFieldEligible = ComputeAllowFieldEligible(&clone)
	}
	if len(clone.Fingerprint) > 64 {
		clone.Fingerprint = truncateRunes(clone.Fingerprint, 64)
	}
	data, err = json.Marshal(&clone)
	if err != nil {
		return ""
	}
	return string(data)
}
