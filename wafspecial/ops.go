package wafspecial

import (
	"bytes"
	"strings"
)

// EvalBuiltinOp 执行预置 Go 高精算子
func EvalBuiltinOp(op string, value string) bool {
	switch op {
	case "abnormal_dot_segment":
		return HasAbnormalDotSegment(value)
	case "jndi_obfuscated":
		return HasJNDIObfuscated(value)
	default:
		return false
	}
}

// HasAbnormalDotSegment 检测 URL Path 中的 Windows/IIS 畸形点号路径段（不要求逃出根目录）：
//   - 全由 '.' 组成且长度 >= 3（如 "..."、"...."）
//   - 去除尾随空格/Tab 后为 ".." 或更多点号，且确实带有尾随空白（如 ".. "、"..%20"、"..%09"）
//
// 正常相对路径 ".."（如 /assets/theme/../css/app.css）以及含非点字符的段（/compare/v1...v2、/blog/hello...）均放行。
func HasAbnormalDotSegment(decodedPath string) bool {
	if decodedPath == "" {
		return false
	}
	p := strings.ReplaceAll(decodedPath, "\\", "/")
	for _, seg := range strings.Split(p, "/") {
		if seg == "" {
			continue
		}
		trimmed := strings.TrimRight(seg, " \t")
		if len(trimmed) < 2 || !isAllDots(trimmed) {
			continue
		}
		if len(trimmed) >= 3 {
			return true
		}
		// len(trimmed) == 2 且原段存在尾随空白
		if len(trimmed) < len(seg) {
			return true
		}
	}
	return false
}

func isAllDots(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '.' {
			return false
		}
	}
	return len(s) > 0
}

// HasJNDIObfuscated 检测 ${jndi:ldap/rmi/dns/iiop/...} 及其多层大小写嵌套混淆（如 ${${lower:j}ndi:ldap://...}）。
func HasJNDIObfuscated(s string) bool {
	if !strings.Contains(s, "${") {
		return false
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "${jndi:") {
		return true
	}
	// 轻量剥离常见嵌套修饰符 ${lower:x} / ${upper:x} / ${::-x} 后复判
	if strings.Contains(lower, "jndi") || strings.Contains(lower, "ndi:") || strings.Contains(lower, "${${") {
		folded := foldLog4jLookups(lower)
		if strings.Contains(folded, "${jndi:") || strings.Contains(folded, "jndi:ldap:") ||
			strings.Contains(folded, "jndi:rmi:") || strings.Contains(folded, "jndi:dns:") ||
			strings.Contains(folded, "jndi:iiop:") {
			return true
		}
	}
	return false
}

// foldLog4jLookups 迭代展开简单的 ${lower:x}、${upper:x}、${::-x} 片段（最多 4 轮，防极端构造）
func foldLog4jLookups(s string) string {
	cur := s
	for round := 0; round < 4; round++ {
		idx := strings.Index(cur, "${")
		if idx < 0 {
			break
		}
		changed := false
		var b strings.Builder
		b.Grow(len(cur))
		i := 0
		for i < len(cur) {
			if i+1 < len(cur) && cur[i] == '$' && cur[i+1] == '{' {
				end := strings.IndexByte(cur[i+2:], '}')
				if end >= 0 {
					inner := cur[i+2 : i+2+end]
					if !strings.Contains(inner, "${") {
						if val, ok := extractLookupLiteral(inner); ok {
							b.WriteString(val)
							i = i + 2 + end + 1
							changed = true
							continue
						}
					}
				}
			}
			b.WriteByte(cur[i])
			i++
		}
		cur = b.String()
		if !changed {
			break
		}
	}
	return cur
}

func extractLookupLiteral(inner string) (string, bool) {
	if strings.HasPrefix(inner, "lower:") {
		return inner[len("lower:"):], true
	}
	if strings.HasPrefix(inner, "upper:") {
		return inner[len("upper:"):], true
	}
	if idx := strings.LastIndex(inner, ":-"); idx >= 0 {
		return inner[idx+2:], true
	}
	return "", false
}

// IsInspectableResponseType 仅对文本/JSON 响应做泄露扫描，跳过二进制/流式内容
func IsInspectableResponseType(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if ct == "" {
		return false
	}
	if strings.Contains(ct, "text/event-stream") {
		return false
	}
	return strings.Contains(ct, "application/json") ||
		strings.Contains(ct, "+json") ||
		strings.Contains(ct, "text/html") ||
		strings.Contains(ct, "text/plain") ||
		strings.Contains(ct, "application/xml") ||
		strings.Contains(ct, "text/xml")
}

// SafeMaskResponse 同格式脱敏替换，隐藏内部框架类名/堆栈/敏感配置且不破坏客户端解析
func SafeMaskResponse(contentType string, body []byte) []byte {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if strings.Contains(ct, "application/json") || strings.Contains(ct, "+json") || bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) {
		return []byte(`{"code":500,"message":"服务处理异常，请稍后重试","success":false}`)
	}
	if strings.Contains(ct, "text/html") {
		return []byte(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>服务异常</title></head><body><h3>服务处理异常，请稍后重试</h3></body></html>`)
	}
	return []byte("服务处理异常，请稍后重试")
}
