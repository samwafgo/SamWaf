package wafenginecore

import (
	"net/http"
	"net/url"
	"path"
	"strings"
)

// urlMatchMaxUnescape 路径反复解码的最大轮数
const urlMatchMaxUnescape = 3

// urlMatchCandidates URL 名单比对用的候选值，均为小写
type urlMatchCandidates struct {
	raw        string   // 原始请求目标（含查询串），仅黑名单使用
	rawDecoded string   // 原始请求目标解码一次，仅黑名单使用
	escaped    string   // 转义形式的路径，供白名单比对按转义形式书写的规则
	paths      []string // 路径候选，去重
	query      string   // 原始查询串
}

// buildURLMatchCandidates 由请求构造 URL 名单比对候选。
// 路径来源：Go 已解码一次的 r.URL.Path，以及对转义路径反复解码直到稳定（最多 urlMatchMaxUnescape 轮）的结果。
// 每个来源再派生：去掉路径段参数（;xxx）、截断到首个 ? 或 #；
// 每个派生值同时保留字面形式与规范化形式（反斜杠视为斜杠、消解点段与重复斜杠）。
//
// r 或 r.URL 为空时回退为解析 rawURL；解析失败则不产生路径候选。
func buildURLMatchCandidates(r *http.Request, rawURL string) urlMatchCandidates {
	c := urlMatchCandidates{
		raw:        strings.ToLower(rawURL),
		rawDecoded: strings.ToLower(lenientUnescape(rawURL)),
	}

	var u *url.URL
	if r != nil && r.URL != nil {
		u = r.URL
	} else if parsed, err := url.ParseRequestURI(rawURL); err == nil {
		u = parsed
	} else if parsed, err := url.Parse(rawURL); err == nil {
		u = parsed
	}
	if u == nil {
		return c
	}

	c.query = strings.ToLower(u.RawQuery)
	c.escaped = strings.ToLower(u.EscapedPath())

	decoded := u.EscapedPath()
	for i := 0; i < urlMatchMaxUnescape; i++ {
		next := lenientUnescape(decoded)
		if next == decoded {
			break
		}
		decoded = next
	}
	for _, base := range []string{u.Path, decoded} {
		for _, s := range []string{base, stripPathParams(base)} {
			for _, t := range []string{s, cutAtQueryOrFragment(s)} {
				c.addPath(strings.ToLower(t))
				c.addPath(normalizeMatchPath(t))
			}
		}
	}
	return c
}

func (c *urlMatchCandidates) addPath(p string) {
	for _, existing := range c.paths {
		if existing == p {
			return
		}
	}
	c.paths = append(c.paths, p)
}

// lenientUnescape 解码合法的 %XX，非法转义原样保留，不处理 +
func lenientUnescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			b.WriteByte(unhexDigit(s[i+1])<<4 | unhexDigit(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHexDigit(ch byte) bool {
	return ('0' <= ch && ch <= '9') || ('a' <= ch && ch <= 'f') || ('A' <= ch && ch <= 'F')
}

func unhexDigit(ch byte) byte {
	switch {
	case '0' <= ch && ch <= '9':
		return ch - '0'
	case 'a' <= ch && ch <= 'f':
		return ch - 'a' + 10
	default:
		return ch - 'A' + 10
	}
}

// stripPathParams 去掉每个路径段中 ; 及其后的参数（如 /a;jsessionid=1/b → /a/b）
func stripPathParams(p string) string {
	if !strings.Contains(p, ";") {
		return p
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if j := strings.IndexByte(s, ';'); j >= 0 {
			segs[i] = s[:j]
		}
	}
	return strings.Join(segs, "/")
}

// cutAtQueryOrFragment 解码后的路径里出现 ? 或 # 时截断到其之前
func cutAtQueryOrFragment(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		return p[:i]
	}
	return p
}

// normalizeMatchPath 反斜杠转正斜杠、消解点段与重复斜杠、转小写；
// 原路径以 / 结尾时保留结尾的 /，空路径视为 /。
func normalizeMatchPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	trailing := strings.HasSuffix(p, "/")
	cleaned := path.Clean("/" + p)
	if trailing && cleaned != "/" {
		cleaned += "/"
	}
	return strings.ToLower(cleaned)
}

// subject 规则含 ? 时比对「路径?查询串」（查询串为空则只比路径），否则只比路径
func (c urlMatchCandidates) subject(p string, lowerRule string) string {
	if strings.Contains(lowerRule, "?") && c.query != "" {
		return p + "?" + c.query
	}
	return p
}

// allowHitAll 规则须同时命中所有路径候选，无候选时不命中
func (c urlMatchCandidates) allowHitAll(compareType string, lowerRule string) bool {
	if len(c.paths) == 0 {
		return false
	}
	for _, p := range c.paths {
		if !urlCompareMatch(compareType, c.subject(p, lowerRule), lowerRule) {
			return false
		}
	}
	return true
}

// allowHit 白名单：规则须同时命中所有路径候选。
// 规则按转义形式书写时（如 /files/%E4%B8%AD/），要求转义路径命中原规则，且所有候选命中解码后的规则。
func (c urlMatchCandidates) allowHit(compareType string, ruleURL string) bool {
	lowerRule := strings.ToLower(ruleURL)
	if c.allowHitAll(compareType, lowerRule) {
		return true
	}
	rulePath, ruleQuery, hasQuery := strings.Cut(lowerRule, "?")
	decodedRule := lenientUnescape(rulePath)
	if decodedRule == rulePath {
		return false
	}
	if hasQuery {
		decodedRule += "?" + ruleQuery
	}
	return urlCompareMatch(compareType, c.subject(c.escaped, lowerRule), lowerRule) &&
		c.allowHitAll(compareType, decodedRule)
}

// denyHit 黑名单：原始请求目标（含解码一次的形式）或任一路径候选命中即算命中；
// 路径候选同时以去掉结尾 / 的形式比对。
func (c urlMatchCandidates) denyHit(compareType string, ruleURL string) bool {
	lowerRule := strings.ToLower(ruleURL)
	if urlCompareMatch(compareType, c.raw, lowerRule) || urlCompareMatch(compareType, c.rawDecoded, lowerRule) {
		return true
	}
	for _, p := range c.paths {
		if urlCompareMatch(compareType, c.subject(p, lowerRule), lowerRule) {
			return true
		}
		if len(p) > 1 && strings.HasSuffix(p, "/") {
			if urlCompareMatch(compareType, c.subject(strings.TrimRight(p, "/"), lowerRule), lowerRule) {
				return true
			}
		}
	}
	return false
}

// urlCompareMatch 按比对方式判断 subject 是否命中 rule，二者均须已转小写
func urlCompareMatch(compareType string, subject string, rule string) bool {
	switch compareType {
	case "等于":
		return subject == rule
	case "前缀匹配":
		return strings.HasPrefix(subject, rule)
	case "后缀匹配":
		return strings.HasSuffix(subject, rule)
	case "包含匹配":
		return strings.Contains(subject, rule)
	}
	return false
}
