package utils

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// NormalizeRemoteIP 校验并规范化「后端IP(动态域名)」字段（支持 IPv4、IPv6、动态域名）。
// 去首尾空白；对纯 [IPv6] 方括号写法自动剥离为裸 IPv6；
// 若包含协议头、路径、空格或端口号，返回明确中文提示拒绝入库。
func NormalizeRemoteIP(raw string, allowEmpty bool) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		if allowEmpty {
			return "", nil
		}
		return "", errors.New("后端IP不能为空，请填写纯 IP（IPv4/IPv6）或域名，例如 127.0.0.1 或 240e::1")
	}
	if strings.Contains(s, "://") {
		return "", errors.New("后端IP不能包含协议头（如 http:// 或 https://），请仅填写纯 IP（IPv4/IPv6）或域名，例如 127.0.0.1 或 240e::1")
	}
	if strings.ContainsAny(s, " \t\r\n/?#") {
		return "", errors.New("后端IP不能包含空格、路径或查询参数，请仅填写纯 IP 或域名")
	}

	// 处理方括号包裹：[::1] 自动剥离；[::1]:8080 提示去掉端口
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end == -1 {
			return "", errors.New("后端IP格式不正确：方括号未闭合，请填写纯 IPv6 地址（如 240e::1）")
		}
		rest := s[end+1:]
		if rest != "" {
			if strings.HasPrefix(rest, ":") {
				return "", errors.New("后端IP不能包含端口号，请将端口填写到「后端端口」中，后端IP仅填纯 IPv6（如 240e::1）")
			}
			return "", errors.New("后端IP格式不正确，请填写纯 IPv4、纯 IPv6（如 240e::1）或域名")
		}
		inner := s[1:end]
		if !isValidIPOrZone(inner) {
			return "", errors.New("后端IP格式不正确：方括号内不是有效的 IPv6 地址")
		}
		return inner, nil
	}

	// 先判断是否为纯 IP（含 IPv4、IPv6 及带 %zone 的 IPv6）
	if isValidIPOrZone(s) {
		return s, nil
	}

	// 检查是否误拼了端口（如 192.168.1.10:8080 或 ddns.xxxx.com:8080）
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		if host != "" && portStr != "" {
			return "", errors.New("后端IP不能包含端口号，请将端口填写到「后端端口」中，后端IP仅填纯 IP 或域名")
		}
	}

	// 含冒号却既不是合法 IPv6 也不是合法 host:port
	if strings.Contains(s, ":") {
		return "", errors.New("后端IP格式不正确：IPv6 地址无效或包含多余字符，请填写纯 IPv6（如 240e::1）")
	}

	if !isValidBackendHostname(s) {
		return "", errors.New("后端IP格式不正确，请填写有效的 IPv4、IPv6（如 240e::1）或域名")
	}
	return s, nil
}

// NormalizeRemoteHost 校验并规范化「后端域名」字段（要求 http:// 或 https:// 开头）。
// 若主机部分为未加方括号的裸 IPv6（如 http://240e::1），自动补齐为 http://[240e::1]。
// 若包含端口、路径或非法字符，返回明确中文提示拒绝入库。
func NormalizeRemoteHost(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("后端域名不能为空，请填写「协议://域名或IP」（如 http://xxxx.com 或 http://[240e::1]）")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", errors.New("后端域名不能包含空格，请填写「协议://域名或IP」（如 http://xxxx.com 或 http://[240e::1]）")
	}

	var scheme, rest string
	switch {
	case len(s) >= 7 && strings.EqualFold(s[:7], "http://"):
		scheme, rest = "http", s[7:]
	case len(s) >= 8 && strings.EqualFold(s[:8], "https://"):
		scheme, rest = "https", s[8:]
	default:
		return "", errors.New("后端域名必须以 http:// 或 https:// 开头，例如 http://xxxx.com 或 http://[240e::1]")
	}

	if rest == "" {
		return "", errors.New("后端域名缺少主机地址，例如 http://xxxx.com 或 http://[240e::1]")
	}
	if strings.ContainsAny(rest, "/?#") {
		return "", errors.New("后端域名不能包含路径或查询参数，请仅填写「协议://域名或IP」（如 http://xxxx.com）")
	}

	// 允许通配符（如 http://* 或 http://*.xxxx.com）
	if strings.Contains(rest, "*") {
		if strings.Contains(rest, ":") {
			return "", errors.New("后端域名不能包含端口号，请将端口填写到「后端端口」中")
		}
		return scheme + "://" + rest, nil
	}

	// 已带方括号的 IPv6（如 [240e::1]）
	if strings.HasPrefix(rest, "[") {
		end := strings.Index(rest, "]")
		if end == -1 {
			return "", errors.New("后端域名格式不正确：IPv6 方括号未闭合")
		}
		if end+1 < len(rest) {
			if rest[end+1] == ':' {
				return "", errors.New("后端域名不能包含端口号，请将端口填写到「后端端口」中，例如 http://[240e::1]")
			}
			return "", errors.New("后端域名格式不正确，请填写「协议://域名或IP」（如 http://[240e::1]）")
		}
		inner := rest[1:end]
		if !isValidIPOrZone(inner) {
			return "", errors.New("后端域名格式不正确：方括号内不是有效的 IPv6 地址")
		}
		return scheme + "://[" + inner + "]", nil
	}

	// 未加方括号的裸 IPv6（如 http://240e::1）自动补齐方括号
	if isValidIPOrZone(rest) {
		if strings.Contains(rest, ":") {
			return scheme + "://[" + rest + "]", nil
		}
		return scheme + "://" + rest, nil
	}

	// 误带端口（如 http://192.168.1.10:8080 或 http://xxxx.com:8080）
	if host, portStr, err := net.SplitHostPort(rest); err == nil && host != "" && portStr != "" {
		return "", errors.New("后端域名不能包含端口号，请将端口填写到「后端端口」中，例如 http://" + host)
	}

	if strings.Contains(rest, ":") {
		return "", errors.New("后端域名格式不正确：IPv6 地址请用方括号包裹且不要包含端口，例如 http://[240e::1]")
	}
	if !isValidBackendHostname(rest) {
		return "", errors.New("后端域名格式不正确，请填写有效的「协议://域名或IP」")
	}
	return scheme + "://" + rest, nil
}

// NormalizePathRuleRemoteHost 校验并规范化路径规则的后端主机（不带 scheme，可为域名、IPv4 或 IPv6）。
func NormalizePathRuleRemoteHost(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if strings.Contains(s, "://") {
		return "", errors.New("路径规则后端主机不能包含协议头（如 http://），请在「后端协议」中选择协议")
	}
	if strings.ContainsAny(s, " \t\r\n/?#") {
		return "", errors.New("路径规则后端主机不能包含空格或路径")
	}
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end == -1 {
			return "", errors.New("路径规则后端主机格式不正确：IPv6 方括号未闭合")
		}
		if end+1 < len(s) {
			return "", errors.New("路径规则后端主机不能包含端口号，请填写到「后端端口」中")
		}
		inner := s[1:end]
		if !isValidIPOrZone(inner) {
			return "", errors.New("路径规则后端主机方括号内不是有效的 IPv6 地址")
		}
		return inner, nil
	}
	if isValidIPOrZone(s) {
		return s, nil
	}
	if host, portStr, err := net.SplitHostPort(s); err == nil && host != "" && portStr != "" {
		return "", errors.New("路径规则后端主机不能包含端口号，请填写到「后端端口」中")
	}
	if strings.Contains(s, ":") || !isValidBackendHostname(s) {
		return "", errors.New("路径规则后端主机格式不正确，请填写有效的 IP 或域名")
	}
	return s, nil
}

// SanitizeDialHost 运行时兜底清洗拨号主机，兼容存量配置中误存的协议头、方括号或尾部路径，
// 返回可直接传给 net.JoinHostPort 的裸 host。
func SanitizeDialHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "://"); idx != -1 {
		s = s[idx+3:]
	}
	if idx := strings.IndexAny(s, "/?#"); idx != -1 {
		s = s[:idx]
	}
	// [ipv6]:port 或 [ipv6]
	if strings.HasPrefix(s, "[") {
		if end := strings.Index(s, "]"); end > 1 {
			return s[1:end]
		}
		return strings.Trim(s, "[]")
	}
	// 非纯 IPv6 的 host:port 形式（如存量误填 192.168.1.10:8080）
	if !isValidIPOrZone(s) {
		if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
			return host
		}
	}
	return s
}

// BuildBackendTargetURL 安全拼装后端目标 URL，保证 IPv6 自动包裹方括号且与端口正确分隔。
// remoteHost 可为 "http://example.com"、"http://[::1]"、"http://::1"、"http://*" 等；
// 当 isWildcard 为 true 且 remoteHost 含 "*" 时，先用 fallbackIP（IPv6 自动加方括号）替换 "*"。
func BuildBackendTargetURL(remoteHost string, remotePort int, fallbackIP string, isWildcard bool) string {
	raw := strings.TrimSpace(remoteHost)
	if raw == "" {
		return ""
	}
	if isWildcard && strings.Contains(raw, "*") {
		rep := SanitizeDialHost(fallbackIP)
		if strings.Contains(rep, ":") {
			rep = "[" + rep + "]"
		}
		raw = strings.ReplaceAll(raw, "*", rep)
	}

	scheme := ""
	rest := raw
	if idx := strings.Index(raw, "://"); idx != -1 {
		scheme = raw[:idx]
		rest = raw[idx+3:]
	} else {
		// 保持无 scheme 时的原行为，避免改变既有错误处理逻辑
		if remotePort > 0 {
			return raw + ":" + strconv.Itoa(remotePort)
		}
		return raw
	}

	// 拆出可能存在的路径/查询串
	pathSuffix := ""
	if idx := strings.IndexAny(rest, "/?#"); idx != -1 {
		pathSuffix = rest[idx:]
		rest = rest[:idx]
	}

	// 仅在 host 本身未显式带端口时追加 remotePort
	hostOnly := rest
	hasPort := false
	if strings.HasPrefix(rest, "[") {
		if end := strings.Index(rest, "]"); end != -1 {
			hostOnly = rest[1:end]
			if end+1 < len(rest) && rest[end+1] == ':' {
				hasPort = true
			}
		}
	} else if !isValidIPOrZone(rest) {
		if h, p, err := net.SplitHostPort(rest); err == nil && h != "" && p != "" {
			hostOnly = h
			hasPort = true
		}
	}

	var authority string
	if hasPort {
		authority = rest
	} else if remotePort > 0 {
		authority = net.JoinHostPort(hostOnly, strconv.Itoa(remotePort))
	} else if strings.Contains(hostOnly, ":") {
		authority = "[" + hostOnly + "]"
	} else {
		authority = hostOnly
	}
	return scheme + "://" + authority + pathSuffix
}

// BuildSchemeHostPortURL 按指定 scheme、host（可为裸 IPv6/带括号 IPv6/域名）和可选端口拼装 URL。
func BuildSchemeHostPortURL(scheme, host string, port int) string {
	h := SanitizeDialHost(host)
	var authority string
	if port > 0 {
		authority = net.JoinHostPort(h, strconv.Itoa(port))
	} else if strings.Contains(h, ":") {
		authority = "[" + h + "]"
	} else {
		authority = h
	}
	return scheme + "://" + authority
}

// FormatHostHeaderFromURL 从目标 URL 提取适用于 HTTP Host 请求头的主机名（不含端口；IPv6 自动加方括号）。
func FormatHostHeaderFromURL(target *url.URL) string {
	if target == nil {
		return ""
	}
	hostname := target.Hostname()
	if hostname == "" {
		return ""
	}
	if strings.Contains(hostname, ":") {
		return "[" + hostname + "]"
	}
	return hostname
}

func isValidIPOrZone(s string) bool {
	if s == "" {
		return false
	}
	ipPart := s
	if idx := strings.Index(s, "%"); idx != -1 {
		ipPart = s[:idx]
		zone := s[idx+1:]
		if zone == "" {
			return false
		}
		// 仅 IPv6 允许带 %zone
		ip := net.ParseIP(ipPart)
		return ip != nil && ip.To4() == nil
	}
	return net.ParseIP(ipPart) != nil
}

func isValidBackendHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
				return false
			}
		}
	}
	return true
}
