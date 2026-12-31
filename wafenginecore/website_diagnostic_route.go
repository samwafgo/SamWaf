package wafenginecore

import (
	"SamWaf/common/domaintool"
	"SamWaf/utils"
	"context"
	"net"
	"net/http"
	"strings"
)

type listenPortContextKey struct{}

// withListenPort 将监听端口注入请求上下文（供 HTTP/3 等未注入 http.LocalAddrContextKey 的路径使用）。
func withListenPort(ctx context.Context, port string) context.Context {
	if port == "" {
		return ctx
	}
	return context.WithValue(ctx, listenPortContextKey{}, port)
}

// listenPortFromRequest 提取连接实际命中的本地监听端口。
func listenPortFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && addr != nil {
		if _, port, err := net.SplitHostPort(addr.String()); err == nil && port != "" {
			return port
		}
	}
	if port, ok := r.Context().Value(listenPortContextKey{}).(string); ok && port != "" {
		return port
	}
	return ""
}

// normalizeRouteHost 去掉首尾空白与 IPv6 外层方括号，保留域名原始大小写。
func normalizeRouteHost(host string) string {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return host[1 : len(host)-1]
	}
	return host
}

// formatHostPortKey 构造路由表 host:port 键；IPv6 自动使用 net.JoinHostPort 包裹方括号。
func formatHostPortKey(host, port string) string {
	h := normalizeRouteHost(host)
	if port == "" {
		return h
	}
	if strings.Contains(h, ":") {
		return net.JoinHostPort(h, port)
	}
	return h + ":" + port
}

// splitAuthorityHostPort 规范解析 HTTP Host 头中的纯主机名（不含 IPv6 方括号）与端口。
func splitAuthorityHostPort(authority string, secure bool) (string, string) {
	raw := strings.TrimSpace(authority)
	if raw == "" {
		if secure {
			return "", "443"
		}
		return "", "80"
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		if p == "" {
			if secure {
				p = "443"
			} else {
				p = "80"
			}
		}
		return h, p
	}
	pure := normalizeRouteHost(raw)
	if secure {
		return pure, "443"
	}
	return pure, "80"
}

// maskRouteSubdomain 仅对普通域名构造泛域名键；IPv4/IPv6 字面量与 "*" 不做子域名掩码。
func maskRouteSubdomain(pureHost, port string) string {
	if pureHost == "" || pureHost == "*" || net.ParseIP(pureHost) != nil {
		return ""
	}
	key := formatHostPortKey(pureHost, port)
	masked := domaintool.MaskSubdomain(key)
	if masked == key {
		return ""
	}
	return masked
}

type requestHostMatch struct {
	Authority              string
	Host, Port, Code, Kind string
	Found                  bool
	CatchAllLog            string
	Steps                  []string
}

// resolveRequestHost 与请求入口共用同一份路由顺序（不带真实监听端口，兼容存量调用与直连模拟）。
func resolveRequestHost(rt *routingTable, authority string, secure, trace bool) requestHostMatch {
	return resolveRequestHostWithListenPort(rt, authority, "", secure, trace)
}

// resolveRequestHostWithListenPort 两级路由匹配：
// 第 1 级完全保留原有匹配顺序；未命中时，第 2 级按规范化 IPv6 与真实监听端口 listenPort 兜底。
func resolveRequestHostWithListenPort(rt *routingTable, authority, listenPort string, secure, trace bool) requestHostMatch {
	m := requestHostMatch{Host: authority, Kind: "unmatched"}
	if !strings.Contains(m.Host, ":") {
		if secure {
			m.Host += ":443"
		} else {
			m.Host += ":80"
		}
	}
	if strings.Contains(m.Host, ":") {
		parts := strings.Split(m.Host, ":")
		if len(parts) == 2 {
			m.Port = parts[1]
		}
	}
	m.Authority = m.Host
	if trace {
		m.Steps = append(m.Steps, "authority="+m.Authority)
		if listenPort != "" {
			m.Steps = append(m.Steps, "listen_port="+listenPort)
		}
	}
	loose := false
	if targetHost, ok := rt.HostTargetNoPort[utils.GetPureDomain(m.Host)]; ok {
		m.Host = targetHost
		loose = true
		if trace {
			m.Steps = append(m.Steps, "no_port="+targetHost)
		}
	}
	target, ok := rt.HostTarget[m.Host]
	if !ok {
		target, ok = rt.HostTarget[domaintool.MaskSubdomain(m.Host)]
		if ok {
			m.Found, m.Code, m.Kind = true, target.Host.Code, "wildcard"
		}
	} else {
		m.Found, m.Code, m.Kind = true, target.Host.Code, "exact"
		if loose {
			m.Kind = "no_port"
		}
	}
	if !m.Found {
		m.Code, ok = rt.HostTargetMoreDomain[m.Host]
		if ok {
			m.Found, m.Kind = true, "alias"
		} else {
			m.Code, ok = rt.HostTargetMoreDomain[domaintool.MaskSubdomain(m.Host)]
			if ok {
				m.Found, m.Kind = true, "alias_wildcard"
			}
		}
	}
	if trace && m.Found {
		m.Steps = append(m.Steps, m.Kind+"="+m.Code)
	}
	// "*" 通配站点仅在精确域名、泛域名与绑定多域名均未命中时作为兜底，避免覆盖已命中的具体站点。
	if !m.Found {
		if targetHost, ok := rt.HostTargetNoPort["*"]; ok {
			m.Host = targetHost
			target, ok = rt.HostTarget[m.Host]
			if ok {
				m.Found, m.Code, m.Kind = true, target.Host.Code, "catch_all_no_port"
				m.CatchAllLog = "触发*逻辑和来源port"
				if trace {
					m.Steps = append(m.Steps, m.Kind+"="+m.Code)
				}
			}
		} else {
			target, ok = rt.HostTarget["*:"+m.Port]
			if ok {
				m.Found, m.Code, m.Kind = true, target.Host.Code, "catch_all"
				m.CatchAllLog = "触发*逻辑"
				if trace {
					m.Steps = append(m.Steps, m.Kind+"="+m.Code)
				}
			}
		}
	}
	if !secure && !m.Found && m.Port == "80" {
		// 隐式跳转路由只在没有普通站点匹配时生效。
		m.Code = rt.redirectAliasOwner(m.Authority)
		if m.Code != "" {
			m.Found, m.Kind = true, "alias"
		} else if m.Code = rt.redirectAliasOwner(domaintool.MaskSubdomain(m.Authority)); m.Code != "" {
			m.Found, m.Kind = true, "alias_wildcard"
		}
		if m.Found {
			m.Host = m.Authority
			if trace {
				m.Steps = append(m.Steps, m.Kind+"="+m.Code)
			}
		}
	}

	// 第 2 级兜底：仅在第 1 级未命中时执行，不影响任何存量已命中路径。
	if !m.Found {
		pureHost, parsedPort := splitAuthorityHostPort(authority, secure)
		// 2A：IPv6 规范化兜底（补齐无端口 IPv6 的 :80/:443，或修复 IPv6 端口为空导致 * 站未命中）
		if strings.Contains(pureHost, ":") {
			normKey := formatHostPortKey(pureHost, parsedPort)
			if normKey != m.Authority {
				if targetHost, ok := rt.HostTargetNoPort[pureHost]; ok {
					if t, ok2 := rt.HostTarget[targetHost]; ok2 {
						m.Host, m.Port, m.Found, m.Code, m.Kind = targetHost, parsedPort, true, t.Host.Code, "no_port"
					}
				} else if t, ok := rt.HostTarget[normKey]; ok {
					m.Host, m.Port, m.Found, m.Code, m.Kind = normKey, parsedPort, true, t.Host.Code, "exact"
				} else if code, ok := rt.HostTargetMoreDomain[normKey]; ok {
					m.Host, m.Port, m.Found, m.Code, m.Kind = normKey, parsedPort, true, code, "alias"
				}
			}
			if !m.Found {
				if t, ok := rt.HostTarget["*:"+parsedPort]; ok {
					m.Host, m.Port, m.Found, m.Code, m.Kind = normKey, parsedPort, true, t.Host.Code, "catch_all"
					m.CatchAllLog = "触发*逻辑"
				}
			}
			if trace && m.Found {
				m.Steps = append(m.Steps, m.Kind+"="+m.Code)
			}
		}

		// 2B：按真实监听端口兜底（兼容前置反代携带非标端口、HTTPS 终结转 HTTP 等场景）
		if !m.Found && listenPort != "" {
			matchNamedByListenPort := func(candidate string) bool {
				key := formatHostPortKey(candidate, listenPort)
				if t, ok := rt.HostTarget[key]; ok {
					m.Host, m.Port, m.Found, m.Code, m.Kind = key, listenPort, true, t.Host.Code, "listen_port_exact"
					return true
				}
				if masked := maskRouteSubdomain(candidate, listenPort); masked != "" {
					if t, ok := rt.HostTarget[masked]; ok {
						m.Host, m.Port, m.Found, m.Code, m.Kind = key, listenPort, true, t.Host.Code, "listen_port_wildcard"
						return true
					}
				}
				if code, ok := rt.HostTargetMoreDomain[key]; ok {
					m.Host, m.Port, m.Found, m.Code, m.Kind = key, listenPort, true, code, "listen_port_alias"
					return true
				}
				if masked := maskRouteSubdomain(candidate, listenPort); masked != "" {
					if code, ok := rt.HostTargetMoreDomain[masked]; ok {
						m.Host, m.Port, m.Found, m.Code, m.Kind = key, listenPort, true, code, "listen_port_alias_wildcard"
						return true
					}
				}
				return false
			}

			if !matchNamedByListenPort(pureHost) {
				if lower := strings.ToLower(pureHost); lower != pureHost {
					matchNamedByListenPort(lower)
				}
			}
			if !m.Found {
				if t, ok := rt.HostTarget["*:"+listenPort]; ok {
					m.Host, m.Port, m.Found, m.Code, m.Kind = formatHostPortKey(pureHost, listenPort), listenPort, true, t.Host.Code, "listen_port_catch_all"
					m.CatchAllLog = "触发*逻辑(监听端口)"
				}
			}
			if !m.Found && !secure && listenPort == "80" {
				tryRedirect := func(candidate string) bool {
					key := formatHostPortKey(candidate, "80")
					if code := rt.redirectAliasOwner(key); code != "" {
						m.Host, m.Port, m.Found, m.Code, m.Kind = key, "80", true, code, "listen_port_alias"
						return true
					}
					if masked := maskRouteSubdomain(candidate, "80"); masked != "" {
						if code := rt.redirectAliasOwner(masked); code != "" {
							m.Host, m.Port, m.Found, m.Code, m.Kind = key, "80", true, code, "listen_port_alias_wildcard"
							return true
						}
					}
					return false
				}
				if !tryRedirect(pureHost) {
					if lower := strings.ToLower(pureHost); lower != pureHost {
						tryRedirect(lower)
					}
				}
			}
			if trace && m.Found {
				m.Steps = append(m.Steps, m.Kind+"="+m.Code)
			}
		}
	}

	if trace && !m.Found {
		m.Steps = append(m.Steps, "unmatched")
	}
	return m
}
