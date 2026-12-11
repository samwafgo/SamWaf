package wafenginecore

import (
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"SamWaf/wafproxy"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// extractRequestHostname 从 HTTP Host 头（可能带端口或 IPv6 方括号）中提取纯主机名。
func extractRequestHostname(rawHost string) string {
	s := strings.TrimSpace(rawHost)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(s, "[]")
}

// resolveUpstreamSNI 按站点 transport_json 中的回源 SNI 策略计算实际应发送的 TLS ServerName。
// 返回空字符串表示不主动指定 SNI（如 auto 模式下目标为 IP，或 passthrough 模式下客户端以 IP 访问）。
func resolveUpstreamSNI(r *http.Request, host model.Hosts, targetHostname string) string {
	cfg := model.ParseTransportConfig(host.TransportJSON)
	mode := strings.TrimSpace(strings.ToLower(cfg.SNIMode))

	switch mode {
	case model.TransportSNIModeCustom:
		return model.NormalizeSNIHostname(cfg.SNIHost)
	case model.TransportSNIModeSiteHost:
		return model.NormalizeSNIHostname(host.Host)
	case model.TransportSNIModePassthrough:
		if r != nil {
			if r.TLS != nil {
				if sni := model.NormalizeSNIHostname(r.TLS.ServerName); sni != "" {
					return sni
				}
			}
			if h := model.NormalizeSNIHostname(extractRequestHostname(r.Host)); h != "" {
				return h
			}
		}
		return ""
	default: // "" / "auto"：兼容旧版行为，目标为域名时发送该域名，目标为 IP 时不发送
		return model.NormalizeSNIHostname(targetHostname)
	}
}

// resolveFallbackDialAddr 从后端目标 URL 计算默认 TCP 拨号地址（host:port）。
// 当站点未填写 Remote_ip 且 req.URL.Host 因回源 SNI 被改写为业务域名时，
// DialContext 仍按此地址直连真实后端，避免因 SNI 域名解析回自身或错误节点。
func resolveFallbackDialAddr(remoteUrl *url.URL) string {
	if remoteUrl == nil {
		return ""
	}
	hostname := remoteUrl.Hostname()
	if hostname == "" {
		return ""
	}
	port := remoteUrl.Port()
	if port == "" {
		if strings.EqualFold(remoteUrl.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(hostname, port)
}

// wrapProxyWithUpstreamSNI 在反向代理 Director 上包装回源 SNI 覆写：
//  1. 在原 Director 修改 req.Host 之前，基于原始请求计算回源 SNI；
//  2. 执行原 Director，保持 IsTransBackDomain 与自定义 Host 头语义不变；
//  3. 仅对 HTTPS 回源且存在有效 SNI 时改写 req.URL.Host（供 Go Transport 作为 TLS SNI、
//     证书 SAN 校验名与连接池分桶键，既隔离不同 SNI 的连接又不增加 Transport 实例）。
func wrapProxyWithUpstreamSNI(proxy *wafproxy.ReverseProxy, remoteUrl *url.URL, hostTarget *wafenginmodel.HostSafe) {
	if proxy == nil || remoteUrl == nil || hostTarget == nil {
		return
	}
	if !strings.EqualFold(remoteUrl.Scheme, "https") {
		return
	}
	origDirector := proxy.Director
	targetHostname := remoteUrl.Hostname()
	targetPort := remoteUrl.Port()
	if targetPort == "" {
		targetPort = "443"
	}
	hostCfg := hostTarget.Host

	proxy.Director = func(req *http.Request) {
		sni := resolveUpstreamSNI(req, hostCfg, targetHostname)
		if origDirector != nil {
			origDirector(req)
		}
		if strings.EqualFold(req.URL.Scheme, "https") && sni != "" {
			req.URL.Host = net.JoinHostPort(sni, targetPort)
		}
	}
}
