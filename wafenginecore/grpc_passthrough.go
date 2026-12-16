package wafenginecore

import (
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"context"
	"net/http"
	"strings"
)

const grpcBodyLogPlaceholder = "[gRPC 流式透传，未读取请求体]"

// isGRPCContentType 判断 Content-Type 是否为标准 gRPC 媒体类型（application/grpc 或 application/grpc+<subtype>）。
func isGRPCContentType(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if ct == "" {
		return false
	}
	if idx := strings.IndexByte(ct, ';'); idx >= 0 {
		ct = strings.TrimSpace(ct[:idx])
	}
	return ct == "application/grpc" || strings.HasPrefix(ct, "application/grpc+")
}

// shouldPassthroughGRPC 判定当前请求是否走 gRPC 双向流透传通道。
// 安全门禁：必须同时满足 HTTP/2 协议、标准 application/grpc* 媒体类型、且站点或命中的路径规则显式启用。
func shouldPassthroughGRPC(r *http.Request, hostTarget *wafenginmodel.HostSafe, matchedPathRule *model.HostPathRule) bool {
	if r == nil || hostTarget == nil {
		return false
	}
	// 仅 HTTP/2 请求允许走 gRPC 透传，普通 HTTP/1.1 请求即使携带 application/grpc 头也走常规检测
	if r.ProtoMajor != 2 {
		return false
	}
	if !isGRPCContentType(r.Header.Get("Content-Type")) {
		return false
	}
	if matchedPathRule != nil {
		if matchedPathRule.TargetType == 2 || matchedPathRule.TargetType == 3 {
			return false
		}
		scheme := strings.ToLower(strings.TrimSpace(matchedPathRule.RemoteScheme))
		switch scheme {
		case "grpc", "grpcs":
			return true
		case "http", "https":
			// 路径规则显式指定普通 HTTP/HTTPS 后端时，保持全量 WAF 检测
			return false
		}
	}
	transportCfg := model.ParseTransportConfig(hostTarget.Host.TransportJSON)
	return transportCfg.EnableGRPC == 1
}

// resolveGRPCBackendMode 解析 gRPC 回源传输模式（h2c 或 tls_h2）。
func resolveGRPCBackendMode(hostTarget *wafenginmodel.HostSafe, backendScheme string, pathRule *model.HostPathRule) string {
	if pathRule != nil {
		switch strings.ToLower(strings.TrimSpace(pathRule.RemoteScheme)) {
		case "grpc":
			return model.TransportGRPCBackendH2C
		case "grpcs":
			return model.TransportGRPCBackendTLSH2
		}
	}
	if hostTarget != nil {
		cfg := model.ParseTransportConfig(hostTarget.Host.TransportJSON)
		switch strings.ToLower(strings.TrimSpace(cfg.GRPCBackendMode)) {
		case model.TransportGRPCBackendH2C:
			return model.TransportGRPCBackendH2C
		case model.TransportGRPCBackendTLSH2:
			return model.TransportGRPCBackendTLSH2
		}
	}
	if strings.EqualFold(backendScheme, "https") {
		return model.TransportGRPCBackendTLSH2
	}
	return model.TransportGRPCBackendH2C
}

// applyGRPCTransport 为回源 Transport 启用 HTTP/2（TLS ALPN h2 或明文 h2c），并取消双向流响应头短超时限制。
func applyGRPCTransport(transport *http.Transport, grpcMode string) {
	if transport == nil || grpcMode == "" {
		return
	}
	switch grpcMode {
	case model.TransportGRPCBackendTLSH2:
		transport.ForceAttemptHTTP2 = true
		transport.ResponseHeaderTimeout = 0
	case model.TransportGRPCBackendH2C:
		var protos http.Protocols
		protos.SetUnencryptedHTTP2(true)
		transport.Protocols = &protos
		transport.ResponseHeaderTimeout = 0
	}
}

func isGRPCContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	wafCtx, ok := ctx.Value("waf_context").(innerbean.WafHttpContextData)
	return ok && wafCtx.IsGRPC
}
