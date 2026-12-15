package wafenginecore

import (
	"SamWaf/wafproxy"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	// loopDetectHeader 是反向代理出站时附加的内部环路检测请求头。
	// 该头仅写入发往上游源站的出站请求，不返回给客户端，也不落入访问日志。
	loopDetectHeader = "X-Samwaf-Loop"

	// maxProxyLoopHops 表示同一 SamWaf 实例在单个请求链路上允许再次收到自身标记的最大次数。
	// 达到该次数即判定为代理循环并短路返回 HTTP 508 Loop Detected。
	maxProxyLoopHops = 3
)

// getLoopToken 惰性生成并缓存本引擎实例的进程级随机环路检测标识。
func (waf *WafEngine) getLoopToken() string {
	waf.loopTokenOnce.Do(func() {
		var buf [12]byte
		if _, err := rand.Read(buf[:]); err == nil {
			waf.loopToken = hex.EncodeToString(buf[:])
			return
		}
		waf.loopToken = fmt.Sprintf("%x-%p", time.Now().UnixNano(), waf)
	})
	return waf.loopToken
}

// countLoopToken 统计请求头中指定实例标识的出现次数（兼容多行头与逗号分隔形式）。
func countLoopToken(h http.Header, token string) int {
	if h == nil || token == "" {
		return 0
	}
	count := 0
	for _, raw := range h.Values(loopDetectHeader) {
		for _, part := range strings.Split(raw, ",") {
			if strings.TrimSpace(part) == token {
				count++
			}
		}
	}
	return count
}

// appendLoopToken 在出站请求头中以逗号分隔形式追加本实例标识。
func appendLoopToken(h http.Header, token string) {
	if h == nil || token == "" {
		return
	}
	existing := make([]string, 0, 4)
	for _, raw := range h.Values(loopDetectHeader) {
		for _, part := range strings.Split(raw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				existing = append(existing, trimmed)
			}
		}
	}
	existing = append(existing, token)
	h.Set(loopDetectHeader, strings.Join(existing, ","))
}

// detectProxyLoop 检查当前入站请求是否已在本实例上形成代理循环。
func (waf *WafEngine) detectProxyLoop(r *http.Request) (bool, int) {
	if r == nil {
		return false, 0
	}
	hops := countLoopToken(r.Header, waf.getLoopToken())
	return hops >= maxProxyLoopHops, hops
}

// wrapProxyWithLoopGuard 包装反向代理的 Director，在发往上游的出站请求上追加本实例环路标记。
func (waf *WafEngine) wrapProxyWithLoopGuard(proxy *wafproxy.ReverseProxy) {
	if proxy == nil {
		return
	}
	origDirector := proxy.Director
	token := waf.getLoopToken()
	proxy.Director = func(req *http.Request) {
		if origDirector != nil {
			origDirector(req)
		}
		appendLoopToken(req.Header, token)
	}
}
