package accessgate

import (
	"context"
	"net/http"
)

// authmarker.go 在请求 context 上标记「本次请求已通过 Access 会话校验」。
//
// 为什么不能用请求头或 weblog 快照判断：通过认证之后 AccessGate 会把本模块的
// Cookie 从 r.Header 和 weblog 副本里都剥掉（refreshWeblogCookies），
// PassIdentityHeader=false 时也不会有身份头。于是下游缓存只看到一个「干净」请求，
// 会把某个用户的私有响应当成公共内容缓存给下一个用户。
// context 随 r 传递，resp.Request 克隆的也是同一份 context，剥离动作影响不到它。

type accessAuthenticatedKey struct{}

// MarkAccessAuthenticated 就地给 r 打上 Access 认证标记。
// 就地改写 *r，保证 ServeHTTP 后续读取同一个 *http.Request 时能看到标记。
func MarkAccessAuthenticated(r *http.Request) {
	if r == nil {
		return
	}
	*r = *r.WithContext(context.WithValue(r.Context(), accessAuthenticatedKey{}, true))
}

// IsAccessAuthenticated 报告 r 是否由 AccessGate 标记为已认证会话。
func IsAccessAuthenticated(r *http.Request) bool {
	if r == nil {
		return false
	}
	v, _ := r.Context().Value(accessAuthenticatedKey{}).(bool)
	return v
}
