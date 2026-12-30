package iplocation

import (
	"net/netip"
	"strings"
	"sync/atomic"
)

var activeManager atomic.Pointer[Manager]

// SetActiveManager 注册全局活跃的 IP 地理位置管理器（nil 表示清空）。
func SetActiveManager(m *Manager) {
	activeManager.Store(m)
}

// ActiveManager 返回当前注册的活跃管理器；未注册时返回 nil。
func ActiveManager() *Manager {
	return activeManager.Load()
}

// CountryCodeForIP 返回 IP 对应的 ISO 3166-1 alpha-2 国家码。
// 私网、回环、链路本地及保留地址段返回 ("", true)；非法 IP 返回 ("", false)。
// 公网 IP 查活跃管理器，无管理器或未命中时返回 ("", false)。
func CountryCodeForIP(ip string) (code string, isPrivate bool) {
	trimmed := strings.TrimSpace(ip)
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return "", false
	}
	if isIntranetAddr(addr) {
		return "", true
	}
	m := activeManager.Load()
	if m == nil {
		return "", false
	}
	return m.LookupCountryCode(trimmed), false
}
