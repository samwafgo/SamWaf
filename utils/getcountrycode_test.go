package utils

import (
	"SamWaf/global"
	"SamWaf/iplocation"
	"os"
	"testing"
)

func TestGetCountryCode(t *testing.T) {
	prevGlobal := global.GIPLOCATION_MANAGER
	global.GIPLOCATION_MANAGER = nil
	iplocation.SetActiveManager(nil)
	t.Cleanup(func() {
		iplocation.SetActiveManager(nil)
		global.GIPLOCATION_MANAGER = prevGlobal
	})

	for _, ip := range []string{"10.0.0.1", "127.0.0.1", "192.168.1.1", "::1", "", "abc", "999.1.1.1"} {
		if got := GetCountryCode(ip); got != "" {
			t.Errorf("GetCountryCode(%q) without managers = %q, want empty", ip, got)
		}
	}

	data, err := os.ReadFile("../cmd/samwaf/exedata/ip2region.xdb")
	if err != nil {
		t.Skipf("builtin ip2region.xdb not available: %v", err)
	}
	m := iplocation.NewManager()
	if err := m.LoadV4Ip2Region(data, iplocation.FormatOpenSource); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)

	// 活跃管理器路径
	iplocation.SetActiveManager(m)
	for ip, want := range map[string]string{
		"8.8.8.8":   "US",
		"77.88.8.8": "RU",
		"1.1.1.1":   "AU",
	} {
		if got := GetCountryCode(ip); got != want {
			t.Errorf("GetCountryCode(%q) = %q, want %q", ip, got, want)
		}
	}
	for _, ip := range []string{"10.0.0.1", "127.0.0.1", "abc"} {
		if got := GetCountryCode(ip); got != "" {
			t.Errorf("GetCountryCode(%q) = %q, want empty", ip, got)
		}
	}

	// 无活跃管理器时回退 global.GIPLOCATION_MANAGER
	iplocation.SetActiveManager(nil)
	global.GIPLOCATION_MANAGER = m
	if got := GetCountryCode("8.8.8.8"); got != "US" {
		t.Errorf("GetCountryCode fallback = %q, want US", got)
	}
}
