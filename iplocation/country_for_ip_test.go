package iplocation

import (
	"os"
	"testing"
)

func TestCountryCodeForIPPrivateAndInvalid(t *testing.T) {
	SetActiveManager(nil)
	t.Cleanup(func() { SetActiveManager(nil) })

	for _, ip := range []string{
		"10.0.0.1", "127.0.0.1", "192.168.1.1", "::1", "169.254.1.1",
		"100.64.0.1", "172.16.0.1",
	} {
		code, isPrivate := CountryCodeForIP(ip)
		if code != "" || !isPrivate {
			t.Errorf("CountryCodeForIP(%q) = (%q, %t), want (\"\", true)", ip, code, isPrivate)
		}
	}

	for _, ip := range []string{"", "abc", "999.1.1.1", "  "} {
		code, isPrivate := CountryCodeForIP(ip)
		if code != "" || isPrivate {
			t.Errorf("CountryCodeForIP(%q) = (%q, %t), want (\"\", false)", ip, code, isPrivate)
		}
	}

	// 公网 IP 但无活跃管理器：不 panic，返回 ("", false)
	for _, ip := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		code, isPrivate := CountryCodeForIP(ip)
		if code != "" || isPrivate {
			t.Errorf("CountryCodeForIP(%q) without manager = (%q, %t), want (\"\", false)", ip, code, isPrivate)
		}
	}
}

func TestCountryCodeForIPBuiltinXDB(t *testing.T) {
	data, err := os.ReadFile(builtinV4Path)
	if err != nil {
		t.Skipf("builtin ip2region.xdb not available: %v", err)
	}

	m := NewManager()
	if err := m.LoadV4Ip2Region(data, FormatOpenSource); err != nil {
		t.Fatal(err)
	}
	SetActiveManager(m)
	t.Cleanup(func() {
		SetActiveManager(nil)
		m.Close()
	})

	// 内置旧版 xdb：8.8.8.8=美国(US)、77.88.8.8=俄罗斯(RU)、1.1.1.1=澳大利亚(AU)
	for ip, want := range map[string]string{
		"8.8.8.8":   "US",
		"77.88.8.8": "RU",
		"1.1.1.1":   "AU",
	} {
		code, isPrivate := CountryCodeForIP(ip)
		if code != want || isPrivate {
			t.Errorf("CountryCodeForIP(%q) = (%q, %t), want (%q, false)", ip, code, isPrivate, want)
		}
	}

	// ISP 字段不得是 ISO 国家码
	if isp := m.Lookup("77.88.8.8").ISP; assignedCountryCode(isp) != "" {
		t.Errorf("Lookup(77.88.8.8).ISP = %q, must not be an ISO country code", isp)
	}
}

func TestSanitizeLookupISP(t *testing.T) {
	for _, tc := range []struct {
		country, isp, want string
	}{
		{"Russia", "RU", ""},
		{"Россия", "RU", ""},
		{"俄罗斯", "RU", ""},
		{"US", "US", ""},
		{"United States", "US", ""},
		{"中国", "联通", "联通"},
		{"United States", "Google LLC", "Google LLC"},
		{"Russia", "Smart", "Smart"},
		{"", "", ""},
	} {
		if got := sanitizeLookupISP(tc.country, tc.isp); got != tc.want {
			t.Errorf("sanitizeLookupISP(%q, %q) = %q, want %q", tc.country, tc.isp, got, tc.want)
		}
	}
}

func TestLookupSanitizesISOCodeInISP(t *testing.T) {
	m := NewManager()
	t.Cleanup(m.Close)

	if err := m.LoadV4Ip2Region(xdbCountryFixture("77.88.8.8", "Russia|Moscow|Moscow||RU"), FormatLegacy); err != nil {
		t.Fatal(err)
	}
	res := m.Lookup("77.88.8.8")
	if res.ISP != "" {
		t.Fatalf("Lookup(77.88.8.8).ISP = %q, want empty after sanitize", res.ISP)
	}
	if got := m.LookupCountryCode("77.88.8.8"); got != "RU" {
		t.Fatalf("LookupCountryCode(77.88.8.8) = %q, want RU", got)
	}

	// IPv6 分支：4 字段 opensource "country|province|city|ISP" 且 ISP 误落 ISO 码
	if err := m.LoadV6Ip2Region(xdbCountryFixture("2400:dead::1", "Russia|Moscow||RU"), FormatOpenSource); err != nil {
		t.Fatal(err)
	}
	v6res := m.Lookup("2400:dead::1")
	if v6res.ISP != "" {
		t.Fatalf("Lookup(2400:dead::1).ISP = %q, want empty after sanitize", v6res.ISP)
	}
	if got := m.LookupCountryCode("2400:dead::1"); got != "RU" {
		t.Fatalf("LookupCountryCode(2400:dead::1) = %q, want RU", got)
	}
}
