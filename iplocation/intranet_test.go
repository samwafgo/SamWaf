package iplocation

import "testing"

func TestLookupIntranetUnified(t *testing.T) {
	// 即使未加载任何 IP 库，内网/回环/保留地址也应统一识别为"内网"
	m := NewManager()
	t.Cleanup(m.Close)

	intranetIPs := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.1.100",
		"169.254.1.1",
		"100.64.0.1",
		"::1",
		"fc00::1",
		"fd12:3456:789a::1",
		"fe80::1",
		"fe80::1%eth0",
		"::ffff:192.168.1.1",
	}
	for _, ip := range intranetIPs {
		got := m.Lookup(ip)
		if got.Country != "内网" || got.Province != "内网" || got.City != "内网" || got.Unresolved {
			t.Errorf("Lookup(%q) = %+v, want Country/Province/City=内网 and Unresolved=false", ip, got)
		}
		if !IsIntranetIP(ip) {
			t.Errorf("IsIntranetIP(%q) = false, want true", ip)
		}
	}

	publicIPs := []string{"8.8.8.8", "223.5.5.5", "2400:3200::1"}
	for _, ip := range publicIPs {
		if IsIntranetIP(ip) {
			t.Errorf("IsIntranetIP(%q) = true, want false", ip)
		}
		got := m.Lookup(ip)
		if !got.Unresolved {
			t.Errorf("Lookup(%q) without db: got %+v, want Unresolved=true", ip, got)
		}
	}

	if got := m.Lookup("not-an-ip"); !got.Unresolved || got.Country != "无效IP" {
		t.Errorf("Lookup(invalid) = %+v, want Country=无效IP Unresolved=true", got)
	}
}

func TestParseRegionIntranetAliases(t *testing.T) {
	cases := []struct {
		format DBFormat
		raw    string
	}{
		{FormatLegacy, "0|0|0|内网IP|内网IP"},
		{FormatOpenSource, "Reserved|0|0|0"},
		{FormatCompact, "Reserved|0|0|0|US"},
		{FormatStandard, "reserved|0|0|0|0|0"},
		{FormatFull, "0|Reserved|0|0|0|0|0"},
		{FormatOpenSource, "局域网|0|0|0"},
		{FormatOpenSource, "保留地址|0|0|0"},
	}
	for _, tc := range cases {
		got := ParseRegion(tc.raw, tc.format)
		if got.Country != "内网" || got.Province != "内网" || got.City != "内网" {
			t.Errorf("ParseRegion(%q, %q) = %+v, want 内网", tc.raw, tc.format, got)
		}
	}
}
