package iplocation

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCNProvinces(t *testing.T) {
	provinces := CNProvinces()
	if len(provinces) != 31 {
		t.Fatalf("expected 31 mainland CN provinces, got %d", len(provinces))
	}
	for _, want := range []string{"北京", "上海", "广东", "内蒙古", "广西", "新疆", "西藏", "宁夏"} {
		if !slices.Contains(provinces, want) {
			t.Errorf("missing province %q", want)
		}
	}
	for _, excluded := range []string{"香港", "澳门", "台湾", "中国香港", "中国澳门", "中国台湾"} {
		if slices.Contains(provinces, excluded) {
			t.Errorf("special region %q must not be in CNProvinces", excluded)
		}
	}
	provinces[0] = "MUTATED"
	if CNProvinces()[0] != "北京" {
		t.Fatal("returned slice must be a clone")
	}
}

func TestNormalizeAndMatchProvince(t *testing.T) {
	for _, tc := range []struct {
		country, raw, want string
	}{
		{"CN", "北京", "北京"},
		{"CN", "北京市", "北京"},
		{"CN", "Beijing", "北京"},
		{"CN", "Beijing Municipality", "北京"},
		{"CN", "广东省", "广东"},
		{"CN", "廣東省", "广东"},
		{"CN", "Guangdong Province", "广东"},
		{"CN", "广西壮族自治区", "广西"},
		{"CN", "内蒙古自治区", "内蒙古"},
		{"CN", "Inner Mongolia", "内蒙古"},
		{"CN", "新疆维吾尔自治区", "新疆"},
		{"CN", "宁夏回族自治区", "宁夏"},
		{"CN", "西藏自治区", "西藏"},
		{"CN", "Tibet", "西藏"},
		{"CN", "黑龙江省", "黑龙江"},
		{"CN", "0", ""},
		{"CN", "内网", ""},
		{"CN", "未知", ""},
		{"CN", "香港", ""},
		{"HK", "香港", ""},
		{"MO", "澳门", ""},
		{"TW", "台湾", ""},
		{"US", " California ", "California"},
		{"US", "0", ""},
	} {
		if got := NormalizeProvince(tc.country, tc.raw); got != tc.want {
			t.Errorf("NormalizeProvince(%q, %q) = %q, want %q", tc.country, tc.raw, got, tc.want)
		}
	}

	if !MatchProvince("CN", "北京市", "北京") {
		t.Error("expected 北京市 to match 北京")
	}
	if !MatchProvince("CN", "Guangdong Sheng", "广东") {
		t.Error("expected Guangdong Sheng to match 广东")
	}
	if MatchProvince("CN", "上海", "北京") {
		t.Error("上海 must not match 北京")
	}
	if !MatchProvince("US", "california", "California") {
		t.Error("foreign province match must be case-insensitive")
	}
	if MatchProvince("US", "", "California") {
		t.Error("empty province must not match")
	}
}

func TestLookupRegionXDBAndSpecialRegions(t *testing.T) {
	m := NewManager()
	t.Cleanup(m.Close)

	const v6 = "2400:3200::1"
	for _, tc := range []struct {
		format DBFormat
		raw    string
		want   RegionResult
	}{
		{FormatLegacy, "中国|0|北京市|北京市|电信", RegionResult{Country: "CN", Province: "北京"}},
		{FormatLegacy, "中国|0|广东省|深圳市|电信", RegionResult{Country: "CN", Province: "广东"}},
		{FormatLegacy, "中国|0|香港|香港|电讯盈科", RegionResult{Country: "HK", Province: ""}},
		{FormatLegacy, "中国|0|澳门|澳门|CTM", RegionResult{Country: "MO", Province: ""}},
		{FormatLegacy, "中国|0|台湾|台北|中华电信", RegionResult{Country: "TW", Province: ""}},
		{FormatOpenSource, "中国|广西壮族自治区|南宁|联通", RegionResult{Country: "CN", Province: "广西"}},
		{FormatStandard, "美国|California|Los Angeles|0|ISP|0", RegionResult{Country: "US", Province: "California"}},
		{FormatLegacy, "中国|0|0|0|电信", RegionResult{Country: "CN", Province: ""}},
	} {
		if err := m.LoadV6Ip2Region(xdbCountryFixture(v6, tc.raw), tc.format); err != nil {
			t.Fatal(err)
		}
		v4Avail, v6Avail := m.ProvinceAvailability()
		if v4Avail || !v6Avail {
			t.Fatalf("ProvinceAvailability() = (%t, %t), want (false, true)", v4Avail, v6Avail)
		}
		if got := m.LookupRegion(v6); got != tc.want {
			t.Errorf("raw=%q: LookupRegion = %+v, want %+v", tc.raw, got, tc.want)
		}
		if got := m.LookupCountryCode(v6); got != tc.want.Country {
			t.Errorf("raw=%q: LookupCountryCode = %q, want %q", tc.raw, got, tc.want.Country)
		}
	}
}

func TestLookupRegionGeoLiteCityAndCountry(t *testing.T) {
	m := NewManager()
	t.Cleanup(m.Close)

	if err := m.LoadV4GeoLite2(mmdbCountryFixture(4, "GeoLite2-Country")); err != nil {
		t.Fatal(err)
	}
	v4C, _ := m.CountryAvailability()
	v4P, _ := m.ProvinceAvailability()
	if !v4C || v4P {
		t.Fatalf("GeoLite2-Country availability: country=%t province=%t, want true/false", v4C, v4P)
	}
	if got := m.LookupRegion("8.8.8.8"); got != (RegionResult{Country: "DE", Province: ""}) {
		t.Fatalf("GeoLite2-Country LookupRegion = %+v, want DE/empty", got)
	}

	if err := m.LoadV4GeoLite2(mmdbCityFixture(4, "GeoLite2-City", "CN", "北京市")); err != nil {
		t.Fatal(err)
	}
	v4C, _ = m.CountryAvailability()
	v4P, _ = m.ProvinceAvailability()
	if !v4C || !v4P {
		t.Fatalf("GeoLite2-City availability: country=%t province=%t, want true/true", v4C, v4P)
	}
	if got := m.LookupRegion("8.8.8.8"); got != (RegionResult{Country: "CN", Province: "北京"}) {
		t.Fatalf("GeoLite2-City LookupRegion = %+v, want CN/北京", got)
	}
}

func TestLookupRegionIPDB(t *testing.T) {
	m := NewManager()
	t.Cleanup(m.Close)

	// Without region_name: country available, province unavailable.
	p1 := filepath.Join(t.TempDir(), "country_only.ipdb")
	if err := os.WriteFile(p1, ipdbCountryFixture(t, "CN", 1, []string{"country_name"}, "中国"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.LoadIpdb(p1); err != nil {
		t.Fatal(err)
	}
	m.SetBothSourceIpdb()
	if v4P, v6P := m.ProvinceAvailability(); v4P || v6P {
		t.Fatalf("country-only ipdb ProvinceAvailability = (%t, %t), want (false, false)", v4P, v6P)
	}

	// With region_name: province available + HK normalization.
	p2 := filepath.Join(t.TempDir(), "city.ipdb")
	if err := os.WriteFile(p2, ipdbCountryFixture(t, "CN", 3, []string{"country_name", "region_name"}, "中国\t香港"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.LoadIpdb(p2); err != nil {
		t.Fatal(err)
	}
	if v4P, v6P := m.ProvinceAvailability(); !v4P || !v6P {
		t.Fatalf("city ipdb ProvinceAvailability = (%t, %t), want (true, true)", v4P, v6P)
	}
	if got := m.LookupRegion("8.8.8.8"); got != (RegionResult{Country: "HK", Province: ""}) {
		t.Fatalf("ipdb HK LookupRegion = %+v, want HK/empty", got)
	}
}

// One MaxMind City node returning country.iso_code and subdivisions[0].names.zh-CN.
func mmdbCityFixture(version byte, databaseType, countryISO, subZh string) []byte {
	text := func(s string) []byte { return append([]byte{0x40 | byte(len(s))}, s...) }
	// { "country": { "iso_code": countryISO }, "subdivisions": [ { "names": { "zh-CN": subZh } } ] }
	left := []byte{0xe2}
	left = append(left, text("country")...)
	left = append(left, 0xe1)
	left = append(left, text("iso_code")...)
	left = append(left, text(countryISO)...)
	left = append(left, text("subdivisions")...)
	left = append(left, 0x01, 0x04) // array (extended type 4 = 11-7) of len 1
	left = append(left, 0xe1)
	left = append(left, text("names")...)
	left = append(left, 0xe1)
	left = append(left, text("zh-CN")...)
	left = append(left, text(subZh)...)

	right := []byte{0xe0} // empty map
	data := append([]byte{0, 0, 17, 0, 0, 17 + byte(len(left))}, make([]byte, 16)...)
	data = append(data, left...)
	data = append(data, right...)
	data = append(data, "\xab\xcd\xefMaxMind.com"...)
	data = append(data, 0xe4)
	data = append(append(data, text("node_count")...), 0xc1, 1)
	data = append(append(data, text("record_size")...), 0xa1, 24)
	data = append(append(data, text("ip_version")...), 0xa1, version)
	return append(append(data, text("database_type")...), text(databaseType)...)
}
