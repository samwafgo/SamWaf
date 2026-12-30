package i18n

import (
	"slices"
	"testing"
)

func TestCountryName(t *testing.T) {
	cases := []struct {
		lang, code, want string
	}{
		{langZH, "RU", "俄罗斯"},
		{langZH, "US", "美国"},
		{langZH, "CN", "中国"},
		{langEN, "RU", "Russia"},
		{langEN, "US", "United States"},
		{langEN, "CN", "China"},
		{langRU, "RU", "Россия"},
		{langRU, "US", "Соединенные Штаты"},
		{langRU, "CN", "Китай"},
		{langZH, "LAN", "内网"},
		{langEN, "LAN", "Local network"},
		{langRU, "LAN", "Локальная сеть"},
		{langEN, "PRIVATE", "Local network"},
		{langRU, "private", "Локальная сеть"},
		{langZH, "ru", "俄罗斯"},
		{langEN, "ZZ", "ZZ"},
		{langRU, "  XX ", "XX"},
		{langEN, "", ""},
	}
	for _, tc := range cases {
		if got := CountryName(tc.lang, tc.code); got != tc.want {
			t.Errorf("CountryName(%q, %q) = %q, want %q", tc.lang, tc.code, got, tc.want)
		}
	}
}

func TestCountryCodeFromName(t *testing.T) {
	cases := map[string]string{
		"俄罗斯":                      "RU",
		"Russia":                   "RU",
		"Россия":                   "RU",
		"中国":                       "CN",
		"China":                    "CN",
		"美国":                       "US",
		"United States":            "US",
		"United States of America": "US",
		"USA":                      "US",
		"UK":                       "GB",
		"United Kingdom":           "GB",
		"Великобритания":           "GB",
		"刚果金":                      "CD",
		"香港":                       "HK",
		"台湾":                       "TW",
		"澳门":                       "MO",
		"Czech Republic":           "CZ",
		"Vietnam":                  "VN",
		"South Korea":              "KR",
		"Türkiye":                  "TR",
		"Turkey":                   "TR",
		"ru":                       "RU",
		" RU ":                     "RU",
		"内网":                       "LAN",
		"内网IP":                     "LAN",
		"local network":            "LAN",
		"Локальная сеть":           "LAN",
		"":                         "",
		"  ":                       "",
		"неизвестная страна":       "",
		"欧洲":                       "",
		"亚太地区":                     "",
	}
	for input, want := range cases {
		if got := CountryCodeFromName(input); got != want {
			t.Errorf("CountryCodeFromName(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestCountryFilterValues(t *testing.T) {
	ru := CountryFilterValues("RU")
	for _, want := range []string{"RU", "Russia", "俄罗斯", "Россия"} {
		if !slices.Contains(ru, want) {
			t.Errorf("CountryFilterValues(RU) missing %q: %v", want, ru)
		}
	}
	if len(ru) != len(slices.Compact(slices.Sorted(slices.Values(ru)))) {
		t.Errorf("CountryFilterValues(RU) contains duplicates: %v", ru)
	}
	again := CountryFilterValues("Russia")
	if !slices.Equal(ru, again) {
		t.Errorf("CountryFilterValues not deterministic: %v vs %v", ru, again)
	}

	lan := CountryFilterValues("LAN")
	wantLAN := []string{"内网", "Local network", "Локальная сеть"}
	if !slices.Equal(lan, wantLAN) {
		t.Errorf("CountryFilterValues(LAN) = %v, want %v", lan, wantLAN)
	}

	if got := CountryFilterValues("unknown place"); len(got) != 0 {
		t.Errorf("CountryFilterValues(unknown) = %v, want empty", got)
	}
}

func TestKnownRegionLabel(t *testing.T) {
	cases := []struct {
		lang, raw, want string
	}{
		{langZH, "欧洲", "欧洲"},
		{langEN, "欧洲", "Europe"},
		{langRU, "欧洲", "Европа"},
		{langZH, "亚太地区", "亚太地区"},
		{langEN, "亚太地区", "Asia-Pacific"},
		{langRU, "亚太地区", "Азиатско-Тихоокеанский регион"},
		{langEN, "北美洲", "North America"},
		{langRU, "北美洲", "Северная Америка"},
		{langEN, "南美洲", "South America"},
		{langRU, "南美洲", "Южная Америка"},
		{langEN, "非洲", "Africa"},
		{langRU, "非洲", "Африка"},
		{langEN, "大洋洲", "Oceania"},
		{langRU, "大洋洲", "Океания"},
		{langEN, "亚洲", "Asia"},
		{langRU, "亚洲", "Азия"},
		{langEN, "中东", "Middle East"},
		{langRU, "中东", "Ближний Восток"},
		{langEN, "其他", "Other"},
		{langRU, "其他", "Другое"},
		{langZH, "未知", "未知"},
		{langEN, "未知", "Unknown"},
		{langRU, "未知", "Неизвестно"},
		{langZH, "内网", "内网"},
		{langEN, "内网", "Local network"},
		{langRU, "内网", "Локальная сеть"},
		{langEN, "内网IP", "Local network"},
		{langRU, "内网IP", "Локальная сеть"},
		{langEN, "无效IP", "Invalid IP"},
		{langRU, "无效IP", "Некорректный IP"},
		{langEN, "查询失败", "Lookup failed"},
		{langRU, "查询失败", "Ошибка запроса"},
		{langEN, "未配置", "Not configured"},
		{langRU, "未配置", "Не настроено"},
		{langEN, "RU", "Russia"},
		{langRU, "RU", "Россия"},
		{langEN, "неизвестный регион", "неизвестный регион"},
		{langRU, "unknown place", "unknown place"},
	}
	for _, tc := range cases {
		if got := KnownRegionLabel(tc.lang, tc.raw); got != tc.want {
			t.Errorf("KnownRegionLabel(%q, %q) = %q, want %q", tc.lang, tc.raw, got, tc.want)
		}
	}
}
