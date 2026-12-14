package iplocation

import (
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/ipipdotnet/ipdb-go"
	"github.com/oschwald/geoip2-golang"
)

// RegionResult holds normalized ISO 3166-1 alpha-2 country code and optional
// first-level administrative division (province/state).
type RegionResult struct {
	Country  string
	Province string
}

var cnProvinces = []string{
	"北京", "天津", "上海", "重庆",
	"河北", "山西", "辽宁", "吉林", "黑龙江",
	"江苏", "浙江", "安徽", "福建", "江西", "山东",
	"河南", "湖北", "湖南", "广东", "海南",
	"四川", "贵州", "云南", "陕西", "甘肃", "青海",
	"内蒙古", "广西", "西藏", "宁夏", "新疆",
}

var (
	cnProvinceNames   = buildCNProvinceNames()
	specialRegionName = buildSpecialRegionNames()
)

// CNProvinces returns a copy of the 31 canonical mainland China province names.
// Hong Kong, Macao and Taiwan are represented as standalone region codes (HK/MO/TW).
func CNProvinces() []string {
	return slices.Clone(cnProvinces)
}

// IsSpecialRegionCountry reports whether the code is a standalone region code
// that does not take a sub-province value.
func IsSpecialRegionCountry(code string) bool {
	return code == "HK" || code == "MO" || code == "TW"
}

func buildCNProvinceNames() map[string]string {
	aliases := map[string]string{
		"北京":  "北京|北京市|beijing|peking",
		"天津":  "天津|天津市|tianjin",
		"上海":  "上海|上海市|shanghai",
		"重庆":  "重庆|重庆市|重慶|重慶市|chongqing",
		"河北":  "河北|河北省|hebei",
		"山西":  "山西|山西省|shanxi",
		"辽宁":  "辽宁|辽宁省|遼寧|遼寧省|liaoning",
		"吉林":  "吉林|吉林省|jilin",
		"黑龙江": "黑龙江|黑龙江省|黑龍江|黑龍江省|heilongjiang",
		"江苏":  "江苏|江苏省|江蘇|江蘇省|jiangsu",
		"浙江":  "浙江|浙江省|zhejiang",
		"安徽":  "安徽|安徽省|anhui",
		"福建":  "福建|福建省|fujian",
		"江西":  "江西|江西省|jiangxi",
		"山东":  "山东|山东省|山東|山東省|shandong",
		"河南":  "河南|河南省|henan",
		"湖北":  "湖北|湖北省|hubei",
		"湖南":  "湖南|湖南省|hunan",
		"广东":  "广东|广东省|廣東|廣東省|guangdong",
		"海南":  "海南|海南省|hainan",
		"四川":  "四川|四川省|sichuan",
		"贵州":  "贵州|贵州省|貴州|貴州省|guizhou",
		"云南":  "云南|云南省|雲南|雲南省|yunnan",
		"陕西":  "陕西|陕西省|陝西|陝西省|shaanxi",
		"甘肃":  "甘肃|甘肃省|甘肅|甘肅省|gansu",
		"青海":  "青海|青海省|qinghai",
		"内蒙古": "内蒙古|内蒙古自治区|內蒙古|內蒙古自治區|inner mongolia|nei mongol",
		"广西":  "广西|广西壮族自治区|廣西|廣西壯族自治區|guangxi|guangxi zhuangzu zizhiqu",
		"西藏":  "西藏|西藏自治区|西藏自治區|tibet|xizang",
		"宁夏":  "宁夏|宁夏回族自治区|寧夏|寧夏回族自治區|ningxia|ningxia huizu zizhiqu",
		"新疆":  "新疆|新疆维吾尔自治区|新疆維吾爾自治區|xinjiang|xinjiang uygur zizhiqu",
	}
	m := make(map[string]string, len(aliases)*4)
	for canonical, spellings := range aliases {
		for _, s := range strings.Split(spellings, "|") {
			m[countryNameKey(s)] = canonical
		}
	}
	return m
}

func buildSpecialRegionNames() map[string]string {
	aliases := map[string]string{
		"HK": "香港|香港特别行政区|香港特別行政區|中国香港|中國香港|hong kong|hong kong sar|hk",
		"MO": "澳门|澳門|澳门特别行政区|澳門特別行政區|中国澳门|中國澳門|macao|macau|macao sar|mo",
		"TW": "台湾|台灣|臺灣|台湾省|台灣省|臺灣省|中国台湾|中國台灣|中國臺灣|taiwan|tw",
	}
	m := make(map[string]string, 32)
	for code, spellings := range aliases {
		for _, s := range strings.Split(spellings, "|") {
			m[countryNameKey(s)] = code
		}
	}
	return m
}

func specialRegionCode(name string) string {
	return specialRegionName[countryNameKey(name)]
}

func isPlaceholderProvince(raw string) bool {
	if raw == "" || raw == "0" {
		return true
	}
	key := countryNameKey(raw)
	switch key {
	case "0", "未知", "内网", "内网ip", "保留地址", "unknown", "reserved", "private", "lan", "none", "-":
		return true
	}
	return false
}

func stripCNProvinceSuffix(key string) string {
	suffixes := []string{
		"维吾尔自治区", "維吾爾自治區", "壮族自治区", "壯族自治區", "回族自治区", "回族自治區",
		"自治区", "自治區", "特别行政区", "特別行政區", "省", "市",
		" autonomous region", " municipality", " province", " sheng", " shi",
	}
	for _, s := range suffixes {
		if trimmed, ok := strings.CutSuffix(key, s); ok && trimmed != "" {
			return strings.TrimSpace(trimmed)
		}
	}
	return key
}

// NormalizeProvince normalizes a province/subdivision name for the given ISO country code.
// For CN it maps aliases and full administrative suffixes to the canonical 31-province name,
// returning empty when unrecognized. For HK/MO/TW it always returns empty.
func NormalizeProvince(countryCode, raw string) string {
	raw = strings.TrimSpace(raw)
	if isPlaceholderProvince(raw) || IsSpecialRegionCountry(countryCode) {
		return ""
	}
	if countryCode == "CN" {
		key := countryNameKey(raw)
		if canonical, ok := cnProvinceNames[key]; ok {
			return canonical
		}
		if canonical, ok := cnProvinceNames[stripCNProvinceSuffix(key)]; ok {
			return canonical
		}
		return ""
	}
	return raw
}

// MatchProvince checks whether an actual resolved province matches a configured rule province.
func MatchProvince(countryCode, actual, rule string) bool {
	if countryCode == "CN" {
		a := NormalizeProvince("CN", actual)
		r := NormalizeProvince("CN", rule)
		return a != "" && a == r
	}
	a := countryNameKey(NormalizeProvince(countryCode, actual))
	r := countryNameKey(NormalizeProvince(countryCode, rule))
	return a != "" && a == r
}

func normalizeRegion(countryCode, rawProvince string) RegionResult {
	if countryCode == "" {
		return RegionResult{}
	}
	if countryCode == "CN" {
		if sr := specialRegionCode(rawProvince); sr != "" {
			return RegionResult{Country: sr}
		}
		return RegionResult{Country: "CN", Province: NormalizeProvince("CN", rawProvince)}
	}
	if IsSpecialRegionCountry(countryCode) {
		return RegionResult{Country: countryCode}
	}
	return RegionResult{Country: countryCode, Province: NormalizeProvince(countryCode, rawProvince)}
}

// LookupRegion queries the active local database for normalized country code and province.
// Returns empty RegionResult for invalid, internal, non-geographic or unmapped IPs.
func (m *Manager) LookupRegion(ip string) RegionResult {
	addr, err := netip.ParseAddr(ip)
	if m == nil || err != nil || addr.Zone() != "" {
		return RegionResult{}
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return RegionResult{}
	}
	for _, prefix := range nonGeographicPrefixes {
		if prefix.Contains(addr) {
			return RegionResult{}
		}
	}

	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.countryBackend(addr.Is4()).lookupRegion(addr)
}

// ProvinceAvailability reports whether the active local provider can resolve
// province/subdivision data for each address family.
func (m *Manager) ProvinceAvailability() (ipv4, ipv6 bool) {
	if m == nil {
		return false, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.countryBackend(true).provinceAvailable(true), m.countryBackend(false).provinceAvailable(false)
}

func geoSupportsCity(geo *geoip2.Reader) bool {
	if geo == nil {
		return false
	}
	dbType := strings.ToLower(geo.Metadata().DatabaseType)
	if !strings.Contains(dbType, "city") && !strings.Contains(dbType, "enterprise") {
		return false
	}
	record, _ := geo.City(nil)
	return record != nil
}

func (b countryBackend) provinceAvailable(ipv4 bool) bool {
	switch b.source {
	case SourceIp2Region:
		return b.searcher != nil && supportsXDBCountry(b.format)
	case SourceGeoLite2:
		if b.geo == nil {
			return false
		}
		meta := b.geo.Metadata()
		if meta.IPVersion != 6 && (!ipv4 || meta.IPVersion != 4) {
			return false
		}
		return geoSupportsCity(b.geo)
	case SourceIpdb:
		if !b.available(ipv4) {
			return false
		}
		return slices.Contains(b.ipdb.Fields(), "region_name")
	}
	return false
}

func (b countryBackend) lookupRegion(ip netip.Addr) (res RegionResult) {
	// Provider readers index uploaded binary data; an unreadable record is unknown.
	defer func() {
		if recover() != nil {
			res = RegionResult{}
		}
	}()

	switch b.source {
	case SourceIp2Region:
		if b.searcher != nil && supportsXDBCountry(b.format) {
			region, err := searchXDB(b.searcher, ip.AsSlice())
			if err == nil {
				parsed := ParseRegion(region, b.format)
				code := countryCodeFromName(parsed.Country)
				return normalizeRegion(code, parsed.Province)
			}
		}
	case SourceGeoLite2:
		if b.geo != nil {
			netIP := net.IP(ip.AsSlice())
			if geoSupportsCity(b.geo) {
				record, err := b.geo.City(netIP)
				if err == nil {
					code := assignedCountryCode(record.Country.IsoCode)
					prov := ""
					if len(record.Subdivisions) > 0 {
						sub := record.Subdivisions[0]
						prov = sub.Names["zh-CN"]
						if prov == "" {
							prov = sub.Names["en"]
						}
						if prov == "" {
							prov = sub.IsoCode
						}
					}
					return normalizeRegion(code, prov)
				}
			} else {
				record, err := b.geo.Country(netIP)
				if err == nil {
					return normalizeRegion(assignedCountryCode(record.Country.IsoCode), "")
				}
			}
		}
	case SourceIpdb:
		if b.ipdb != nil {
			addr := ip.String()
			info, err := b.ipdb.FindMap(addr, "CN")
			if err == ipdb.ErrNoSupportLanguage {
				info, err = b.ipdb.FindMap(addr, "EN")
			}
			if err == nil {
				code := assignedCountryCode(info["country_code"])
				if code == "" {
					code = countryCodeFromName(info["country_name"])
				}
				return normalizeRegion(code, info["region_name"])
			}
		}
	}
	return RegionResult{}
}
