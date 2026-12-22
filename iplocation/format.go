package iplocation

import (
	"net"
	"strings"

	"github.com/lionsoul2014/ip2region/binding/golang/xdb"
)

// IsValidDBFormat 检查字段格式名是否在已知枚举内。
func IsValidDBFormat(f string) bool {
	switch DBFormat(f) {
	case FormatLegacy, FormatOpenSource, FormatFull, FormatStandard, FormatCompact:
		return true
	default:
		return false
	}
}

var (
	v4FormatProbeIPs = []string{
		"221.204.213.105",
		"114.114.114.114",
		"223.5.5.5",
		"119.29.29.29",
		"8.8.8.8",
	}
	v6FormatProbeIPs = []string{
		"2400:3200::1",
		"240c::6666",
		"2402:4e00::",
		"2001:4860:4860::8888",
		"2606:4700:4700::1111",
	}
)

// classifyRegionString 根据单条 xdb 原始 region 串区分老版 legacy 与开源版 opensource。
// 无法明确区分（含内网/保留段、商用 6+ 字段格式等）时返回空串，避免误判。
func classifyRegionString(region string) DBFormat {
	region = strings.TrimSpace(region)
	if region == "" {
		return ""
	}
	fields := strings.Split(region, "|")
	if len(fields) == 0 || isIntranetLabel(fields[0]) {
		return ""
	}
	if strings.Contains(fields[len(fields)-1], "内网IP") {
		return ""
	}

	switch len(fields) {
	case 4:
		// 国家|省份|城市|网络运营商
		return FormatOpenSource
	case 5:
		f1 := strings.TrimSpace(fields[1])
		f4 := strings.TrimSpace(fields[4])
		// 新版开源社区库：国家|省份|城市|运营商|ISO2国家码（第 2 段为省份而非 "0"，第 5 段为 2 位国家码）
		if assignedCountryCode(f4) != "" && f1 != "0" {
			return FormatOpenSource
		}
		// 老版内置库：国家|区域|省份|城市|运营商（区域字段常为 "0"，第 5 段不是 2 位国家码）
		if f1 == "0" && assignedCountryCode(f4) == "" {
			return FormatLegacy
		}
	}
	return ""
}

func safeSearchXDB(searcher *xdb.Searcher, ip []byte) (region string, err error) {
	defer func() {
		if r := recover(); r != nil {
			region = ""
			err = nil
		}
	}()
	return searchXDB(searcher, ip)
}

// DetectXDBFormat 通过查询一组稳定公网探针 IP 的原始记录，识别 xdb 属于 legacy 还是 opensource。
// 无法明确判定时返回空串。
func DetectXDBFormat(searcher *xdb.Searcher, isV6 bool) DBFormat {
	if searcher == nil {
		return ""
	}
	probes := v4FormatProbeIPs
	if isV6 {
		probes = v6FormatProbeIPs
	}

	var legacyVotes, openVotes int
	for _, ipStr := range probes {
		parsed := net.ParseIP(ipStr)
		if parsed == nil {
			continue
		}
		var ipBytes []byte
		if isV6 {
			ipBytes = parsed.To16()
		} else {
			ipBytes = parsed.To4()
		}
		if len(ipBytes) == 0 {
			continue
		}
		region, err := safeSearchXDB(searcher, ipBytes)
		if err != nil || region == "" {
			continue
		}
		switch classifyRegionString(region) {
		case FormatLegacy:
			legacyVotes++
		case FormatOpenSource:
			openVotes++
		}
	}

	if openVotes > 0 && openVotes > legacyVotes {
		return FormatOpenSource
	}
	if legacyVotes > 0 && legacyVotes > openVotes {
		return FormatLegacy
	}
	return ""
}

// ResolveXDBFormat 结合用户配置与实际 xdb 探测结果得出最终生效的字段格式。
// 仅在配置为空、legacy 或 opensource 时，按实际文件特征纠正 legacy/opensource 错配；
// 商用格式（full/standard/compact）或其他非预期枚举值原样返回，不做干预。
func ResolveXDBFormat(configured DBFormat, searcher *xdb.Searcher, isV6 bool) DBFormat {
	if configured != "" && configured != FormatLegacy && configured != FormatOpenSource {
		return configured
	}
	if detected := DetectXDBFormat(searcher, isV6); detected != "" {
		return detected
	}
	if configured != "" {
		return configured
	}
	if isV6 {
		return FormatOpenSource
	}
	return FormatLegacy
}

// ParseRegion 根据 DBFormat 将 "|" 分隔的 region 字符串解析为统一的 IPLocationResult
func ParseRegion(region string, format DBFormat) *IPLocationResult {
	if region == "" {
		return &IPLocationResult{}
	}

	fields := strings.Split(region, "|")

	// 辅助函数：安全获取字段，处理 "0" 和空值
	getField := func(index int) string {
		if index >= len(fields) {
			return ""
		}
		val := strings.TrimSpace(fields[index])
		if val == "0" || val == "" {
			return ""
		}
		return val
	}

	result := &IPLocationResult{}

	switch format {
	case FormatLegacy: // 国家|区域|省份|城市|ISP
		result.Country = getField(0)
		result.Region = getField(1)
		result.Province = getField(2)
		result.City = getField(3)
		result.ISP = getField(4)

	case FormatOpenSource: // 国家|省份|城市|网络运营商
		result.Country = getField(0)
		result.Province = getField(1)
		result.City = getField(2)
		result.ISP = getField(3)

	case FormatFull: // 大洲|国家|省份|城市|区县|网络运营商|其他
		result.Region = getField(0)
		result.Country = getField(1)
		result.Province = getField(2)
		result.City = getField(3)
		result.District = getField(4)
		result.ISP = getField(5)

	case FormatStandard: // 国家|省份|城市|区县|网络运营商|其他
		result.Country = getField(0)
		result.Province = getField(1)
		result.City = getField(2)
		result.District = getField(3)
		result.ISP = getField(4)

	case FormatCompact: // 国家|省份|城市|网络运营商|其他
		result.Country = getField(0)
		result.Province = getField(1)
		result.City = getField(2)
		result.ISP = getField(3)

	default:
		// 默认按 legacy 格式处理
		result.Country = getField(0)
		result.Region = getField(1)
		result.Province = getField(2)
		result.City = getField(3)
		result.ISP = getField(4)
	}

	// 处理特殊标记（旧版 "内网IP"、社区版 "Reserved"、ipdb "局域网"/"保留地址" 等）
	if isIntranetLabel(result.Country) || (len(fields) > 0 && strings.Contains(fields[len(fields)-1], "内网IP")) {
		result.Country = "内网"
		result.Province = "内网"
		result.City = "内网"
		result.Region = ""
		result.ISP = ""
	}

	return result
}

func isIntranetLabel(country string) bool {
	switch strings.ToLower(strings.TrimSpace(country)) {
	case "内网", "内网ip", "局域网", "保留地址", "reserved", "private", "lan", "localhost", "loopback":
		return true
	}
	return false
}
