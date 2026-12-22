package wafbot

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var reSafeBotCode = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// BotPack 对应 builtin.yaml 的完整结构（对齐 wafspecial.RulePack 风格）
type BotPack struct {
	Version     string    `yaml:"version" json:"version"`
	UpdatedAt   string    `yaml:"updated_at" json:"updated_at"`
	Description string    `yaml:"description" json:"description"`
	Bots        []BotSpec `yaml:"bots" json:"bots"`
}

// BotSpec 官方包中单个搜索引擎爬虫的定义
type BotSpec struct {
	Code           string   `yaml:"code" json:"code"`
	Name           string   `yaml:"name" json:"name"`
	FakeName       string   `yaml:"fake_name" json:"fake_name"`
	Category       string   `yaml:"category" json:"category"`
	DefaultEnabled bool     `yaml:"default_enabled" json:"default_enabled"`
	UAKeywords     []string `yaml:"ua_keywords" json:"ua_keywords"`
	PTRSuffixes    []string `yaml:"ptr_suffixes" json:"ptr_suffixes"`
	CIDRs          []string `yaml:"cidrs" json:"cidrs"`
}

// BotOverride 数据库中用户的本地覆盖或自定义爬虫定义
type BotOverride struct {
	Code        string
	Name        string
	IsCustom    bool
	Enabled     bool
	UAKeywords  []string
	PTRSuffixes []string
	ExtraCIDRs  []string
	Remarks     string
}

// BotView 返回给前端的融合视图（官方只读底座 + 用户覆盖层）
type BotView struct {
	Code              string   `json:"code"`
	Name              string   `json:"name"`
	FakeName          string   `json:"fake_name"`
	Category          string   `json:"category"`
	IsCustom          bool     `json:"is_custom"`
	Enabled           bool     `json:"enabled"`
	DefaultEnabled    bool     `json:"default_enabled"`
	UAKeywords        []string `json:"ua_keywords"`
	ExtraUAKeywords   []string `json:"extra_ua_keywords"`
	PTRSuffixes       []string `json:"ptr_suffixes"`
	ExtraPTRSuffixes  []string `json:"extra_ptr_suffixes"`
	OfficialCIDRCount int      `json:"official_cidr_count"`
	ExtraCIDRs        []string `json:"extra_cidrs"`
	OfficialCIDRs     []string `json:"official_cidrs"`
	Remarks           string   `json:"remarks"`
}

// BotTestResult 在线验真沙箱的详细结果
type BotTestResult struct {
	IP                   string `json:"ip"`
	UserAgent            string `json:"user_agent"`
	Matched              bool   `json:"matched"`
	BotCode              string `json:"bot_code"`
	BotName              string `json:"bot_name"`
	IsNormalBot          bool   `json:"is_normal_bot"`
	StrongVerified       bool   `json:"strong_verified"`
	VerifyMethod         string `json:"verify_method"` // cidr | fcrdns | none
	MatchedCIDR          string `json:"matched_cidr"`
	ThreatExcludeCovered bool   `json:"threat_exclude_covered"`
	Detail               string `json:"detail"`
}

// ValidateBotPack 强校验官方爬虫包：唯一性、代码格式、CIDR 合法性（禁止 0.0.0.0/0 与超宽网段）、禁止纯 UA
func ValidateBotPack(pack BotPack) error {
	if len(pack.Bots) == 0 {
		return fmt.Errorf("爬虫包 bots 不能为空")
	}
	seen := make(map[string]bool, len(pack.Bots))
	for _, b := range pack.Bots {
		code := strings.ToLower(strings.TrimSpace(b.Code))
		if !reSafeBotCode.MatchString(code) {
			return fmt.Errorf("非法爬虫标识 code: %q", b.Code)
		}
		if seen[code] {
			return fmt.Errorf("爬虫标识重复: %q", code)
		}
		seen[code] = true
		if strings.TrimSpace(b.Name) == "" {
			return fmt.Errorf("爬虫 %s 缺少名称", code)
		}
		if len(b.UAKeywords) == 0 {
			return fmt.Errorf("爬虫 %s 缺少 ua_keywords", code)
		}
		if len(b.CIDRs) == 0 && len(b.PTRSuffixes) == 0 {
			return fmt.Errorf("爬虫 %s 必须至少配置 cidrs 或 ptr_suffixes 之一（禁止纯 UA 放行）", code)
		}
		if _, err := ParseAndValidateCIDRs(b.CIDRs); err != nil {
			return fmt.Errorf("爬虫 %s 的 cidrs 非法: %w", code, err)
		}
		for _, s := range b.PTRSuffixes {
			s = strings.TrimSpace(s)
			if s == "" || !strings.HasPrefix(s, ".") || !strings.HasSuffix(s, ".") {
				return fmt.Errorf("爬虫 %s 的 ptr_suffixes 格式必须以 '.' 开头和结尾: %q", code, s)
			}
		}
	}
	return nil
}

// ParseAndValidateCIDRs 校验并解析 CIDR / 单 IP 列表。
// 安全护栏：拒绝全网段 (0.0.0.0/0, ::/0) 以及过宽网段（IPv4 < /8，IPv6 < /24）。
func ParseAndValidateCIDRs(raws []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(raws))
	seen := make(map[netip.Prefix]struct{}, len(raws))
	for _, raw := range raws {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var pfx netip.Prefix
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("无效 CIDR %q: %w", s, err)
			}
			pfx = p.Masked()
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("无效 IP %q: %w", s, err)
			}
			addr = addr.Unmap()
			pfx = netip.PrefixFrom(addr, addr.BitLen())
		}
		if pfx.Addr().Is4In6() {
			addr4 := pfx.Addr().Unmap()
			bits := pfx.Bits() - 96
			if bits < 0 {
				bits = 0
			}
			pfx = netip.PrefixFrom(addr4, bits).Masked()
		}
		if pfx.Addr().Is4() {
			if pfx.Bits() == 0 {
				return nil, fmt.Errorf("禁止配置全网段 %q", s)
			}
			if pfx.Bits() < 8 {
				return nil, fmt.Errorf("IPv4 网段过宽（最小前缀 /8）: %q", s)
			}
		} else {
			if pfx.Bits() == 0 {
				return nil, fmt.Errorf("禁止配置全网段 %q", s)
			}
			if pfx.Bits() < 24 {
				return nil, fmt.Errorf("IPv6 网段过宽（最小前缀 /24）: %q", s)
			}
		}
		if _, ok := seen[pfx]; ok {
			continue
		}
		seen[pfx] = struct{}{}
		out = append(out, pfx)
	}
	return out, nil
}

// SplitCleanList 按逗号/换行/分号拆分并去重清理空白
func SplitCleanList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	replacer := strings.NewReplacer("\r\n", "\n", ",", "\n", ";", "\n", "，", "\n")
	parts := strings.Split(replacer.Replace(raw), "\n")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		key := strings.ToLower(p)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	return out
}
