package wafbot

import (
	_ "embed"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"gopkg.in/yaml.v3"
)

//go:embed packs/builtin.yaml
var builtinPackYAML []byte

// CompiledBot 编译后的单条爬虫匹配器（构建完只读）
type CompiledBot struct {
	Code             string
	Name             string
	FakeName         string
	Category         string
	IsCustom         bool
	Enabled          bool
	DefaultEnabled   bool
	UAKeywordsLower  []string
	OfficialUA       []string
	ExtraUA          []string
	PTRSuffixes      []string
	OfficialPTR      []string
	ExtraPTR         []string
	OfficialPrefixes []netip.Prefix
	ExtraPrefixes    []netip.Prefix
	OfficialCIDRs    []string
	ExtraCIDRs       []string
	Remarks          string
}

func (cb *CompiledBot) matchCIDR(addr netip.Addr) (string, bool) {
	for _, p := range cb.OfficialPrefixes {
		if p.Contains(addr) {
			return p.String(), true
		}
	}
	for _, p := range cb.ExtraPrefixes {
		if p.Contains(addr) {
			return p.String(), true
		}
	}
	return "", false
}

// BotSnapshot 原子发布的只读爬虫快照（RCU 无锁读）
type BotSnapshot struct {
	PackVersion   string
	UpdatedAt     string
	Description   string
	AllBots       []*CompiledBot
	EnabledBots   []*CompiledBot
	BotByCode     map[string]*CompiledBot
	OfficialCIDRs []string // 所有已启用内置爬虫的官方 CIDR 汇总（供威胁情报自动排除）
}

var (
	basePackMu      sync.RWMutex
	basePack        BotPack
	currentOverride map[string]BotOverride
	snapshotPtr     atomic.Pointer[BotSnapshot]

	onChangedMu sync.RWMutex
	onChangedFn func()
)

func init() {
	pack, err := parseBotPackYAML(builtinPackYAML)
	if err != nil {
		panic("wafbot: load builtin.yaml failed: " + err.Error())
	}
	if err := ValidateBotPack(pack); err != nil {
		panic("wafbot: validate builtin.yaml failed: " + err.Error())
	}
	basePack = pack
	currentOverride = map[string]BotOverride{}
	rebuildSnapshotLocked(false)
}

func parseBotPackYAML(raw []byte) (BotPack, error) {
	var pack BotPack
	if err := yaml.Unmarshal(raw, &pack); err != nil {
		return BotPack{}, err
	}
	return pack, nil
}

// SetOnOfficialCIDRsChanged 注册爬虫库官方 CIDR 变化回调（用于通知威胁情报排除集重算）
func SetOnOfficialCIDRsChanged(fn func()) {
	onChangedMu.Lock()
	onChangedFn = fn
	onChangedMu.Unlock()
}

func notifyOfficialCIDRsChanged() {
	onChangedMu.RLock()
	fn := onChangedFn
	onChangedMu.RUnlock()
	if fn != nil {
		fn()
	}
}

// CurrentSnapshot 无锁获取当前只读快照
func CurrentSnapshot() *BotSnapshot {
	return snapshotPtr.Load()
}

// ActiveOfficialCIDRs 返回当前所有「已启用的内置搜索引擎」官方 CIDR 列表（已排序去重）。
// 供威胁情报误报排除服务在编译排除集时调用。
func ActiveOfficialCIDRs() []string {
	snap := CurrentSnapshot()
	if snap == nil || len(snap.OfficialCIDRs) == 0 {
		return nil
	}
	out := make([]string, len(snap.OfficialCIDRs))
	copy(out, snap.OfficialCIDRs)
	return out
}

// SetOverrides 应用数据库中的用户覆盖层与自定义爬虫并原子热更新快照
func SetOverrides(overrides []BotOverride) {
	m := make(map[string]BotOverride, len(overrides))
	for _, ov := range overrides {
		code := strings.ToLower(strings.TrimSpace(ov.Code))
		if code == "" {
			continue
		}
		ov.Code = code
		m[code] = ov
	}
	basePackMu.Lock()
	currentOverride = m
	changed := rebuildSnapshotLocked(true)
	basePackMu.Unlock()
	if changed {
		notifyOfficialCIDRsChanged()
	}
}

// ListBotViews 返回合并后的爬虫列表视图与包元数据
func ListBotViews() (packVersion, updatedAt string, views []BotView) {
	snap := CurrentSnapshot()
	if snap == nil {
		return "", "", []BotView{}
	}
	views = make([]BotView, 0, len(snap.AllBots))
	for _, b := range snap.AllBots {
		views = append(views, BotView{
			Code:              b.Code,
			Name:              b.Name,
			FakeName:          b.FakeName,
			Category:          b.Category,
			IsCustom:          b.IsCustom,
			Enabled:           b.Enabled,
			DefaultEnabled:    b.DefaultEnabled,
			UAKeywords:        b.OfficialUA,
			ExtraUAKeywords:   b.ExtraUA,
			PTRSuffixes:       b.OfficialPTR,
			ExtraPTRSuffixes:  b.ExtraPTR,
			OfficialCIDRCount: len(b.OfficialPrefixes),
			ExtraCIDRs:        b.ExtraCIDRs,
			OfficialCIDRs:     b.OfficialCIDRs,
			Remarks:           b.Remarks,
		})
	}
	return snap.PackVersion, snap.UpdatedAt, views
}

// MatchAnyBotUA 快速判断请求 UA 是否包含任一已启用爬虫的关键字（用于防止 CheckBot 正常 IP 缓存污染）
func MatchAnyBotUA(userAgent string) bool {
	if userAgent == "" {
		return false
	}
	snap := CurrentSnapshot()
	if snap == nil || len(snap.EnabledBots) == 0 {
		return false
	}
	uaLower := strings.ToLower(userAgent)
	for _, b := range snap.EnabledBots {
		for _, kw := range b.UAKeywordsLower {
			if strings.Contains(uaLower, kw) {
				return true
			}
		}
	}
	return false
}

// MatchByCIDROnly 仅通过内存 CIDR 快速判定合法爬虫（0ms，不发起 DNS，也不受 DNS 缓存影响）。
// 返回 (res, true) 表示已命中某启用爬虫的官方/手动 CIDR，可直接强验证放行；
// 返回 (_, false) 表示未命中 CIDR（可能是非爬虫 UA，或需继续走 FCrDNS 兜底）。
func MatchByCIDROnly(userAgent, ip string) (BotResult, bool) {
	if userAgent == "" || ip == "" {
		return BotResult{}, false
	}
	snap := CurrentSnapshot()
	if snap == nil || len(snap.EnabledBots) == 0 {
		return BotResult{}, false
	}
	addr, err := parseNormalizedAddr(ip)
	if err != nil {
		return BotResult{}, false
	}
	uaLower := strings.ToLower(userAgent)
	for _, b := range snap.EnabledBots {
		hitUA := false
		for _, kw := range b.UAKeywordsLower {
			if strings.Contains(uaLower, kw) {
				hitUA = true
				break
			}
		}
		if !hitUA {
			continue
		}
		if _, ok := b.matchCIDR(addr); ok {
			return BotResult{
				IsBot:          true,
				IsNormalBot:    true,
				BotName:        b.Name,
				StrongVerified: true,
			}, true
		}
		return BotResult{}, false
	}
	return BotResult{}, false
}

// VerifyRequest 执行爬虫身份识别：
//  1. UA 小写归一化匹配已启用爬虫；
//  2. ① 优先匹配内存 CIDR（0ms，命中直接 StrongVerified=true，不查 DNS）；
//  3. ② 未命中 CIDR 且配置了 PTR 后缀时，回退到 FCrDNS（反向+正向 DNS）兜底；
//  4. 未命中 CIDR 且无 PTR 后缀时直接判定伪装爬虫。
func VerifyRequest(userAgent, ip string) BotResult {
	res, _ := verifyRequestDetail(userAgent, ip, false)
	return res
}

// TestVerify 供管理端「在线验真沙箱」使用，返回完整判定细节。
func TestVerify(userAgent, ip string, threatExcludeEnabled bool) BotTestResult {
	res, detail := verifyRequestDetail(userAgent, ip, false)
	detail.IP = ip
	detail.UserAgent = userAgent
	detail.Matched = res.IsBot
	detail.BotName = res.BotName
	detail.IsNormalBot = res.IsNormalBot
	detail.StrongVerified = res.StrongVerified

	if threatExcludeEnabled {
		if addr, err := parseNormalizedAddr(ip); err == nil {
			snap := CurrentSnapshot()
			if snap != nil {
				for _, b := range snap.EnabledBots {
					if b.IsCustom {
						continue
					}
					for _, p := range b.OfficialPrefixes {
						if p.Contains(addr) {
							detail.ThreatExcludeCovered = true
							break
						}
					}
					if detail.ThreatExcludeCovered {
						break
					}
				}
			}
		}
	}
	return detail
}

func verifyRequestDetail(userAgent, ip string, skipDNS bool) (BotResult, BotTestResult) {
	detail := BotTestResult{VerifyMethod: "none"}
	if userAgent == "" {
		detail.Detail = "User-Agent 为空，按普通访客处理"
		return BotResult{}, detail
	}
	snap := CurrentSnapshot()
	if snap == nil || len(snap.EnabledBots) == 0 {
		return BotResult{}, detail
	}
	uaLower := strings.ToLower(userAgent)
	var matchedBot *CompiledBot
	for _, b := range snap.EnabledBots {
		for _, kw := range b.UAKeywordsLower {
			if strings.Contains(uaLower, kw) {
				matchedBot = b
				break
			}
		}
		if matchedBot != nil {
			break
		}
	}
	if matchedBot == nil {
		detail.Detail = "UA 未命中任何已启用的搜索引擎爬虫关键字"
		return BotResult{}, detail
	}
	detail.BotCode = matchedBot.Code

	// ① 优先内存 CIDR 匹配（0ms，不查 DNS）
	if addr, err := parseNormalizedAddr(ip); err == nil {
		if cidrStr, ok := matchedBot.matchCIDR(addr); ok {
			detail.VerifyMethod = "cidr"
			detail.MatchedCIDR = cidrStr
			detail.Detail = "命中内存官方/补充 CIDR 网段 " + cidrStr + "（0ms 免 DNS 强验证通过）"
			return BotResult{
				IsBot:          true,
				IsNormalBot:    true,
				BotName:        matchedBot.Name,
				StrongVerified: true,
			}, detail
		}
	}

	// ② 未命中 CIDR：若配置了 PTR 后缀，回退 FCrDNS 兜底
	if len(matchedBot.PTRSuffixes) > 0 && !skipDNS {
		detail.VerifyMethod = "fcrdns"
		rules := make([]suffixRule, 0, len(matchedBot.PTRSuffixes))
		for _, suf := range matchedBot.PTRSuffixes {
			rules = append(rules, suffixRule{suffix: suf, botName: matchedBot.Name})
		}
		dnsRes := verifyByDNS(ip, dnsSpider{
			fakeName: matchedBot.FakeName,
			rules:    rules,
		})
		if dnsRes.IsNormalBot {
			if dnsRes.StrongVerified {
				detail.Detail = "未命中预设 CIDR，回退 FCrDNS 反向+正向核验通过"
			} else if dnsRes.BotName == "查询超时" || dnsRes.BotName == "查询失败" {
				detail.Detail = "未命中预设 CIDR，回退 DNS 查询超时/失败（存疑放行，不授予 CC 强豁免）"
			} else {
				detail.Detail = "未命中预设 CIDR，反向 PTR 匹配但正向回查未确认（放行但不授予 CC 强豁免）"
			}
		} else {
			detail.Detail = "未命中预设 CIDR，且 FCrDNS 反向解析不匹配，判定为伪装爬虫"
		}
		return dnsRes, detail
	}

	// ③ 既未命中 CIDR 也无 PTR 后缀 → 伪装爬虫
	detail.VerifyMethod = "cidr"
	detail.Detail = "IP 未落在已配置的官方/手动 CIDR 网段内，判定为伪装爬虫"
	return BotResult{
		IsBot:       true,
		IsNormalBot: false,
		BotName:     matchedBot.FakeName,
	}, detail
}

func parseNormalizedAddr(ip string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}

func rebuildSnapshotLocked(checkDiff bool) bool {
	oldSnap := snapshotPtr.Load()

	allBots := make([]*CompiledBot, 0, len(basePack.Bots)+len(currentOverride))
	enabledBots := make([]*CompiledBot, 0, len(basePack.Bots)+len(currentOverride))
	botByCode := make(map[string]*CompiledBot, len(basePack.Bots)+len(currentOverride))
	officialCIDRSet := make(map[string]struct{}, 128)

	// 1. 编译内置爬虫 + 叠加用户覆盖
	for _, spec := range basePack.Bots {
		code := strings.ToLower(strings.TrimSpace(spec.Code))
		ov, hasOv := currentOverride[code]

		enabled := spec.DefaultEnabled
		var extraUA, extraPTR, extraCIDRs []string
		remarks := ""
		if hasOv && !ov.IsCustom {
			enabled = ov.Enabled
			extraUA = ov.UAKeywords
			extraPTR = ov.PTRSuffixes
			extraCIDRs = ov.ExtraCIDRs
			remarks = ov.Remarks
		}

		cb := compileSingleBot(code, spec.Name, spec.FakeName, spec.Category, false, enabled, spec.DefaultEnabled,
			spec.UAKeywords, extraUA, spec.PTRSuffixes, extraPTR, spec.CIDRs, extraCIDRs, remarks)
		allBots = append(allBots, cb)
		botByCode[code] = cb
		if cb.Enabled {
			enabledBots = append(enabledBots, cb)
			for _, p := range cb.OfficialPrefixes {
				officialCIDRSet[p.String()] = struct{}{}
			}
		}
	}

	// 2. 编译用户自定义爬虫（按 code 排序保证稳定顺序）
	customCodes := make([]string, 0, len(currentOverride))
	for code, ov := range currentOverride {
		if !ov.IsCustom {
			continue
		}
		if _, exists := botByCode[code]; exists {
			continue
		}
		customCodes = append(customCodes, code)
	}
	sort.Strings(customCodes)
	for _, code := range customCodes {
		ov := currentOverride[code]
		name := strings.TrimSpace(ov.Name)
		if name == "" {
			name = code
		}
		cb := compileSingleBot(code, name, "伪装"+name, "custom", true, ov.Enabled, true,
			nil, ov.UAKeywords, nil, ov.PTRSuffixes, nil, ov.ExtraCIDRs, ov.Remarks)
		allBots = append(allBots, cb)
		botByCode[code] = cb
		if cb.Enabled {
			enabledBots = append(enabledBots, cb)
		}
	}

	officialCIDRs := make([]string, 0, len(officialCIDRSet))
	for c := range officialCIDRSet {
		officialCIDRs = append(officialCIDRs, c)
	}
	sort.Strings(officialCIDRs)

	newSnap := &BotSnapshot{
		PackVersion:   basePack.Version,
		UpdatedAt:     basePack.UpdatedAt,
		Description:   basePack.Description,
		AllBots:       allBots,
		EnabledBots:   enabledBots,
		BotByCode:     botByCode,
		OfficialCIDRs: officialCIDRs,
	}
	snapshotPtr.Store(newSnap)

	if !checkDiff || oldSnap == nil {
		return false
	}
	if len(oldSnap.OfficialCIDRs) != len(newSnap.OfficialCIDRs) {
		return true
	}
	for i := range oldSnap.OfficialCIDRs {
		if oldSnap.OfficialCIDRs[i] != newSnap.OfficialCIDRs[i] {
			return true
		}
	}
	return false
}

func compileSingleBot(
	code, name, fakeName, category string,
	isCustom, enabled, defaultEnabled bool,
	officialUA, extraUA, officialPTR, extraPTR, officialCIDRs, extraCIDRs []string,
	remarks string,
) *CompiledBot {
	uaLower := make([]string, 0, len(officialUA)+len(extraUA))
	uaSeen := make(map[string]struct{})
	addUA := func(list []string) []string {
		clean := make([]string, 0, len(list))
		for _, k := range list {
			k = strings.TrimSpace(k)
			if k == "" {
				continue
			}
			clean = append(clean, k)
			low := strings.ToLower(k)
			if _, ok := uaSeen[low]; !ok {
				uaSeen[low] = struct{}{}
				uaLower = append(uaLower, low)
			}
		}
		return clean
	}
	cleanOffUA := addUA(officialUA)
	cleanExtUA := addUA(extraUA)

	ptrAll := make([]string, 0, len(officialPTR)+len(extraPTR))
	ptrSeen := make(map[string]struct{})
	addPTR := func(list []string) []string {
		clean := make([]string, 0, len(list))
		for _, s := range list {
			s = strings.TrimSpace(strings.ToLower(s))
			if s == "" {
				continue
			}
			clean = append(clean, s)
			if _, ok := ptrSeen[s]; !ok {
				ptrSeen[s] = struct{}{}
				ptrAll = append(ptrAll, s)
			}
		}
		return clean
	}
	cleanOffPTR := addPTR(officialPTR)
	cleanExtPTR := addPTR(extraPTR)

	offPrefixes, _ := ParseAndValidateCIDRs(officialCIDRs)
	extPrefixes, _ := ParseAndValidateCIDRs(extraCIDRs)

	offCIDRStrs := make([]string, 0, len(offPrefixes))
	for _, p := range offPrefixes {
		offCIDRStrs = append(offCIDRStrs, p.String())
	}
	extCIDRStrs := make([]string, 0, len(extPrefixes))
	for _, p := range extPrefixes {
		extCIDRStrs = append(extCIDRStrs, p.String())
	}

	if fakeName == "" {
		fakeName = "伪装" + name
	}
	return &CompiledBot{
		Code:             code,
		Name:             name,
		FakeName:         fakeName,
		Category:         category,
		IsCustom:         isCustom,
		Enabled:          enabled,
		DefaultEnabled:   defaultEnabled,
		UAKeywordsLower:  uaLower,
		OfficialUA:       cleanOffUA,
		ExtraUA:          cleanExtUA,
		PTRSuffixes:      ptrAll,
		OfficialPTR:      cleanOffPTR,
		ExtraPTR:         cleanExtPTR,
		OfficialPrefixes: offPrefixes,
		ExtraPrefixes:    extPrefixes,
		OfficialCIDRs:    offCIDRStrs,
		ExtraCIDRs:       extCIDRStrs,
		Remarks:          remarks,
	}
}
