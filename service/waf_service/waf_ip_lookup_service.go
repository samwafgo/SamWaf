package waf_service

import (
	"SamWaf/enums"
	"SamWaf/global"
	"SamWaf/model"
	response2 "SamWaf/model/response"
	"SamWaf/utils"
	"SamWaf/wafenginecore/ipset"
	"SamWaf/wafipban"
	"SamWaf/waftask/threatip"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// waf_ip_lookup_service 回答一个很具体的问题：这个 IP 现在到底在哪些名单里？
//
// 封禁/放行分散在七个地方(黑名单、白名单、IP组、威胁情报、IP失败封禁、CC封禁、系统防火墙)，
// 外加 CDN 回源段。排查「为什么这个 IP 被拦了 / 为什么没被拦」时，用户得挨个页面翻，
// 还得自己心算 CIDR 包不包含——这里一次查完。
//
// 判定一律用 utils.MatchIPPattern(与引擎同一套语法：单IP/CIDR/通配符/区间)，
// 不做字符串相等比较，否则 1.2.3.4 落在 1.2.3.0/24 里会被漏报。
type WafIPLookupService struct{}

var WafIPLookupServiceApp = new(WafIPLookupService)

// 大集合(威胁情报渠道、CDN回源段)编译成 CIDR trie 缓存起来，按快照 sha 失效。
//
// 不这么做的话只能逐条 utils.MatchIPPattern，十万条就是十万次调用，而共享的
// pattern 解析缓存只有 4096 条上限——一次查询就能把它塞满，于是：
//  1. 缓存满了之后每条都要重新解析，查一次要好几秒；
//  2. 更糟的是把规则引擎请求热路径在用的那份缓存给挤掉了。
//
// 编译成 trie 后单次判定是 O(1)，也完全不碰那个共享缓存。
type cachedMatcher struct {
	sha string
	set *ipset.MatchSet
}

var (
	lookupMatcherMu sync.Mutex
	cdnMatchers     = map[string]*cachedMatcher{}
)

// matcherFor 取(或重建)某个集合的编译结果。sha 变了说明快照已更新，重建。
func matcherFor(store map[string]*cachedMatcher, key, sha string, load func() []string) *ipset.MatchSet {
	lookupMatcherMu.Lock()
	defer lookupMatcherMu.Unlock()

	if c, ok := store[key]; ok && c.sha == sha && sha != "" {
		return c.set
	}
	items := load()
	if items == nil {
		return nil
	}
	set := ipset.BuildMatchSet(items)
	store[key] = &cachedMatcher{sha: sha, set: set}
	return set
}

// matchedEntryIn 命中之后再回头找出具体是哪一条规则匹配的。
// 只在确实命中时才走(命中很罕见)，且直接用 ParsePatternLenient 而不是带缓存的版本，
// 免得又把一次性条目灌进共享 pattern 缓存。
func matchedEntryIn(items []string, ip net.IP) string {
	for _, raw := range items {
		p, err := ipset.ParsePatternLenient(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		if p.Match(ip) {
			return raw
		}
	}
	return ""
}

// 来源码，与前端组件的图例一一对应
const (
	srcIPBlack  = "ip_black"
	srcIPWhite  = "ip_white"
	srcIPGroup  = "ip_group"
	srcThreatIP = "threat_ip"
	// srcThreatExclude 威胁情报误报排除名单。放在结果里是为了回答"为什么它没被拦"——
	// 只报 block 不报 allow 的话，用户排除完再查会看到一片空白，分不清是不在情报里还是已豁免。
	srcThreatExclude = "threat_exclude"
	srcIPFailure     = "ip_failure"
	srcCCBan         = "cc_ban"
	srcRuleBan       = "rule_ban"
	srcFirewall      = "firewall"
	srcCDN           = "cdn"
)

// normalizeLookupInput 把用户输入归一成一个可查的 IP。
// 支持单IP、CIDR(取网络地址)、起-止区间(取起始)；返回的第二个值是要告诉用户的说明，
// 空表示输入本来就是单个IP、没做任何替换。
func normalizeLookupInput(raw string) (net.IP, string) {
	if ip := net.ParseIP(raw); ip != nil {
		return ip, ""
	}
	if _, ipNet, err := net.ParseCIDR(raw); err == nil && ipNet != nil {
		return ipNet.IP, fmt.Sprintf("输入的是网段 %s，已按其中的 %s 查询", raw, ipNet.IP.String())
	}
	if i := strings.Index(raw, "-"); i > 0 {
		start := strings.TrimSpace(raw[:i])
		if ip := net.ParseIP(start); ip != nil {
			return ip, fmt.Sprintf("输入的是区间 %s，已按起始的 %s 查询", raw, start)
		}
	}
	return nil, ""
}

// Lookup 查询一个 IP 的归属情况。sources 为空表示查全部来源。
func (r *WafIPLookupService) Lookup(ipStr string, sources []string) (*response2.IPLookupResp, error) {
	ipStr = strings.TrimSpace(ipStr)
	if ipStr == "" {
		return nil, fmt.Errorf("请输入要查询的IP")
	}
	// 用户可能是从「查看IP」列表里点进来的，那儿是网段/区间不是单个IP。
	// 直接判非法太粗暴——取其中一个代表IP来查，并如实说明查的是哪个。
	parsed, note := normalizeLookupInput(ipStr)
	if parsed == nil {
		return nil, fmt.Errorf("不是合法的IP地址或网段：%s", ipStr)
	}
	if note != "" {
		ipStr = parsed.String()
	}

	// 空表示查全部；前端为了能显示进度会分批只查其中几个
	want := map[string]bool{}
	for _, s := range sources {
		if s = strings.TrimSpace(s); s != "" {
			want[s] = true
		}
	}
	all := len(want) == 0
	pick := func(src string) bool { return all || want[src] }

	resp := &response2.IPLookupResp{
		IP:        ipStr,
		QueryNote: note,
		Hits:      make([]response2.IPLookupHit, 0, 4),
		Sources:   make([]string, 0, 8),
		Degraded:  make([]string, 0),
	}
	for _, src := range []string{
		srcIPWhite, srcIPBlack, srcIPGroup, srcLogExclude, srcThreatIP,
		srcIPFailure, srcCCBan, srcRuleBan, srcFirewall, srcCDN,
	} {
		if pick(src) {
			resp.Sources = append(resp.Sources, src)
		}
	}

	// 归属地只在查名单类时带上，分批时不必每批都查一遍
	if pick(srcIPWhite) || all {
		resp.Location = r.location(ipStr)
	}

	// 名单类共用一份站点名映射，没查名单就不用捞 hosts 表
	var hostNames map[string]string
	if pick(srcIPWhite) || pick(srcIPBlack) {
		hostNames = r.hostNameMap()
	}

	// 白名单放在最前：命中白名单的 IP 即便同时在黑名单里也会被放行，
	// 顺序本身就是给用户的排查提示
	if pick(srcIPWhite) {
		r.matchAllowList(ipStr, hostNames, resp)
	}
	if pick(srcIPBlack) {
		r.matchBlockList(ipStr, hostNames, resp)
	}
	if pick(srcIPGroup) {
		r.matchIPGroup(ipStr, resp)
	}
	if pick(srcLogExclude) {
		r.matchLogExclude(ipStr, resp)
	}
	if pick(srcThreatIP) {
		r.matchThreatIP(ipStr, parsed, resp)
	}
	if pick(srcIPFailure) {
		r.matchIPFailure(ipStr, resp)
	}
	if pick(srcCCBan) {
		r.matchCCBan(ipStr, resp)
	}
	if pick(srcRuleBan) {
		r.matchRuleBan(ipStr, resp)
	}
	if pick(srcFirewall) {
		r.matchFirewall(ipStr, resp)
	}
	if pick(srcCDN) {
		r.matchCDN(ipStr, resp)
	}

	return resp, nil
}

// location 查归属地，查不到就留空——归属地只是辅助信息，不该让整个查询失败
func (r *WafIPLookupService) location(ipStr string) string {
	if global.GIPLOCATION_MANAGER == nil {
		return ""
	}
	res := global.GIPLOCATION_MANAGER.Lookup(ipStr)
	if res == nil {
		return ""
	}
	parts := make([]string, 0, 4)
	for _, s := range []string{res.Country, res.Province, res.City, res.ISP} {
		if s = strings.TrimSpace(s); s != "" && s != "0" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " ")
}

// hostNameMap 网站唯一码 → 域名，用于把 host_code 翻成用户认得的名字
func (r *WafIPLookupService) hostNameMap() map[string]string {
	m := map[string]string{}
	var hosts []model.Hosts
	if err := global.GWAF_LOCAL_DB.Select("code", "host").Find(&hosts).Error; err != nil {
		return m
	}
	for _, h := range hosts {
		m[h.Code] = h.Host
	}
	return m
}

// hostLabel 把 host_code 翻成用户认得的站点名。
//
// 全局站点在 hosts 表里就是一条 host="全局网站" 的普通记录(code 是 uuid)，
// 所以走 names 就能得到「全局网站」，不需要特殊分支——
// global.GWAF_GLOBAL_HOST_CODE 那个 "0" 是引擎路由表的 key，不是数据库 code，别拿来比。
//
// 查不到对应站点说明这条名单指向了已删除(或从来不存在)的站点，实际不会生效，
// 必须标出来，不能让用户以为它在保护什么。
func (r *WafIPLookupService) hostLabel(code string, names map[string]string) string {
	if code == "" {
		return "全局"
	}
	if n, ok := names[code]; ok && n != "" {
		return n
	}
	return code + "(站点已不存在，该条不生效)"
}

func (r *WafIPLookupService) matchAllowList(ip string, names map[string]string, resp *response2.IPLookupResp) {
	var rows []model.IPAllowList
	//与引擎同口径：停用条目不参与判定，诊断结论才不会背离实际拦截行为
	if err := global.GWAF_LOCAL_DB.Where("is_enable = 1").Find(&rows).Error; err != nil {
		resp.Degraded = append(resp.Degraded, srcIPWhite)
		return
	}
	for _, row := range rows {
		// IpType=group 的行本身没有 IP，内容在 IP 组里，交给 matchIPGroup 统一判
		if row.IpType == model.IPEntryTypeGroup || row.Ip == "" {
			continue
		}
		if utils.MatchIPPattern(ip, row.Ip) {
			resp.Hits = append(resp.Hits, response2.IPLookupHit{
				Source:     srcIPWhite,
				SourceName: "IP白名单",
				Scope:      r.hostLabel(row.HostCode, names),
				Matched:    row.Ip,
				Effect:     "allow",
				Detail:     row.Remarks,
			})
		}
	}
}

func (r *WafIPLookupService) matchBlockList(ip string, names map[string]string, resp *response2.IPLookupResp) {
	var rows []model.IPBlockList
	if err := global.GWAF_LOCAL_DB.Where("is_enable = 1").Find(&rows).Error; err != nil {
		resp.Degraded = append(resp.Degraded, srcIPBlack)
		return
	}
	for _, row := range rows {
		if row.IpType == model.IPEntryTypeGroup || row.Ip == "" {
			continue
		}
		if utils.MatchIPPattern(ip, row.Ip) {
			resp.Hits = append(resp.Hits, response2.IPLookupHit{
				Source:     srcIPBlack,
				SourceName: "IP黑名单",
				Scope:      r.hostLabel(row.HostCode, names),
				Matched:    row.Ip,
				Effect:     "block",
				Detail:     row.Remarks,
			})
		}
	}
}

// matchIPGroup IP 组本身不决定放行还是拦截——取决于哪个名单引用了它，
// 所以 effect 记 none，另外把引用它的名单列出来，用户才知道命中意味着什么
func (r *WafIPLookupService) matchIPGroup(ip string, resp *response2.IPLookupResp) {
	var groups []model.IPGroup
	if err := global.GWAF_LOCAL_DB.Find(&groups).Error; err != nil {
		resp.Degraded = append(resp.Degraded, srcIPGroup)
		return
	}
	if len(groups) == 0 {
		return
	}

	var refs map[string]groupRef
	var logRefs map[string]string
	refsLoaded := false
	degraded := false

	for _, g := range groups {
		// 优先用内存快照剪枝：未命中的大组直接跳过，零 DB 扫描
		if matcher := ipset.GetGroupMatcher(g.GroupCode); matcher != nil && !matcher.ContainsStr(ip) {
			continue
		}

		matched, err := r.findMatchedItemInGroup(g.GroupCode, ip)
		if err != nil {
			degraded = true
			continue
		}
		if matched == "" {
			continue
		}

		if !refsLoaded {
			refs = r.groupRefs()
			logRefs = r.logExcludeGroupRefs()
			refsLoaded = true
		}

		effect := "none"
		detail := "该组未被任何黑/白名单引用"
		if ref, ok := refs[g.GroupCode]; ok {
			effect = ref.effect
			detail = ref.text
		} else if text, ok := logRefs[g.GroupCode]; ok {
			// 组没被黑白名单引用、却被日志排除清单引用时，原来的文案会让人以为这组没任何作用
			effect = "log_skip"
			detail = text
		}
		if text, ok := logRefs[g.GroupCode]; ok && effect != "log_skip" {
			detail = detail + "；同时" + text
		}
		resp.Hits = append(resp.Hits, response2.IPLookupHit{
			Source:     srcIPGroup,
			SourceName: "IP组",
			Scope:      g.GroupName,
			Matched:    matched,
			Effect:     effect,
			Detail:     detail,
		})
	}
	if degraded {
		resp.Degraded = append(resp.Degraded, srcIPGroup)
	}
}

// findMatchedItemInGroup 在单个 IP 组内查找首个匹配 ip 的条目写法：
// 先走覆盖索引精确点查，未命中时再仅对该组流式扫描 ip 单列以匹配 CIDR/通配符/区间。
func (r *WafIPLookupService) findMatchedItemInGroup(groupCode, ip string) (string, error) {
	var exact []string
	if err := global.GWAF_LOCAL_DB.Model(&model.IPGroupItem{}).
		Where("group_code = ? AND ip = ?", groupCode, ip).
		Limit(1).
		Pluck("ip", &exact).Error; err != nil {
		return "", err
	}
	if len(exact) > 0 {
		return exact[0], nil
	}

	rows, err := global.GWAF_LOCAL_DB.Model(&model.IPGroupItem{}).
		Select("ip").
		Where("group_code = ?", groupCode).
		Rows()
	if err != nil {
		return "", err
	}
	defer rows.Close()

	var pattern string
	for rows.Next() {
		if err := rows.Scan(&pattern); err != nil {
			return "", err
		}
		if pattern != "" && utils.MatchIPPattern(ip, pattern) {
			return pattern, nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return "", nil
}

type groupRef struct {
	effect string
	text   string
}

// groupRefs 统计每个 IP 组被黑/白名单引用的情况
func (r *WafIPLookupService) groupRefs() map[string]groupRef {
	refs := map[string]groupRef{}

	var blockRows []model.IPBlockList
	//引用统计同样只算启用条目，与引擎侧组短码抽取同口径
	global.GWAF_LOCAL_DB.Where("ip_type = ? and is_enable = 1", model.IPEntryTypeGroup).Find(&blockRows)
	for _, row := range blockRows {
		if row.GroupCode == "" {
			continue
		}
		refs[row.GroupCode] = groupRef{effect: "block", text: "被IP黑名单引用，命中即拦截"}
	}

	var allowRows []model.IPAllowList
	global.GWAF_LOCAL_DB.Where("ip_type = ? and is_enable = 1", model.IPEntryTypeGroup).Find(&allowRows)
	for _, row := range allowRows {
		if row.GroupCode == "" {
			continue
		}
		if old, ok := refs[row.GroupCode]; ok && old.effect == "block" {
			// 同一个组既被黑名单又被白名单引用：白名单先判，实际效果是放行
			refs[row.GroupCode] = groupRef{effect: "allow", text: "同时被黑白名单引用，白名单优先，实际放行"}
			continue
		}
		refs[row.GroupCode] = groupRef{effect: "allow", text: "被IP白名单引用，命中即放行"}
	}
	return refs
}

// matchThreatIP 查该 IP 的威胁情报命中状态与未命中时的诊断线索：
//  1. 优先复用与引擎共享的 ThreatIndex 内存分集（覆盖 waf/both/system 全部启用渠道，O(1) 无重复编译），
//     修复仅系统防火墙层(system)渠道被 WAF 并集早退吞掉的问题；
//  2. 若当前启用渠道未命中，补充三类诊断线索：
//     - 内置自动排除（仅当 IP 确实出现在某启用渠道原始快照内时才报，避免对普通内网 IP 造噪音）
//     - 已停用渠道留存快照（Effect="none"，标明当前未生效）
//     - ip_tags 历史威胁情报标签（解释为何首页/日志仍带标签但当前已退榜或渠道已变）
func (r *WafIPLookupService) matchThreatIP(ip string, parsed net.IP, resp *response2.IPLookupResp) {
	// 排除名单必须参与进来：查询结果要回答的是"这个 IP 现在会不会被拦"，
	// 用户排除完再来查却还显示 block，只会让他以为排除没生效。
	exclude := WafThreatIPExcludeServiceApp.Get()

	// 被落库排除条目豁免的情况显式报出（手工/固化条目）。
	dbExcluded := exclude.MatchedEntry(parsed)
	if dbExcluded != nil {
		resp.Hits = append(resp.Hits, response2.IPLookupHit{
			Source:     srcThreatExclude,
			SourceName: "威胁情报排除名单",
			Scope:      dbExcluded.ScopeText(),
			Matched:    dbExcluded.Raw,
			Effect:     "allow",
			Detail:     "该地址已被误报排除名单豁免，威胁情报不会拦截它（其它名单仍可能拦截）",
		})
	}

	found := false
	idx := ipset.GetGlobalThreatIndex()
	if idx != nil && len(idx.Channels) > 0 {
		// 快路径：直接遍历内存分集（覆盖 waf / both / system 全部启用渠道），零 DB 解压开销
		for _, ch := range idx.Channels {
			if ch.Set == nil || !ch.Set.Contains(parsed) {
				continue
			}
			entry := r.matchedThreatEntry(ch.Code, parsed, exclude)
			found = true
			resp.Hits = append(resp.Hits, response2.IPLookupHit{
				Source:      srcThreatIP,
				SourceName:  "威胁情报IP",
				Scope:       ch.Name,
				Matched:     entry,
				Effect:      "block",
				Detail:      "落地层：" + landTargetText(ch.LandTarget),
				SystemLayer: landsOnSystem(ch.LandTarget),
			})
		}
	} else {
		// 冷启动或测试未建 ThreatIndex 时的 DB 回退路径（同样覆盖 system 层渠道）
		if global.GWAF_LOCAL_DB != nil && global.GWAF_LOCAL_DB.Migrator().HasTable(&model.ThreatIPChannel{}) {
			var channels []model.ThreatIPChannel
			if err := global.GWAF_LOCAL_DB.Where("enable = ?", 1).Order("code ASC").Find(&channels).Error; err != nil {
				resp.Degraded = append(resp.Degraded, srcThreatIP)
				return
			}
			for _, ch := range channels {
				ips, ok, decodeFailed := r.loadThreatSnapshotIPs(ch.Code)
				if decodeFailed {
					resp.Degraded = append(resp.Degraded, srcThreatIP)
					continue
				}
				if !ok {
					continue
				}
				entry := matchedEntryIn(exclude.Filter(ips).Effective, parsed)
				if entry == "" {
					continue
				}
				found = true
				resp.Hits = append(resp.Hits, response2.IPLookupHit{
					Source:      srcThreatIP,
					SourceName:  "威胁情报IP",
					Scope:       ch.Name,
					Matched:     entry,
					Effect:      "block",
					Detail:      "落地层：" + landTargetText(ch.LandTarget),
					SystemLayer: landsOnSystem(ch.LandTarget),
				})
			}
		}
	}

	// 并集说命中、逐渠道却找不到出处（如仅通过 SetGlobalThreatMatcher 发布或快照正在切换）：
	// 必须如实告诉用户「确实会被拦」，不能因为定位不到渠道就当没命中。
	if !found && idx != nil && idx.WAFUnion != nil && idx.WAFUnion.Contains(parsed) {
		found = true
		resp.Hits = append(resp.Hits, response2.IPLookupHit{
			Source:      srcThreatIP,
			SourceName:  "威胁情报IP",
			Scope:       "已落地集合",
			Effect:      "block",
			Detail:      "在生效中的威胁情报集合内，但未能定位到具体渠道(快照可能正在同步)",
			SystemLayer: true,
		})
	}

	if found {
		return
	}

	// ---- 未命中任何启用渠道有效集时的诊断补齐 ----

	// 1. 内置自动排除（管理端白名单/内网/活跃管理会话）：仅当 IP 确实出现在某启用渠道原始快照里时才报，
	//    避免查普通内网地址时凭空报出 10.0.0.0/8 制造噪音。
	if dbExcluded == nil {
		if builtinHit := exclude.MatchedBuiltinEntry(parsed); builtinHit != nil {
			if rawChannels := r.rawSnapshotMatchedChannels(parsed); len(rawChannels) > 0 {
				resp.Hits = append(resp.Hits, response2.IPLookupHit{
					Source:     srcThreatExclude,
					SourceName: "威胁情报排除名单",
					Scope:      builtinHit.ScopeText(),
					Matched:    builtinHit.Raw,
					Effect:     "allow",
					Detail:     fmt.Sprintf("该地址在渠道「%s」原始快照内，已被内置规则自动豁免，威胁情报不会拦截它（其它名单仍可能拦截）", strings.Join(rawChannels, "、")),
				})
			}
		}
	}

	// 2. 已停用渠道的留存快照提示（Effect="none"，仅解释历史收录来源，不触发拦截结论）
	r.matchDisabledThreatChannels(parsed, resp)

	// 3. ip_tags 历史威胁情报标签线索（解释「首页/风险日志挂着威胁情报IP，但现在查不到」）
	if history := r.lookupHistoryThreatTags(ip); len(history) > 0 {
		resp.HistoryThreatTags = history
	}
}

// loadThreatSnapshotIPs 读取并解压某渠道快照原文。
func (r *WafIPLookupService) loadThreatSnapshotIPs(code string) (ips []string, exists bool, decodeFailed bool) {
	if global.GWAF_LOCAL_DB == nil || !global.GWAF_LOCAL_DB.Migrator().HasTable(&model.ThreatIPSnapshot{}) {
		return nil, false, false
	}
	var snap model.ThreatIPSnapshot
	if err := global.GWAF_LOCAL_DB.Where("channel_code = ?", code).First(&snap).Error; err != nil {
		return nil, false, false
	}
	decoded, derr := threatip.DecodeSnapshot(snap.Payload)
	if derr != nil {
		return nil, true, true
	}
	return decoded, true, false
}

// matchedThreatEntry 命中之后解压一次快照，找出实际命中的那条规则原文（供前端「排除此项」预填）。
func (r *WafIPLookupService) matchedThreatEntry(code string, parsed net.IP, exclude *ExcludeSet) string {
	ips, ok, decodeFailed := r.loadThreatSnapshotIPs(code)
	if !ok || decodeFailed {
		return ""
	}
	return matchedEntryIn(exclude.Filter(ips).Effective, parsed)
}

// rawSnapshotMatchedChannels 查启用渠道的原始快照（过滤排除名单之前），返回收录了 parsed 的渠道名。
func (r *WafIPLookupService) rawSnapshotMatchedChannels(parsed net.IP) []string {
	if global.GWAF_LOCAL_DB == nil || !global.GWAF_LOCAL_DB.Migrator().HasTable(&model.ThreatIPChannel{}) {
		return nil
	}
	var channels []model.ThreatIPChannel
	if err := global.GWAF_LOCAL_DB.Where("enable = ?", 1).Order("code ASC").Find(&channels).Error; err != nil {
		return nil
	}
	var matched []string
	for _, ch := range channels {
		ips, ok, decodeFailed := r.loadThreatSnapshotIPs(ch.Code)
		if !ok || decodeFailed {
			continue
		}
		if matchedEntryIn(ips, parsed) != "" {
			name := ch.Name
			if name == "" {
				name = ch.Code
			}
			matched = append(matched, name)
		}
	}
	return matched
}

// matchDisabledThreatChannels 检查已停用渠道的留存快照，命中时以 Effect="none" 给出线索。
func (r *WafIPLookupService) matchDisabledThreatChannels(parsed net.IP, resp *response2.IPLookupResp) {
	if global.GWAF_LOCAL_DB == nil || !global.GWAF_LOCAL_DB.Migrator().HasTable(&model.ThreatIPChannel{}) {
		return
	}
	var channels []model.ThreatIPChannel
	if err := global.GWAF_LOCAL_DB.Where("enable = ?", 0).Order("code ASC").Find(&channels).Error; err != nil {
		return
	}
	for _, ch := range channels {
		ips, ok, decodeFailed := r.loadThreatSnapshotIPs(ch.Code)
		if !ok || decodeFailed {
			continue
		}
		entry := matchedEntryIn(ips, parsed)
		if entry == "" {
			continue
		}
		name := ch.Name
		if name == "" {
			name = ch.Code
		}
		resp.Hits = append(resp.Hits, response2.IPLookupHit{
			Source:      srcThreatIP,
			SourceName:  "威胁情报IP(已停用)",
			Scope:       name,
			Matched:     entry,
			Effect:      "none",
			Detail:      "该渠道当前已停用，历史快照仍收录该地址，当前不会拦截",
			SystemLayer: false,
		})
	}
}

// lookupHistoryThreatTags 查询 ip_tags 中该 IP 留存的历史威胁情报标签（单 IP 走复合索引）。
func (r *WafIPLookupService) lookupHistoryThreatTags(ip string) []response2.IPLookupHistoryTag {
	ipTagDB := global.GetIPTagDB()
	if ipTagDB == nil || !ipTagDB.Migrator().HasTable(&model.IPTag{}) {
		return nil
	}
	var rows []model.IPTag
	err := ipTagDB.Where(
		"tenant_id = ? AND user_code = ? AND ip = ? AND (ip_tag = ? OR ip_tag LIKE ?)",
		global.GWAF_TENANT_ID, global.GWAF_USER_CODE, ip,
		ipset.ThreatIPRulePrefix, ipset.ThreatIPRulePrefix+":%",
	).Order("cnt DESC, update_time DESC").Limit(10).Find(&rows).Error
	if err != nil || len(rows) == 0 {
		return nil
	}
	out := make([]response2.IPLookupHistoryTag, 0, len(rows))
	for _, row := range rows {
		latest := ""
		if t := time.Time(row.UPDATE_TIME); !t.IsZero() {
			latest = t.Format("2006-01-02 15:04:05")
		}
		out = append(out, response2.IPLookupHistoryTag{
			Tag:        row.IPTag,
			Count:      row.Cnt,
			LatestTime: latest,
		})
	}
	return out
}

// landsOnSystem 落地层是否含系统防火墙(system/both)。
// 含系统层意味着内核就把包丢了，WAF 白名单救不回来。
func landsOnSystem(v string) bool {
	return v == "system" || v == "both"
}

func landTargetText(v string) string {
	switch v {
	case "waf":
		return "WAF应用层"
	case "system":
		return "系统防火墙"
	case "both":
		return "两者"
	}
	return v
}

// ipFailureEffect 由失败记录算出查询展示的 effect 与文案。
// 有失败记录≠被封禁：记分卡只说明窗口内有失败请求，只有自定义规则真实命中
// （记录上带阈值戳）才是 block；否则报 none，避免管理员把"有失败记录"当成"已被拦截"。
// 判据与封禁列表(api.GetBanIpListApi)的收录条件一致。
func ipFailureEffect(record *wafipban.IPFailureRecord, remain string) (string, string) {
	effect := "none"
	detail := ""
	if wafipban.IsBannedRecord(record) {
		effect = "block"
		detail = fmt.Sprintf("%d分钟内失败%d次触发封禁", record.TriggerMinutes, record.TriggerCount)
	} else if record != nil {
		detail = fmt.Sprintf("近%d分钟失败%d次，未触发封禁规则", global.GCONFIG_IP_FAILURE_BAN_LOCK_TIME, record.Count)
	}
	if detail == "" {
		detail = "有失败记录"
	}
	if remain != "" {
		detail += "，剩余" + remain
	}
	return effect, detail
}

// matchIPFailure IP 失败封禁是缓存态的临时封禁，键就是完整 IP，直接查
func (r *WafIPLookupService) matchIPFailure(ip string, resp *response2.IPLookupResp) {
	if global.GCACHE_WAFCACHE == nil {
		resp.Degraded = append(resp.Degraded, srcIPFailure)
		return
	}
	key := enums.CACHE_IP_FAILURE_PRE + ip
	if !global.GCACHE_WAFCACHE.IsKeyExist(key) {
		return
	}

	var record *wafipban.IPFailureRecord
	if manager := wafipban.GetIPFailureManager(); manager != nil {
		record = manager.GetFailureInfo(ip)
	}
	effect, detail := ipFailureEffect(record, r.remainText(enums.CACHE_IP_FAILURE_PRE, ip))

	resp.Hits = append(resp.Hits, response2.IPLookupHit{
		Source:     srcIPFailure,
		SourceName: "IP失败封禁",
		Scope:      "全局",
		Effect:     effect,
		Detail:     detail,
	})
}

func (r *WafIPLookupService) matchCCBan(ip string, resp *response2.IPLookupResp) {
	if global.GCACHE_WAFCACHE == nil {
		resp.Degraded = append(resp.Degraded, srcCCBan)
		return
	}
	// 封禁键按作用域分开存放，任一命中即视为处于封禁期
	hitKey := ""
	hitScope := ""
	for cacheKey := range global.GCACHE_WAFCACHE.ListAvailableKeysWithPrefix(enums.CACHE_CCVISITBAN_PRE) {
		if scope, _, banIp, ok := model.ParseCCBanKey(cacheKey); ok && banIp == ip {
			hitKey, hitScope = cacheKey, scope
			break
		}
	}
	if hitKey == "" {
		return
	}
	detail := "CC防护触发的临时封禁"
	if remain := r.remainTextByKey(enums.CACHE_CCVISITBAN_PRE, hitKey); remain != "" {
		detail += "，剩余" + remain
	}
	scopeText := "全局"
	if hitScope == model.CCBanScopeHost {
		scopeText = "本站点"
	}
	resp.Hits = append(resp.Hits, response2.IPLookupHit{
		Source:     srcCCBan,
		SourceName: "CC封禁",
		Scope:      scopeText,
		Effect:     "block",
		Detail:     detail,
	})
}

// matchRuleBan 规则封禁命中（自定义规则 RF.Ban 写入，站点作用域）。
func (r *WafIPLookupService) matchRuleBan(ip string, resp *response2.IPLookupResp) {
	if global.GCACHE_WAFCACHE == nil {
		resp.Degraded = append(resp.Degraded, srcRuleBan)
		return
	}
	hitKey := ""
	hitHostCode := ""
	for cacheKey := range global.GCACHE_WAFCACHE.ListAvailableKeysWithPrefix(enums.CACHE_RULE_BAN_PRE) {
		if hostCode, banIp, ok := model.ParseRuleBanKey(cacheKey); ok && banIp == ip {
			hitKey, hitHostCode = cacheKey, hostCode
			break
		}
	}
	if hitKey == "" {
		return
	}
	detail := "自定义规则 RF.Ban 触发的临时封禁"
	if remain := r.remainTextByKey(enums.CACHE_RULE_BAN_PRE, hitKey); remain != "" {
		detail += "，剩余" + remain
	}
	if hitHostCode != "" {
		names := r.hostNameMap()
		if label := r.hostLabel(hitHostCode, names); label != "" {
			detail += "，站点 " + label
		}
	}
	resp.Hits = append(resp.Hits, response2.IPLookupHit{
		Source:     srcRuleBan,
		SourceName: "规则封禁",
		Scope:      "本站点",
		Effect:     "block",
		Detail:     detail,
	})
}

// remainText 取缓存剩余时间。缓存接口只给了「按前缀列出可用键」，没有单键 TTL，
// 所以这里列一次再挑出目标键。
// remainTextByKey 与 remainText 同义，区别是直接给完整缓存键——
// CC 封禁键含作用域与站点码，拼不出「前缀+ip」的形式。
func (r *WafIPLookupService) remainTextByKey(prefix, key string) string {
	list := global.GCACHE_WAFCACHE.ListAvailableKeysWithPrefix(prefix)
	d, ok := list[key]
	if !ok || d <= 0 {
		return ""
	}
	if d < time.Minute {
		return fmt.Sprintf("%d秒", int(d.Seconds()))
	}
	total := int(d.Minutes())
	if total < 60 {
		return fmt.Sprintf("%d分钟", total)
	}
	return fmt.Sprintf("%d小时%d分钟", total/60, total%60)
}

func (r *WafIPLookupService) remainText(prefix, ip string) string {
	list := global.GCACHE_WAFCACHE.ListAvailableKeysWithPrefix(prefix)
	d, ok := list[prefix+ip]
	if !ok || d <= 0 {
		return ""
	}
	if d < time.Minute {
		return fmt.Sprintf("%d秒", int(d.Seconds()))
	}
	total := int(d.Minutes())
	if total < 60 {
		return fmt.Sprintf("%d分钟", total)
	}
	return fmt.Sprintf("%d小时%d分钟", total/60, total%60)
}

func (r *WafIPLookupService) matchFirewall(ip string, resp *response2.IPLookupResp) {
	var rows []model.FirewallIPBlock
	if err := global.GWAF_LOCAL_DB.Where("status = ?", "active").Find(&rows).Error; err != nil {
		resp.Degraded = append(resp.Degraded, srcFirewall)
		return
	}
	now := time.Now().Unix()
	for _, row := range rows {
		if row.IP == "" || !utils.MatchIPPattern(ip, row.IP) {
			continue
		}
		// 到期未清理的记录还留在表里，但实际已经不封了，不能report成生效中
		if row.ExpireTime > 0 && row.ExpireTime < now {
			continue
		}
		detail := row.Reason
		if row.ExpireTime > 0 {
			detail = strings.TrimSpace(detail + " 到期时间：" + time.Unix(row.ExpireTime, 0).Format("2006-01-02 15:04:05"))
		}
		resp.Hits = append(resp.Hits, response2.IPLookupHit{
			Source:      srcFirewall,
			SourceName:  "防火墙IP封禁",
			Scope:       blockTypeText(row.BlockType),
			Matched:     row.IP,
			Effect:      "block",
			Detail:      detail,
			SystemLayer: true,
		})
	}
}

func blockTypeText(v string) string {
	switch v {
	case "manual":
		return "手动封禁"
	case "auto":
		return "自动封禁"
	case "temp":
		return "临时封禁"
	}
	return v
}

// matchCDN CDN 回源段既不拦也不放，但命中了说明这个 IP 是 CDN 节点、
// 不是真实访客——排查「为什么日志里全是同几个 IP」时这条最关键
func (r *WafIPLookupService) matchCDN(ip string, resp *response2.IPLookupResp) {
	parsed := net.ParseIP(ip)
	views := WafCDNIPServiceApp.GetProviderList()
	for _, v := range views {
		if v.Count <= 0 {
			continue
		}
		// 用快照 sha 当缓存键，厂商段没更新就直接复用编译结果
		var row model.CDNProvider
		sha := ""
		if err := global.GWAF_LOCAL_DB.Select("sha256").Where("provider = ?", v.Provider).First(&row).Error; err == nil {
			sha = row.Sha256
		}
		fetchFailed := false
		set := matcherFor(cdnMatchers, v.Provider, sha, func() []string {
			cidrs, err := WafCDNIPServiceApp.GetProviderCIDRs(v.Provider)
			if err != nil {
				fetchFailed = true
				return nil
			}
			return cidrs
		})
		if fetchFailed {
			resp.Degraded = append(resp.Degraded, srcCDN)
			continue
		}
		if set == nil || !set.Contains(parsed) {
			continue
		}
		entry := ""
		if cidrs, err := WafCDNIPServiceApp.GetProviderCIDRs(v.Provider); err == nil {
			entry = matchedEntryIn(cidrs, parsed)
		}
		resp.Hits = append(resp.Hits, response2.IPLookupHit{
			Source:     srcCDN,
			SourceName: "CDN回源IP",
			Scope:      v.Name,
			Matched:    entry,
			Effect:     "none",
			Detail:     "该IP属于CDN回源节点，不是真实访客IP",
		})
	}
}

// srcLogExclude 日志排除清单（M6）：命中它的 IP，正常请求不记访问日志。
//
// 为什么要进「IP归属查询」：这条链路常常隔着一层——把 IP 放进一个 IP 组、
// 组被某个站点的「记录日志时排除IP」引用，事后自己都想不起来为什么这个 IP 没有日志。
// 归属查询本来就是回答「这个 IP 现在被什么规则罩着」，日志排除属于同一个问题。
const srcLogExclude = "log_exclude"

// logExcludeList 一份生效中的排除清单：来自全局配置或某个站点
type logExcludeList struct {
	scope string // 「全局」或站点名
	raw   string
}

// collectLogExcludeLists 收齐全局与各站点的排除清单（空的跳过）
func (r *WafIPLookupService) collectLogExcludeLists() []logExcludeList {
	lists := make([]logExcludeList, 0, 4)
	if strings.TrimSpace(global.GCONFIG_EXCLUDE_IP_LOG) != "" {
		lists = append(lists, logExcludeList{scope: "全局", raw: global.GCONFIG_EXCLUDE_IP_LOG})
	}
	var hosts []model.Hosts
	if err := global.GWAF_LOCAL_DB.Where("exclude_ip_log <> ''").Find(&hosts).Error; err == nil {
		for _, h := range hosts {
			if strings.TrimSpace(h.EXCLUDE_IP_LOG) == "" {
				continue
			}
			name := h.Host
			if name == "" {
				name = h.Code
			}
			lists = append(lists, logExcludeList{scope: name, raw: h.EXCLUDE_IP_LOG})
		}
	}
	return lists
}

// matchLogExclude 查这个 IP 是否被某份日志排除清单命中，直接命中与经由 IP 组命中都要报出来
func (r *WafIPLookupService) matchLogExclude(ip string, resp *response2.IPLookupResp) {
	for _, l := range r.collectLogExcludeLists() {
		patterns, codes := ipset.ParseListText(l.raw)

		// 直接写在清单里的模式
		if len(patterns) > 0 {
			if set := ipset.BuildMatchSet(patterns); set != nil && set.ContainsStr(ip) {
				matched := ""
				for _, p := range patterns {
					if one := ipset.BuildMatchSet([]string{p}); one != nil && one.ContainsStr(ip) {
						matched = p
						break
					}
				}
				resp.Hits = append(resp.Hits, response2.IPLookupHit{
					Source: srcLogExclude, SourceName: "日志排除", Scope: l.scope,
					Matched: matched, Effect: "log_skip",
					Detail: "命中「记录日志时排除IP」，该IP的正常请求不记访问日志（安全事件照常记录）",
				})
			}
		}

		// 经由 group: 引用命中——用户最容易忘掉的就是这一层
		for _, code := range codes {
			m := ipset.GetGroupMatcher(code)
			if m == nil || !m.ContainsStr(ip) {
				continue
			}
			resp.Hits = append(resp.Hits, response2.IPLookupHit{
				Source: srcLogExclude, SourceName: "日志排除", Scope: l.scope,
				Matched: "group:" + code, Effect: "log_skip",
				Detail: "通过IP组 " + code + " 被「记录日志时排除IP」命中，该IP的正常请求不记访问日志（安全事件照常记录）",
			})
		}
	}
}

// logExcludeGroupRefs 返回被日志排除清单引用的组短码 → 说明文案
func (r *WafIPLookupService) logExcludeGroupRefs() map[string]string {
	refs := map[string]string{}
	for _, l := range r.collectLogExcludeLists() {
		for _, code := range ipset.GroupCodesOf(l.raw) {
			if old, ok := refs[code]; ok {
				refs[code] = old + "、" + l.scope
				continue
			}
			refs[code] = "被「记录日志时排除IP」引用（" + l.scope
		}
	}
	for code, text := range refs {
		refs[code] = text + "）：组内IP的正常请求不记访问日志"
	}
	return refs
}
