package api

import (
	"SamWaf/common/i18n"
	"SamWaf/model/response"
	"regexp"
	"strings"
)

// Локализация IP Lookup API на границе выдачи. Сервис и его структуры не
// мутируем: возвращаем копию с локально изменёнными строками; zh_CN/пустой
// язык возвращает исходный объект байт-в-байт.
type lookupBiText struct {
	en string
	ru string
}

func (t lookupBiText) pick(lang string) string {
	if i18n.NormalizeLang(lang) == "ru_RU" {
		return t.ru
	}
	return t.en
}

var lookupSourceNames = map[string]lookupBiText{
	"IP白名单":       {"IP whitelist", "Белый список IP"},
	"IP黑名单":       {"IP blacklist", "Чёрный список IP"},
	"IP组":         {"IP group", "Группа IP"},
	"威胁情报排除名单":    {"Threat intelligence exclusion list", "Список исключений базы угроз"},
	"威胁情报IP":      {"Threat intelligence IP", "IP из базы угроз"},
	"威胁情报IP(已停用)": {"Threat intelligence IP (disabled)", "IP из базы угроз (отключено)"},
	"IP失败封禁":      {"IP failure ban", "Блокировка IP за ошибки"},
	"CC封禁":        {"CC ban", "Блокировка CC"},
	"规则封禁":        {"Rule ban", "Блокировка правилом"},
	"防火墙IP封禁":     {"Firewall IP ban", "Блокировка IP брандмауэром"},
	"CDN回源IP":     {"CDN origin IP", "IP-адрес источника CDN"},
	"日志排除":        {"Log exclusion", "Исключение из журнала"},
}

var lookupScopeExact = map[string]lookupBiText{
	"全局":     {"Global", "Глобальный"},
	"全局网站":   {"Global website", "Глобальный сайт"},
	"本站点":    {"This site", "Этот сайт"},
	"已落地集合":  {"Effective set", "Действующий набор"},
	"手工排除":   {"Manual exclusion", "Ручное исключение"},
	"手动封禁":   {"Manual ban", "Ручная блокировка"},
	"自动封禁":   {"Automatic ban", "Автоматическая блокировка"},
	"临时封禁":   {"Temporary ban", "Временная блокировка"},
	"WAF应用层": {"WAF application layer", "Прикладной уровень WAF"},
	"系统防火墙":  {"System firewall", "Системный брандмауэр"},
	"两者":     {"Both", "Оба"},
	// wafhostguard WhiteReason* + ThreatExcludeReasonVerifiedBot + CDN provider names
	"环回地址":         {"Loopback address", "Адрес обратной петли"},
	"本机网卡IP":       {"Local NIC IP", "IP локального сетевого интерфейса"},
	"内网段自动豁免":      {"Private network range auto-exemption", "Автоматическое исключение для частных подсетей"},
	"用户配置白名单":      {"User-configured whitelist", "Настроенный пользователем белый список"},
	"管理端IP白名单":     {"Admin panel IP whitelist", "Белый список IP панели управления"},
	"当前活跃的管理会话IP":  {"Current active admin session IP", "IP текущей активной сессии администратора"},
	"主流搜索引擎官方IP段":  {"Official IP ranges of major search engines", "Официальные диапазоны IP-адресов основных поисковых систем"},
	"腾讯云 EdgeOne":  {"Tencent Cloud EdgeOne", "Tencent Cloud EdgeOne"},
	"阿里云 CDN/DCDN": {"Alibaba Cloud CDN/DCDN", "Alibaba Cloud CDN/DCDN"},
}

var lookupDetailExact = map[string]lookupBiText{
	"该组未被任何黑/白名单引用":                          {"This group is not referenced by any black/whitelist", "Эта группа не используется ни в одном чёрном/белом списке"},
	"被IP黑名单引用，命中即拦截":                         {"Referenced by the IP blacklist; a match is blocked", "Используется чёрным списком IP; совпадение блокируется"},
	"同时被黑白名单引用，白名单优先，实际放行":                   {"Referenced by both blacklist and whitelist; whitelist wins, traffic is allowed", "Используется и чёрным, и белым списком; приоритет у белого списка, трафик пропускается"},
	"被IP白名单引用，命中即放行":                         {"Referenced by the IP whitelist; a match is allowed", "Используется белым списком IP; совпадение пропускается"},
	"该地址已被误报排除名单豁免，威胁情报不会拦截它（其它名单仍可能拦截）":     {"This address is exempted by the false-positive exclusion list; threat intelligence will not block it (other lists may still block it)", "Этот адрес исключён списком ложных срабатываний; база угроз его не заблокирует (другие списки всё ещё могут заблокировать)"},
	"在生效中的威胁情报集合内，但未能定位到具体渠道(快照可能正在同步)":      {"It is in the effective threat intelligence set, but its specific feed could not be identified (the snapshot may still be syncing)", "Адрес входит в действующий набор базы угроз, но конкретный источник не определён (возможно, снимок ещё синхронизируется)"},
	"该渠道当前已停用，历史快照仍收录该地址，当前不会拦截":             {"This feed is currently disabled; its historical snapshot still contains this address and it is not blocked now", "Этот источник сейчас отключён; исторический снимок всё ещё содержит этот адрес, и сейчас он не блокируется"},
	"CC防护触发的临时封禁":                            {"Temporary ban triggered by CC protection", "Временная блокировка по защите CC"},
	"自定义规则 RF.Ban 触发的临时封禁":                   {"Temporary ban triggered by custom rule RF.Ban", "Временная блокировка по пользовательскому правилу RF.Ban"},
	"该IP属于CDN回源节点，不是真实访客IP":                  {"This IP is a CDN origin node, not a real visitor IP", "Этот IP — узел источника CDN, а не реальный IP посетителя"},
	"命中「记录日志时排除IP」，该IP的正常请求不记访问日志（安全事件照常记录）": {"Matched \"Exclude IPs from access logging\"; normal requests from this IP are not written to the access log (security events are still recorded)", "Совпадение с «Исключить IP из журнала доступа»; обычные запросы с этого IP не пишутся в журнал доступа (события безопасности фиксируются как обычно)"},
	"有失败记录": {"Has failure records", "Есть записи об ошибках"},
	"已被拦截":  {"Blocked", "Заблокирован"},
}

var (
	lookupQueryCIDRRe    = regexp.MustCompile(`^输入的是网段 (.+)，已按其中的 (.+) 查询$`)
	lookupQueryRangeRe   = regexp.MustCompile(`^输入的是区间 (.+)，已按起始的 (.+) 查询$`)
	lookupChannelSnapRe  = regexp.MustCompile(`^该地址在渠道「(.+)」原始快照内，已被内置规则自动豁免，威胁情报不会拦截它（其它名单仍可能拦截）$`)
	lookupGroupLogRe     = regexp.MustCompile(`^通过IP组 (.+) 被「记录日志时排除IP」命中，该IP的正常请求不记访问日志（安全事件照常记录）$`)
	lookupGroupRefRe     = regexp.MustCompile(`^被「记录日志时排除IP」引用（(.+)）：组内IP的正常请求不记访问日志$`)
	lookupFireBanRe      = regexp.MustCompile(`^(\d+)分钟内失败(\d+)次触发封禁$`)
	lookupFireNearRe     = regexp.MustCompile(`^近(\d+)分钟失败(\d+)次，未触发封禁规则$`)
	lookupDurationSecRe  = regexp.MustCompile(`^(\d+)秒$`)
	lookupDurationMinRe  = regexp.MustCompile(`^(\d+)分钟$`)
	lookupDurationHourRe = regexp.MustCompile(`^(\d+)小时(\d+)分钟$`)
)

func localizeLookupLocation(lang, raw string) string {
	if raw == "" || i18n.NormalizeLang(lang) == "zh_CN" {
		return raw
	}
	parts := make([]string, 0, 4)
	for _, tok := range strings.Fields(raw) {
		v := i18n.GeoDetailLabel(lang, tok)
		if v == "" || v != tok && strings.ContainsFunc(v, isHanRune) {
			continue
		}
		if strings.ContainsFunc(v, isHanRune) {
			continue
		}
		if strings.TrimSpace(v) != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " ")
}

func isHanRune(r rune) bool {
	return r >= 0x3400 && r <= 0x4DBF || r >= 0x4E00 && r <= 0x9FFF
}

func localizeLookupQueryNote(lang, raw string) string {
	if raw == "" || i18n.NormalizeLang(lang) == "zh_CN" {
		return raw
	}
	if m := lookupQueryCIDRRe.FindStringSubmatch(raw); m != nil {
		if i18n.NormalizeLang(lang) == "ru_RU" {
			return "Введена сеть " + m[1] + ", запрос выполнен по адресу " + m[2]
		}
		return "Input is network " + m[1] + ", queried by address " + m[2]
	}
	if m := lookupQueryRangeRe.FindStringSubmatch(raw); m != nil {
		if i18n.NormalizeLang(lang) == "ru_RU" {
			return "Введён диапазон " + m[1] + ", запрос выполнен по начальному адресу " + m[2]
		}
		return "Input is range " + m[1] + ", queried by starting address " + m[2]
	}
	return raw
}

func localizeLookupScope(lang, raw string) string {
	if raw == "" || i18n.NormalizeLang(lang) == "zh_CN" {
		return raw
	}
	if tr, ok := lookupScopeExact[raw]; ok {
		return tr.pick(lang)
	}
	const deadSuffix = "(站点已不存在，该条不生效)"
	if strings.HasSuffix(raw, deadSuffix) {
		base := strings.TrimSuffix(raw, deadSuffix)
		base = strings.TrimSpace(base)
		if tr, ok := lookupScopeExact[base]; ok {
			base = tr.pick(lang)
		}
		if i18n.NormalizeLang(lang) == "ru_RU" {
			return base + " (сайт больше не существует; правило не действует)"
		}
		return base + " (site no longer exists; rule inactive)"
	}
	return raw
}

func localizeLookupDuration(lang, raw string) string {
	if raw == "" || i18n.NormalizeLang(lang) == "zh_CN" {
		return raw
	}
	if m := lookupDurationSecRe.FindStringSubmatch(raw); m != nil {
		if i18n.NormalizeLang(lang) == "ru_RU" {
			return m[1] + " с"
		}
		return m[1] + " seconds"
	}
	if m := lookupDurationMinRe.FindStringSubmatch(raw); m != nil {
		if i18n.NormalizeLang(lang) == "ru_RU" {
			return m[1] + " мин"
		}
		return m[1] + " minutes"
	}
	if m := lookupDurationHourRe.FindStringSubmatch(raw); m != nil {
		if i18n.NormalizeLang(lang) == "ru_RU" {
			return m[1] + " ч " + m[2] + " мин"
		}
		return m[1] + " hours " + m[2] + " minutes"
	}
	return raw
}

func localizeLookupDetail(lang, raw string) string {
	if raw == "" || i18n.NormalizeLang(lang) == "zh_CN" {
		return raw
	}
	ru := i18n.NormalizeLang(lang) == "ru_RU"

	// Составные хвосты, которые сервис склеивает из нескольких частей.
	if i := strings.Index(raw, "；同时"); i >= 0 {
		left := localizeLookupDetail(lang, raw[:i])
		right := localizeLookupDetail(lang, raw[i+len("；同时"):])
		if ru {
			return left + "; также " + right
		}
		return left + "; also " + right
	}
	if strings.HasPrefix(raw, "落地层：") {
		tail := raw[len("落地层："):]
		if tr, ok := lookupScopeExact[tail]; ok {
			tail = tr.pick(lang)
		}
		if ru {
			return "Уровень: " + tail
		}
		return "Landing layer: " + tail
	}
	if m := lookupChannelSnapRe.FindStringSubmatch(raw); m != nil {
		if ru {
			return "Адрес входит в исходный снимок источника «" + m[1] + "» и автоматически исключён встроенным правилом; база угроз его не заблокирует (другие списки всё ещё могут заблокировать)"
		}
		return "This address is in the raw snapshot of feed \"" + m[1] + "\" and is automatically exempted by a built-in rule; threat intelligence will not block it (other lists may still block it)"
	}
	if m := lookupGroupLogRe.FindStringSubmatch(raw); m != nil {
		if ru {
			return "Через IP-группу " + m[1] + " совпало с «Исключить IP из журнала доступа»; обычные запросы с этого IP не пишутся в журнал доступа (события безопасности фиксируются как обычно)"
		}
		return "Via IP group " + m[1] + ", matched by \"Exclude IPs from access logging\"; normal requests from this IP are not written to the access log (security events are still recorded)"
	}
	if m := lookupGroupRefRe.FindStringSubmatch(raw); m != nil {
		scopes := strings.Split(m[1], "、")
		for i := range scopes {
			scopes[i] = localizeLookupScope(lang, scopes[i])
		}
		if ru {
			return "Используется в «Исключить IP из журнала доступа» (" + strings.Join(scopes, ", ") + "): обычные запросы с IP группы не пишутся в журнал доступа"
		}
		return "Referenced by \"Exclude IPs from access logging\" (" + strings.Join(scopes, ", ") + "): normal requests from IPs in the group are not logged"
	}
	if i := strings.Index(raw, "，站点 "); i >= 0 {
		left := localizeLookupDetail(lang, raw[:i])
		site := localizeLookupScope(lang, raw[i+len("，站点 "):])
		if ru {
			return left + ", сайт " + site
		}
		return left + ", site " + site
	}
	if i := strings.Index(raw, "，剩余"); i >= 0 {
		left := localizeLookupDetail(lang, raw[:i])
		dur := localizeLookupDuration(lang, raw[i+len("，剩余"):])
		if ru {
			return left + ", осталось " + dur
		}
		return left + ", remaining " + dur
	}
	if i := strings.Index(raw, " 到期时间："); i >= 0 {
		left := localizeLookupDetail(lang, raw[:i])
		if ru {
			return left + ", истекает: " + raw[i+len(" 到期时间："):]
		}
		return left + ", expires at: " + raw[i+len(" 到期时间："):]
	}
	if tr, ok := lookupDetailExact[raw]; ok {
		return tr.pick(lang)
	}
	if m := lookupFireBanRe.FindStringSubmatch(raw); m != nil {
		if ru {
			return "Бан при " + m[2] + " ошибках за " + m[1] + " мин."
		}
		return "Ban triggered by " + m[2] + " failures within " + m[1] + " minutes"
	}
	if m := lookupFireNearRe.FindStringSubmatch(raw); m != nil {
		if ru {
			return m[2] + " ошибок за последние " + m[1] + " мин., правило блокировки не сработало"
		}
		return m[2] + " failures in the last " + m[1] + " minutes; ban rule not triggered"
	}
	return raw
}

func localizeLookupTag(lang, tag string) string {
	if tag == "" || i18n.NormalizeLang(lang) == "zh_CN" {
		return tag
	}
	const prefix = "威胁情报IP"
	if tag == prefix {
		return lookupSourceNames[prefix].pick(lang)
	}
	if strings.HasPrefix(tag, prefix+":") {
		return lookupSourceNames[prefix].pick(lang) + tag[len(prefix):]
	}
	if tr, ok := lookupSourceNames[tag]; ok {
		return tr.pick(lang)
	}
	return tag
}

func localizeIPLookupResult(lang string, resp *response.IPLookupResp) *response.IPLookupResp {
	if resp == nil || i18n.NormalizeLang(lang) == "zh_CN" {
		return resp
	}
	cp := *resp
	cp.Location = localizeLookupLocation(lang, resp.Location)
	cp.QueryNote = localizeLookupQueryNote(lang, resp.QueryNote)
	cp.Hits = make([]response.IPLookupHit, len(resp.Hits))
	for i, h := range resp.Hits {
		if tr, ok := lookupSourceNames[h.SourceName]; ok {
			h.SourceName = tr.pick(lang)
		}
		h.Scope = localizeLookupScope(lang, h.Scope)
		h.Detail = localizeLookupDetail(lang, h.Detail)
		cp.Hits[i] = h
	}
	if len(resp.HistoryThreatTags) > 0 {
		cp.HistoryThreatTags = make([]response.IPLookupHistoryTag, len(resp.HistoryThreatTags))
		copy(cp.HistoryThreatTags, resp.HistoryThreatTags)
		for i := range cp.HistoryThreatTags {
			cp.HistoryThreatTags[i].Tag = localizeLookupTag(lang, resp.HistoryThreatTags[i].Tag)
		}
	}
	return &cp
}
