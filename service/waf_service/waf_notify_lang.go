package waf_service

import (
	"SamWaf/common/i18n"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"
)

// notify_default_lang 系统参数：未在渠道上单独指定语言时使用的通知语言。
const SystemConfigItemNotifyDefaultLang = "notify_default_lang"

// DefaultNotifyLang 读取系统默认通知语言；缺失或读取失败时回落中文（保持旧行为）。
func DefaultNotifyLang() (result string) {
	result = "zh_CN"
	defer func() {
		if r := recover(); r != nil {
			result = "zh_CN"
		}
	}()
	if global.GWAF_LOCAL_DB == nil {
		return result
	}
	bean := WafSystemConfigServiceApp.GetDetailByItem(SystemConfigItemNotifyDefaultLang)
	raw := strings.TrimSpace(bean.Value)
	if raw == "" {
		return result
	}
	return i18n.NormalizeLangOr(raw, "zh_CN")
}

// ResolveNotifyLang 按渠道配置 → 系统默认 → zh_CN 决定本次发送语言。
func ResolveNotifyLang(channel model.NotifyChannel) string {
	return ResolveNotifyLangWithOverride(channel.Lang, "")
}

// ResolveNotifyLangWithOverride 允许测试发送等场景临时覆盖渠道语言（不写回数据库）。
func ResolveNotifyLangWithOverride(channelLang, override string) string {
	if raw := strings.TrimSpace(override); raw != "" {
		return i18n.NormalizeLangOr(raw, DefaultNotifyLang())
	}
	if raw := strings.TrimSpace(channelLang); raw != "" {
		return i18n.NormalizeLangOr(raw, DefaultNotifyLang())
	}
	return DefaultNotifyLang()
}

// notifyLangKey 归一化为 zh / en / ru 三个文案分支键。
func notifyLangKey(lang string) string {
	switch i18n.NormalizeLang(lang) {
	case "en_US":
		return "en"
	case "ru_RU":
		return "ru"
	default:
		return "zh"
	}
}

func pickNotifyText(lang, zh, en, ru string) string {
	switch notifyLangKey(lang) {
	case "en":
		return en
	case "ru":
		return ru
	default:
		return zh
	}
}

// GetMessageTypeNameForLang 取消息类型名称（zh 与旧实现逐字一致）。
func GetMessageTypeNameForLang(messageType, lang string) string {
	if tr, ok := notifyI18n.messages.TypeNames[messageType]; ok {
		if out := pickNotifyTri(lang, tr); out != "" {
			return out
		}
	}
	if notifyLangKey(lang) == "zh" {
		return GetMessageTypeName(messageType)
	}
	return messageType
}

func notifyTruncatedMarkForLang(lang string) string {
	return notifyText("truncated_mark", lang)
}

func truncateTextForLang(s string, max int, lang string) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	if notifyLangKey(lang) == "zh" {
		return truncateText(s, max)
	}
	cut := max
	for cut > 0 && !isUTF8Start(s[cut]) {
		cut--
	}
	return s[:cut] + notifyTruncatedMarkForLang(lang)
}

func formatRemainingForLang(remainingSeconds int, lang string) string {
	if notifyLangKey(lang) == "zh" {
		return formatRemaining(remainingSeconds)
	}
	if remainingSeconds <= 0 {
		return notifyText("remaining.expired", lang)
	}
	if remainingSeconds < 60 {
		return fmt.Sprintf(notifyText("remaining.seconds", lang), remainingSeconds)
	}
	return fmt.Sprintf(notifyText("remaining.minutes", lang),
		remainingSeconds/60, remainingSeconds%60)
}

func FormatUserLoginMessageForLang(lang, username, ip, t string) (string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatUserLoginMessage(username, ip, t)
	}
	title := notifyText("user_login.title", lang)
	content := fmt.Sprintf(notifyText("user_login.content", lang), username, localizeNotifyIPForLang(lang, ip), t)
	return title, content
}

func FormatAttackInfoMessageForLang(lang, attackType, url, ip, t string) (string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatAttackInfoMessage(attackType, url, ip, t)
	}
	title := notifyText("attack_info.title", lang)
	content := fmt.Sprintf(notifyText("attack_info.content", lang),
		localizeNotifyRuleInfo(lang, attackType), url, localizeNotifyIPForLang(lang, ip), t)
	return title, content
}

func FormatWeeklyReportMessageForLang(lang string, totalRequests, blockedRequests int64, weekRange string) (string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatWeeklyReportMessage(totalRequests, blockedRequests, weekRange)
	}
	title := notifyText("weekly_report.title", lang)
	content := fmt.Sprintf(notifyText("weekly_report.content", lang),
		weekRange,
		totalRequests,
		blockedRequests,
		float64(blockedRequests)/float64(totalRequests)*100)
	return title, content
}

func FormatSSLExpireMessageForLang(lang, domain, expireTime string, daysLeft int) (string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatSSLExpireMessage(domain, expireTime, daysLeft)
	}
	title := notifyText("ssl_expire.title", lang)
	content := fmt.Sprintf(notifyText("ssl_expire.content", lang), domain, expireTime, daysLeft)
	return title, content
}

func FormatSystemErrorMessageForLang(lang, errorType, errorMsg, t string) (string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatSystemErrorMessage(errorType, errorMsg, t)
	}
	title := notifyText("system_error.title", lang)
	content := fmt.Sprintf(notifyText("system_error.content", lang),
		localizeNotifyFreeText(lang, errorType), localizeNotifyFreeText(lang, errorMsg), t)
	return title, content
}

func FormatIPBanMessageForLang(lang, ip, reason, t string, duration int, remainingSeconds int) (string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatIPBanMessage(ip, reason, t, duration, remainingSeconds)
	}
	title := notifyText("ip_ban.title", lang)
	remainingStr := formatRemainingForLang(remainingSeconds, lang)
	content := fmt.Sprintf(notifyText("ip_ban.content", lang),
		localizeNotifyIPForLang(lang, ip), localizeNotifyFreeText(lang, reason), duration, remainingStr, t)
	return title, content
}

func buildManageLoginAbnormalContentForLang(lang, username, ip, loginTime, lastIp, lastLocation, lastTime string) string {
	if notifyLangKey(lang) == "zh" {
		return buildManageLoginAbnormalContent(username, ip, loginTime, lastIp, lastLocation, lastTime)
	}
	fallback := func(s string) string {
		if strings.TrimSpace(s) == "" {
			return notifyText("common.unknown", lang)
		}
		return s
	}
	return fmt.Sprintf(notifyText("manage_login_abnormal.content", lang),
		username,
		localizeNotifyIPForLang(lang, ip),
		loginTime,
		fallback(localizeNotifyIPForLang(lang, lastIp)),
		fallback(localizeNotifyLocation(lang, lastLocation)),
		fallback(lastTime))
}

func FormatRuleMessageForLang(lang string, msg innerbean.RuleMessageInfo) (string, string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatRuleMessage(msg)
	}
	messageType := "rule_trigger"
	title := notifyText("rule_trigger.title", lang)
	content := fmt.Sprintf(notifyText("rule_trigger.content", lang),
		localizeNotifyOperaType(lang, msg.OperaType),
		localizeNotifyServer(lang, msg.Server),
		msg.Domain,
		localizeNotifyRuleInfo(lang, msg.RuleInfo),
		localizeNotifyIPForLang(lang, msg.Ip))
	return messageType, title, content
}

func FormatOperatorMessageForLang(lang string, msg innerbean.OperatorMessageInfo) (string, string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatOperatorMessage(msg)
	}
	messageType := "operation_notice"
	title := notifyText("operation_notice.title", lang)
	content := fmt.Sprintf(notifyText("operation_notice.content", lang),
		localizeNotifyOperaType(lang, msg.OperaType),
		localizeNotifyServer(lang, msg.Server),
		localizeNotifyOperaCnt(lang, msg.OperaCnt))
	return messageType, title, content
}

func FormatUserLoginMessageFromBeanForLang(lang string, msg innerbean.UserLoginMessageInfo) (string, string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatUserLoginMessageFromBean(msg)
	}
	if msg.Abnormal {
		return model.MSG_TYPE_MANAGE_LOGIN_ABNORMAL,
			notifyText("manage_login_abnormal.title", lang),
			buildManageLoginAbnormalContentForLang(lang, msg.Username, msg.Ip, msg.Time, msg.LastIp, msg.LastLocation, msg.LastTime)
	}
	title, content := FormatUserLoginMessageForLang(lang, msg.Username, msg.Ip, msg.Time)
	return model.MSG_TYPE_USER_LOGIN, title, content
}

func FormatAccessMessageFromBeanForLang(lang string, msg innerbean.AccessMessageInfo) (string, string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatAccessMessageFromBean(msg)
	}
	messageType := model.MSG_TYPE_ACCESS_LOGIN
	title := notifyText("access_login.title", lang)
	if msg.Abnormal {
		messageType = model.MSG_TYPE_ACCESS_ABNORMAL
		title = notifyText("access_abnormal.title", lang)
	}

	account := msg.AccountName
	if account == "" {
		account = "-"
	}
	location := localizeNotifyLocation(lang, msg.Location)
	if strings.TrimSpace(location) == "" {
		location = notifyText("common.unknown", lang)
	}

	var b strings.Builder
	fmt.Fprintf(&b, notifyText("access.base", lang),
		localizeNotifyFreeText(lang, msg.EventName), account, localizeNotifyIPForLang(lang, msg.Ip), location)
	if msg.Host != "" {
		fmt.Fprintf(&b, notifyText("access.host", lang), msg.Host)
	}
	if msg.Url != "" {
		fmt.Fprintf(&b, notifyText("access.url", lang), msg.Url)
	}
	if msg.Message != "" {
		fmt.Fprintf(&b, notifyText("access.details", lang), localizeNotifyFreeText(lang, msg.Message))
	}
	fmt.Fprintf(&b, notifyText("access.time", lang), msg.Time)
	return messageType, title, b.String()
}

func FormatAttackInfoMessageFromBeanForLang(lang string, msg innerbean.AttackInfoMessageInfo) (string, string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatAttackInfoMessageFromBean(msg)
	}
	messageType := "attack_info"
	title, content := FormatAttackInfoMessageForLang(lang, msg.AttackType, msg.Url, formatIPWithLocationForLang(lang, msg.Ip, msg.Location), msg.Time)
	if msg.Domain != "" {
		content = notifyText("attack_info.domain_prefix", lang) + msg.Domain + "\n\n" + content
	}
	return messageType, title, content
}

func FormatWeeklyReportMessageFromBeanForLang(lang string, msg innerbean.WeeklyReportMessageInfo) (string, string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatWeeklyReportMessageFromBean(msg)
	}
	messageType := "weekly_report"
	title, content := FormatWeeklyReportMessageForLang(lang, msg.TotalRequests, msg.BlockedRequests, msg.WeekRange)
	return messageType, title, content
}

func FormatSSLExpireMessageFromBeanForLang(lang string, msg innerbean.SSLExpireMessageInfo) (string, string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatSSLExpireMessageFromBean(msg)
	}
	messageType := "ssl_expire"
	title, content := FormatSSLExpireMessageForLang(lang, msg.Domain, msg.ExpireTime, msg.DaysLeft)
	return messageType, title, content
}

func FormatSystemErrorMessageFromBeanForLang(lang string, msg innerbean.SystemErrorMessageInfo) (string, string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatSystemErrorMessageFromBean(msg)
	}
	messageType := "system_error"
	title, content := FormatSystemErrorMessageForLang(lang, msg.ErrorType, msg.ErrorMsg, msg.Time)
	return messageType, title, content
}

func FormatIPBanMessageFromBeanForLang(lang string, msg innerbean.IPBanMessageInfo) (string, string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatIPBanMessageFromBean(msg)
	}
	messageType := "ip_ban"
	title, content := FormatIPBanMessageForLang(lang, msg.Ip, msg.Reason, msg.Time, msg.Duration, msg.RemainingSeconds)
	return messageType, title, content
}

func (receiver *WafNotifySenderService) FormatMessageByTypeForLang(messageInfo interface{}, lang string) (messageType, title, content string) {
	if notifyLangKey(lang) == "zh" {
		return receiver.FormatMessageByType(messageInfo)
	}
	switch msg := messageInfo.(type) {
	case innerbean.RuleMessageInfo:
		return FormatRuleMessageForLang(lang, msg)
	case innerbean.OperatorMessageInfo:
		return FormatOperatorMessageForLang(lang, msg)
	case innerbean.UserLoginMessageInfo:
		return FormatUserLoginMessageFromBeanForLang(lang, msg)
	case innerbean.AttackInfoMessageInfo:
		return FormatAttackInfoMessageFromBeanForLang(lang, msg)
	case innerbean.WeeklyReportMessageInfo:
		return FormatWeeklyReportMessageFromBeanForLang(lang, msg)
	case innerbean.SSLExpireMessageInfo:
		return FormatSSLExpireMessageFromBeanForLang(lang, msg)
	case innerbean.SystemErrorMessageInfo:
		return FormatSystemErrorMessageFromBeanForLang(lang, msg)
	case innerbean.IPBanMessageInfo:
		return FormatIPBanMessageFromBeanForLang(lang, msg)
	case innerbean.AccessMessageInfo:
		return FormatAccessMessageFromBeanForLang(lang, msg)
	default:
		return "", "", ""
	}
}

func periodicReportStatusTextForLang(status, lang string) string {
	if s := notifyText("periodic.status."+status, lang); s != "" {
		return s
	}
	return notifyText("periodic.status.unknown", lang)
}

func notCollectedTextForLang(lang string) string {
	return notifyText("periodic.not_collected", lang)
}

func periodicReportTextsForLang(kind, id, rangeLabel, status string, total, blocked int64, lang string) (messageType, title, content, totalText, blockedText, rate string) {
	switch kind {
	case "daily":
		messageType = model.MSG_TYPE_DAILY_REPORT
	case "weekly":
		messageType = model.MSG_TYPE_WEEKLY_REPORT
	case "monthly":
		messageType = model.MSG_TYPE_MONTHLY_REPORT
	default:
		return
	}

	totalText, blockedText = notCollectedTextForLang(lang), notCollectedTextForLang(lang)
	if total >= 0 {
		totalText = strconv.FormatInt(total, 10)
	}
	if blocked >= 0 {
		blockedText = strconv.FormatInt(blocked, 10)
	}
	rate = notCollectedTextForLang(lang)
	if total >= 0 && blocked >= 0 {
		rate = formatBlockRate(total, blocked)
	}
	statusText := periodicReportStatusTextForLang(status, lang)
	plainField := func(s string) string {
		s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
		return html.EscapeString(escapeMarkdown(truncateTextForLang(s, notifyVarMaxLen, lang)))
	}
	title = fmt.Sprintf(notifyText("periodic.title", lang), GetMessageTypeNameForLang(messageType, lang))
	content = fmt.Sprintf(notifyText("periodic.content", lang),
		plainField(id), plainField(rangeLabel), statusText, totalText, blockedText, rate)
	return
}

// localizeNotifyEvent 按目标语言重建系统默认标题/正文与公共模板变量；
// zh_CN 直接原样返回，保证旧行为逐字一致。
func localizeNotifyEvent(ev NotifyEvent, lang string) NotifyEvent {
	normalized := i18n.NormalizeLang(lang)
	if normalized == "zh_CN" {
		return ev
	}
	out := ev
	out.MessageTypeName = GetMessageTypeNameForLang(ev.MessageType, normalized)
	out.Vars = make(map[string]string, len(ev.Vars))
	for k, v := range ev.Vars {
		out.Vars[k] = v
	}
	localizeNotifyVars(out.Vars, normalized)
	out.Vars["MessageTypeName"] = out.MessageTypeName
	switch src := ev.source.(type) {
	case periodicReportSummarySource:
		mt, title, content, totalText, blockedText, rate := periodicReportTextsForLang(src.kind, src.id, src.rangeLabel, src.status, src.total, src.blocked, normalized)
		if mt != "" {
			out.DefaultTitle, out.DefaultContent = title, content
			out.Vars["TotalRequests"] = totalText
			out.Vars["BlockedRequests"] = blockedText
			out.Vars["BlockRate"] = rate
		}
	case innerbean.IPBanMessageInfo:
		mt, title, content := WafNotifySenderServiceApp.FormatMessageByTypeForLang(src, normalized)
		if mt != "" {
			out.DefaultTitle, out.DefaultContent = title, content
		}
		out.Vars["Remaining"] = formatRemainingForLang(src.RemainingSeconds, normalized)
	default:
		if ev.source != nil {
			mt, title, content := WafNotifySenderServiceApp.FormatMessageByTypeForLang(ev.source, normalized)
			if mt != "" {
				out.DefaultTitle, out.DefaultContent = title, content
			}
		}
	}
	return out
}

func suppressSuffixForLang(count int, lang string) string {
	return fmt.Sprintf(notifyText("aggregate.suppress_suffix", lang), count)
}

func aggregateTitleSuffixForLang(count int, lang string) string {
	return fmt.Sprintf(notifyText("aggregate.title_suffix", lang), count)
}

func aggregateMoreSuffixForLang(count int, lang string) string {
	return fmt.Sprintf(notifyText("aggregate.more_suffix", lang), count)
}

// ========== 渠道测试 / 订阅测试文案 ==========

func ChannelTestTitleForLang(lang string) string {
	return notifyText("test.channel_title", lang)
}

func ChannelTestContentForLang(lang, t string) string {
	return fmt.Sprintf(notifyText("test.channel_content", lang), t)
}

func notifyTestPrefixForLang(lang string) string {
	return notifyText("test.prefix", lang)
}

func notifyTestFooterForLang(lang string) string {
	return notifyText("test.footer", lang)
}

func sampleFallbackContentForLang(lang string) string {
	return notifyText("test.sample_fallback", lang)
}

// ========== 模板变量说明与样例（按语言） ==========

func localizeTemplateVar(messageType string, v NotifyTemplateVar, lang string) NotifyTemplateVar {
	l := notifyLangKey(lang)
	if l == "zh" {
		return v
	}
	tr, ok := notifyI18n.messages.TemplateVars[v.Name]
	if !ok {
		return v
	}
	if l == "en" {
		v.Desc, v.Example = tr.Desc.En, tr.Example.En
	} else {
		v.Desc, v.Example = tr.Desc.Ru, tr.Example.Ru
	}
	return v
}

// GetNotifyTemplateVarsForLang 返回按语言本地化的模板变量说明与示例值。
func GetNotifyTemplateVarsForLang(messageType, lang string) []NotifyTemplateVar {
	vars := GetNotifyTemplateVars(messageType)
	if notifyLangKey(lang) == "zh" {
		return vars
	}
	out := make([]NotifyTemplateVar, len(vars))
	for i, v := range vars {
		out[i] = localizeTemplateVar(messageType, v, lang)
	}
	return out
}

// ========== 样例事件（多语言） ==========

// SampleNotifyEventForLang 按语言构造样例事件；zh_CN 与旧版 SampleNotifyEvent 逐字一致。
func SampleNotifyEventForLang(messageType, lang string) NotifyEvent {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return SampleNotifyEvent(messageType)
	}
	ev := NotifyEvent{
		MessageType:     messageType,
		MessageTypeName: GetMessageTypeNameForLang(messageType, lang),
		Severity:        GetMessageTypeSeverity(messageType),
		Time:            time.Now(),
		Vars:            map[string]string{},
		DedupParts:      map[string]string{model.DedupKeyMessageType: messageType},
	}
	for _, v := range GetNotifyTemplateVarsForLang(messageType, lang) {
		ev.Vars[v.Name] = v.Example
	}
	ev.Vars["Time"] = ev.Time.Format("2006-01-02 15:04:05")
	ev.Vars["MessageType"] = messageType
	ev.Vars["MessageTypeName"] = ev.MessageTypeName
	ev.Vars["Severity"] = ev.Severity
	ev.Vars["ServerName"] = global.GWAF_CUSTOM_SERVER_NAME
	if ev.Vars["ServerName"] == "" {
		ev.Vars["ServerName"] = "SamWaf"
	}

	if d := ev.Vars["Domain"]; d != "" {
		ev.DedupParts[model.DedupKeyDomain] = d
	}
	if ip := ev.Vars["Ip"]; ip != "" {
		ev.DedupParts[model.DedupKeyIp] = ip
	}

	ev.DefaultTitle, ev.DefaultContent = buildSampleDefaultMessageForLang(messageType, ev.Vars, lang)
	return ev
}

func buildSampleDefaultMessageForLang(messageType string, vars map[string]string, lang string) (string, string) {
	switch messageType {
	case model.MSG_TYPE_RULE_TRIGGER:
		_, title, content := FormatRuleMessageForLang(lang, innerbean.RuleMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: vars["OperaType"], Server: vars["Server"]},
			Domain:          vars["Domain"], RuleInfo: vars["RuleInfo"], Ip: vars["Ip"],
		})
		return title, content
	case model.MSG_TYPE_OPERATION_NOTICE:
		_, title, content := FormatOperatorMessageForLang(lang, innerbean.OperatorMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: vars["OperaType"], Server: vars["Server"]},
			OperaCnt:        vars["OperaCnt"],
		})
		return title, content
	case model.MSG_TYPE_USER_LOGIN:
		return FormatUserLoginMessageForLang(lang, vars["Username"], vars["Ip"], vars["Time"])
	case model.MSG_TYPE_MANAGE_LOGIN_ABNORMAL:
		return notifyText("manage_login_abnormal.title", lang),
			buildManageLoginAbnormalContentForLang(lang, vars["Username"], vars["Ip"], vars["Time"], vars["LastIp"], vars["LastLocation"], vars["LastTime"])
	case model.MSG_TYPE_ATTACK_INFO:
		title, content := FormatAttackInfoMessageForLang(lang, vars["AttackType"], vars["Url"], formatIPWithLocationForLang(lang, vars["Ip"], vars["Location"]), vars["Time"])
		if vars["Domain"] != "" {
			content = notifyText("attack_info.domain_prefix", lang) + vars["Domain"] + "\n\n" + content
		}
		return title, content
	case model.MSG_TYPE_DAILY_REPORT, model.MSG_TYPE_MONTHLY_REPORT:
		kind := "daily"
		if messageType == model.MSG_TYPE_MONTHLY_REPORT {
			kind = "monthly"
		}
		_, title, content, _, _, _ := periodicReportTextsForLang(kind, vars["ReportID"], vars["ReportRange"], vars["ReportStatus"], 120000, 356, lang)
		return title, content
	case model.MSG_TYPE_WEEKLY_REPORT:
		return FormatWeeklyReportMessageForLang(lang, 120000, 356, vars["WeekRange"])
	case model.MSG_TYPE_SSL_EXPIRE:
		return FormatSSLExpireMessageForLang(lang, vars["Domain"], vars["ExpireTime"], 7)
	case model.MSG_TYPE_SYSTEM_ERROR:
		return FormatSystemErrorMessageForLang(lang, vars["ErrorType"], vars["ErrorMsg"], vars["Time"])
	case model.MSG_TYPE_IP_BAN:
		return FormatIPBanMessageForLang(lang, vars["Ip"], vars["Reason"], vars["Time"], 30, 1770)
	case model.MSG_TYPE_ACCESS_LOGIN, model.MSG_TYPE_ACCESS_ABNORMAL:
		title := notifyText("access_login.title", lang)
		if messageType == model.MSG_TYPE_ACCESS_ABNORMAL {
			title = notifyText("access_abnormal.title", lang)
		}
		content := fmt.Sprintf(notifyText("access.base", lang), vars["EventName"], vars["AccountName"], vars["Ip"], vars["Location"]) +
			fmt.Sprintf(notifyText("access.host", lang), vars["Host"]) +
			fmt.Sprintf(notifyText("access.time", lang), vars["Time"])
		return title, content
	}
	return GetMessageTypeNameForLang(messageType, lang), sampleFallbackContentForLang(lang)
}
