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

var notifyMessageTypeNameI18n = map[string]map[string]string{
	"zh": notifyMessageTypeName,
	"en": {
		model.MSG_TYPE_RULE_TRIGGER:          "Rule triggered",
		model.MSG_TYPE_OPERATION_NOTICE:      "Operation notice",
		model.MSG_TYPE_USER_LOGIN:            "User login",
		model.MSG_TYPE_ATTACK_INFO:           "Attack info",
		model.MSG_TYPE_DAILY_REPORT:          "Daily report",
		model.MSG_TYPE_WEEKLY_REPORT:         "Weekly report",
		model.MSG_TYPE_MONTHLY_REPORT:        "Monthly report",
		model.MSG_TYPE_SSL_EXPIRE:            "SSL certificate expired",
		model.MSG_TYPE_SYSTEM_ERROR:          "System error",
		model.MSG_TYPE_IP_BAN:                "IP ban",
		model.MSG_TYPE_ACCESS_LOGIN:          "Access auth - Login succeeded",
		model.MSG_TYPE_ACCESS_ABNORMAL:       "Access auth - Anomaly alert",
		model.MSG_TYPE_MANAGE_LOGIN_ABNORMAL: "Admin login - Source changed",
	},
	"ru": {
		model.MSG_TYPE_RULE_TRIGGER:          "Срабатывание правила",
		model.MSG_TYPE_OPERATION_NOTICE:      "Уведомление об операции",
		model.MSG_TYPE_USER_LOGIN:            "Вход пользователя",
		model.MSG_TYPE_ATTACK_INFO:           "Данные атаки",
		model.MSG_TYPE_DAILY_REPORT:          "Суточный отчёт",
		model.MSG_TYPE_WEEKLY_REPORT:         "Недельный отчёт",
		model.MSG_TYPE_MONTHLY_REPORT:        "Месячный отчёт",
		model.MSG_TYPE_SSL_EXPIRE:            "Срок SSL-сертификата истёк",
		model.MSG_TYPE_SYSTEM_ERROR:          "Системная ошибка",
		model.MSG_TYPE_IP_BAN:                "Блокировка IP",
		model.MSG_TYPE_ACCESS_LOGIN:          "Единая аутентификация — вход выполнен",
		model.MSG_TYPE_ACCESS_ABNORMAL:       "Единая аутентификация — тревога",
		model.MSG_TYPE_MANAGE_LOGIN_ABNORMAL: "Вход администратора — смена источника",
	},
}

// GetMessageTypeNameForLang 取消息类型名称（zh 与旧实现逐字一致）。
func GetMessageTypeNameForLang(messageType, lang string) string {
	l := notifyLangKey(lang)
	if name, ok := notifyMessageTypeNameI18n[l][messageType]; ok {
		return name
	}
	return messageType
}

func notifyTruncatedMarkForLang(lang string) string {
	return pickNotifyText(lang,
		notifyTruncatedMark,
		"...(content too long, truncated)",
		"...(содержимое слишком длинное, обрезано)")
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
		return pickNotifyText(lang, "已过期", "Expired", "Истекло")
	}
	if remainingSeconds < 60 {
		return fmt.Sprintf(pickNotifyText(lang, "%d秒", "%ds", "%d с"), remainingSeconds)
	}
	return fmt.Sprintf(pickNotifyText(lang, "%d分%d秒", "%dm %ds", "%d мин %d с"),
		remainingSeconds/60, remainingSeconds%60)
}

func FormatUserLoginMessageForLang(lang, username, ip, t string) (string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatUserLoginMessage(username, ip, t)
	}
	title := pickNotifyText(lang, "用户登录通知", "User login notification", "Уведомление о входе пользователя")
	content := fmt.Sprintf(pickNotifyText(lang,
		"**用户:** %s\n\n**IP地址:** %s\n\n**登录时间:** %s",
		"**User:** %s\n\n**IP address:** %s\n\n**Login time:** %s",
		"**Пользователь:** %s\n\n**IP-адрес:** %s\n\n**Время входа:** %s"), username, localizeNotifyIPForLang(lang, ip), t)
	return title, content
}

func FormatAttackInfoMessageForLang(lang, attackType, url, ip, t string) (string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatAttackInfoMessage(attackType, url, ip, t)
	}
	title := pickNotifyText(lang, "攻击告警通知", "Attack alert notification", "Уведомление об атаке")
	content := fmt.Sprintf(pickNotifyText(lang,
		"**攻击类型:** %s\n\n**URL:** %s\n\n**攻击IP:** %s\n\n**攻击时间:** %s",
		"**Attack type:** %s\n\n**URL:** %s\n\n**Attack IP:** %s\n\n**Attack time:** %s",
		"**Тип атаки:** %s\n\n**URL:** %s\n\n**IP атакующего:** %s\n\n**Время атаки:** %s"),
		localizeNotifyRuleInfo(lang, attackType), url, localizeNotifyIPForLang(lang, ip), t)
	return title, content
}

func FormatWeeklyReportMessageForLang(lang string, totalRequests, blockedRequests int64, weekRange string) (string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatWeeklyReportMessage(totalRequests, blockedRequests, weekRange)
	}
	title := pickNotifyText(lang, "WAF周报", "WAF weekly report", "Еженедельный отчёт WAF")
	content := fmt.Sprintf(pickNotifyText(lang,
		"**周期:** %s\n\n**总请求数:** %d\n\n**拦截请求数:** %d\n\n**拦截率:** %.2f%%",
		"**Period:** %s\n\n**Total requests:** %d\n\n**Blocked requests:** %d\n\n**Block rate:** %.2f%%",
		"**Период:** %s\n\n**Всего запросов:** %d\n\n**Заблокировано запросов:** %d\n\n**Доля блокировок:** %.2f%%"),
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
	title := pickNotifyText(lang, "SSL证书即将过期通知", "SSL certificate expiring soon", "Срок действия SSL-сертификата истекает")
	content := fmt.Sprintf(pickNotifyText(lang,
		"**域名:** %s\n\n**过期时间:** %s\n\n**剩余天数:** %d天",
		"**Domain:** %s\n\n**Expiry time:** %s\n\n**Days left:** %d days",
		"**Домен:** %s\n\n**Срок действия:** %s\n\n**Осталось дней:** %d"), domain, expireTime, daysLeft)
	return title, content
}

func FormatSystemErrorMessageForLang(lang, errorType, errorMsg, t string) (string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatSystemErrorMessage(errorType, errorMsg, t)
	}
	title := pickNotifyText(lang, "系统错误通知", "System error notification", "Уведомление о системной ошибке")
	content := fmt.Sprintf(pickNotifyText(lang,
		"**错误类型:** %s\n\n**错误信息:** %s\n\n**发生时间:** %s",
		"**Error type:** %s\n\n**Error message:** %s\n\n**Occurred at:** %s",
		"**Тип ошибки:** %s\n\n**Описание ошибки:** %s\n\n**Время:** %s"),
		localizeNotifyFreeText(lang, errorType), localizeNotifyFreeText(lang, errorMsg), t)
	return title, content
}

func FormatIPBanMessageForLang(lang, ip, reason, t string, duration int, remainingSeconds int) (string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatIPBanMessage(ip, reason, t, duration, remainingSeconds)
	}
	title := pickNotifyText(lang, "IP封禁通知", "IP ban notification", "Уведомление о блокировке IP")
	remainingStr := formatRemainingForLang(remainingSeconds, lang)
	content := fmt.Sprintf(pickNotifyText(lang,
		"**IP地址:** %s\n\n**封禁原因:** %s\n\n**封禁时长:** %d分钟\n\n**剩余时间:** %s\n\n**封禁时间:** %s",
		"**IP address:** %s\n\n**Ban reason:** %s\n\n**Ban duration:** %d minutes\n\n**Remaining time:** %s\n\n**Ban time:** %s",
		"**IP-адрес:** %s\n\n**Причина блокировки:** %s\n\n**Длительность блокировки:** %d мин\n\n**Осталось времени:** %s\n\n**Время блокировки:** %s"),
		localizeNotifyIPForLang(lang, ip), localizeNotifyFreeText(lang, reason), duration, remainingStr, t)
	return title, content
}

func buildManageLoginAbnormalContentForLang(lang, username, ip, loginTime, lastIp, lastLocation, lastTime string) string {
	if notifyLangKey(lang) == "zh" {
		return buildManageLoginAbnormalContent(username, ip, loginTime, lastIp, lastLocation, lastTime)
	}
	fallback := func(s string) string {
		if strings.TrimSpace(s) == "" {
			return pickNotifyText(lang, "未知", "Unknown", "Неизвестно")
		}
		return s
	}
	return fmt.Sprintf(pickNotifyText(lang,
		"**用户:** %s\n\n**本次登录IP:** %s\n\n**本次登录时间:** %s\n\n**上次登录IP:** %s\n\n**上次归属地:** %s\n\n**上次登录时间:** %s\n\n本次登录来源与上次不一致，若非本人操作请立即修改密码。",
		"**User:** %s\n\n**Current login IP:** %s\n\n**Current login time:** %s\n\n**Previous login IP:** %s\n\n**Previous location:** %s\n\n**Previous login time:** %s\n\nThe current login source differs from the previous one. If this was not you, change your password immediately.",
		"**Пользователь:** %s\n\n**Текущий IP входа:** %s\n\n**Текущее время входа:** %s\n\n**Предыдущий IP входа:** %s\n\n**Предыдущее местоположение:** %s\n\n**Предыдущее время входа:** %s\n\nИсточник текущего входа отличается от предыдущего. Если это были не вы, немедленно смените пароль."),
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
	title := pickNotifyText(lang, "安全规则触发通知", "Security rule triggered", "Сработало правило безопасности")
	content := fmt.Sprintf(pickNotifyText(lang,
		"**操作类型:** %s\n\n**服务器:** %s\n\n**域名:** %s\n\n**规则信息:** %s\n\n**IP地址:** %s",
		"**Operation type:** %s\n\n**Server:** %s\n\n**Domain:** %s\n\n**Rule info:** %s\n\n**IP address:** %s",
		"**Тип операции:** %s\n\n**Сервер:** %s\n\n**Домен:** %s\n\n**Правило:** %s\n\n**IP-адрес:** %s"),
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
	title := pickNotifyText(lang, "操作通知", "Operation notification", "Уведомление об операции")
	content := fmt.Sprintf(pickNotifyText(lang,
		"**操作类型:** %s\n\n**服务器:** %s\n\n**操作内容:** %s",
		"**Operation type:** %s\n\n**Server:** %s\n\n**Operation:** %s",
		"**Тип операции:** %s\n\n**Сервер:** %s\n\n**Действие:** %s"),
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
			pickNotifyText(lang, "管理端登录来源变化告警", "Admin login source change alert", "Тревога: смена источника входа администратора"),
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
	title := pickNotifyText(lang, "统一访问认证登录通知", "Access authentication login notification", "Вход в единую аутентификацию")
	if msg.Abnormal {
		messageType = model.MSG_TYPE_ACCESS_ABNORMAL
		title = pickNotifyText(lang, "统一访问认证异常告警", "Access authentication anomaly alert", "Тревога единой аутентификации")
	}

	account := msg.AccountName
	if account == "" {
		account = "-"
	}
	location := localizeNotifyLocation(lang, msg.Location)
	if strings.TrimSpace(location) == "" {
		location = pickNotifyText(lang, "未知", "Unknown", "Неизвестно")
	}

	var b strings.Builder
	fmt.Fprintf(&b, pickNotifyText(lang,
		"**事件:** %s\n\n**账号:** %s\n\n**来源IP:** %s\n\n**归属地:** %s",
		"**Event:** %s\n\n**Account:** %s\n\n**Source IP:** %s\n\n**Location:** %s",
		"**Событие:** %s\n\n**Учётная запись:** %s\n\n**IP-источник:** %s\n\n**Местоположение:** %s"),
		localizeNotifyFreeText(lang, msg.EventName), account, localizeNotifyIPForLang(lang, msg.Ip), location)
	if msg.Host != "" {
		fmt.Fprintf(&b, pickNotifyText(lang, "\n\n**访问域名:** %s", "\n\n**Host:** %s", "\n\n**Домен:** %s"), msg.Host)
	}
	if msg.Url != "" {
		fmt.Fprintf(&b, pickNotifyText(lang, "\n\n**访问地址:** %s", "\n\n**URL:** %s", "\n\n**Адрес:** %s"), msg.Url)
	}
	if msg.Message != "" {
		fmt.Fprintf(&b, pickNotifyText(lang, "\n\n**详情:** %s", "\n\n**Details:** %s", "\n\n**Подробности:** %s"), localizeNotifyFreeText(lang, msg.Message))
	}
	fmt.Fprintf(&b, pickNotifyText(lang, "\n\n**时间:** %s", "\n\n**Time:** %s", "\n\n**Время:** %s"), msg.Time)
	return messageType, title, b.String()
}

func FormatAttackInfoMessageFromBeanForLang(lang string, msg innerbean.AttackInfoMessageInfo) (string, string, string) {
	if notifyLangKey(lang) == "zh" {
		return WafNotifySenderServiceApp.FormatAttackInfoMessageFromBean(msg)
	}
	messageType := "attack_info"
	title, content := FormatAttackInfoMessageForLang(lang, msg.AttackType, msg.Url, formatIPWithLocationForLang(lang, msg.Ip, msg.Location), msg.Time)
	if msg.Domain != "" {
		content = pickNotifyText(lang, "**域名:** ", "**Domain:** ", "**Домен:** ") + msg.Domain + "\n\n" + content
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
	switch notifyLangKey(lang) {
	case "en":
		switch status {
		case "ok":
			return "Completed"
		case "no_data":
			return "No data"
		case "partial":
			return "Partially completed"
		case "failed":
			return "Generation failed"
		case "unavailable":
			return "Unavailable"
		default:
			return "Unknown"
		}
	case "ru":
		switch status {
		case "ok":
			return "Завершён"
		case "no_data":
			return "Нет данных"
		case "partial":
			return "Завершён частично"
		case "failed":
			return "Ошибка формирования"
		case "unavailable":
			return "Недоступно"
		default:
			return "Неизвестно"
		}
	default:
		statusText := map[string]string{
			"ok": "已完成", "no_data": "无数据", "partial": "部分完成",
			"failed": "生成失败", "unavailable": "暂不可用",
		}[status]
		if statusText == "" {
			statusText = "未知"
		}
		return statusText
	}
}

func notCollectedTextForLang(lang string) string {
	return pickNotifyText(lang, "未采集", "Not collected", "Не собрано")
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
	switch notifyLangKey(lang) {
	case "en":
		title = "SamWaf " + GetMessageTypeNameForLang(messageType, lang) + " summary"
		content = fmt.Sprintf("**Report ID:** %s\n\n**Period:** %s\n\n**Report status:** %s\n\n**Total requests:** %s\n\n**Blocked requests:** %s\n\n**Block rate:** %s\n\nDownload the full report from the local report center.",
			plainField(id), plainField(rangeLabel), statusText, totalText, blockedText, rate)
	case "ru":
		title = "SamWaf: " + GetMessageTypeNameForLang(messageType, lang) + " — сводка"
		content = fmt.Sprintf("**Номер отчёта:** %s\n\n**Период:** %s\n\n**Статус отчёта:** %s\n\n**Всего запросов:** %s\n\n**Заблокировано запросов:** %s\n\n**Доля блокировок:** %s\n\nПолный отчёт можно скачать в локальном центре отчётов.",
			plainField(id), plainField(rangeLabel), statusText, totalText, blockedText, rate)
	default:
		title = "SamWaf " + GetMessageTypeName(messageType) + "摘要"
		content = fmt.Sprintf("**报告编号:** %s\n\n**统计周期:** %s\n\n**报告状态:** %s\n\n**总请求数:** %s\n\n**拦截请求数:** %s\n\n**拦截率:** %s\n\n请到本地报告中心下载完整报告。",
			plainField(id), plainField(rangeLabel), statusText, totalText, blockedText, rate)
	}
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
	return fmt.Sprintf(pickNotifyText(lang,
		"\n\n> 期间另有 %d 条同类通知被频率控制抑制",
		"\n\n> %d similar notifications were suppressed by rate limiting during this period",
		"\n\n> За этот период ещё %d однотипных уведомлений были подавлены ограничением частоты"), count)
}

func aggregateTitleSuffixForLang(count int, lang string) string {
	return fmt.Sprintf(pickNotifyText(lang, "（合并%d条）", " (combined %d)", " (объединено: %d)"), count)
}

func aggregateMoreSuffixForLang(count int, lang string) string {
	return fmt.Sprintf(pickNotifyText(lang, "\n...及其他 %d 条记录", "\n...and %d more records", "\n...и ещё %d записей"), count)
}

// ========== 渠道测试 / 订阅测试文案 ==========

func ChannelTestTitleForLang(lang string) string {
	return pickNotifyText(lang, "SamWAF 测试通知", "SamWAF test notification", "Тестовое уведомление SamWAF")
}

func ChannelTestContentForLang(lang, t string) string {
	return pickNotifyText(lang,
		"这是一条测试消息，发送时间："+t,
		"This is a test message, sent at: "+t,
		"Это тестовое сообщение, время отправки: "+t)
}

func notifyTestPrefixForLang(lang string) string {
	return pickNotifyText(lang, "【测试】", "[Test] ", "[Тест] ")
}

func notifyTestFooterForLang(lang string) string {
	return pickNotifyText(lang,
		"\n\n> 本条为通知订阅测试消息，不代表真实事件",
		"\n\n> This is a notification subscription test message and does not represent a real event",
		"\n\n> Это тестовое сообщение подписки на уведомления, оно не представляет реальное событие")
}

func sampleFallbackContentForLang(lang string) string {
	return pickNotifyText(lang,
		"这是一条来自 SamWaf 的测试通知",
		"This is a test notification from SamWaf",
		"Это тестовое уведомление от SamWaf")
}

// ========== 模板变量说明与样例（按语言） ==========

type notifyVarI18n struct {
	enDesc, ruDesc       string
	enExample, ruExample string
}

var notifyVarI18nMap = map[string]notifyVarI18n{
	"|Time":            {"Event time", "Время события", "2026-08-05 10:00:00", "2026-08-05 10:00:00"},
	"|ServerName":      {"Host name", "Имя хоста", "SamWaf", "SamWaf"},
	"|MessageTypeName": {"Message type name", "Название типа сообщения", "Attack info", "Данные атаки"},
	"|Severity":        {"Severity", "Уровень серьёзности", "critical", "critical"},
	"|ReportID":        {"Report ID", "Номер отчёта", "report-20261111", "report-20261111"},
	"|ReportRange":     {"Reporting period", "Период отчёта", "2026-11-11", "2026-11-11"},
	"|ReportStatus":    {"Report status", "Статус отчёта", "ok", "ok"},
	"|TotalRequests":   {"Total requests (shows Not collected when unavailable)", "Всего запросов (если данных нет — «Не собрано»)", "120000", "120000"},
	"|BlockedRequests": {"Blocked requests (shows Not collected when unavailable)", "Заблокировано запросов (если данных нет — «Не собрано»)", "356", "356"},
	"|BlockRate":       {"Block rate (shows Not collected when unavailable)", "Доля блокировок (если данных нет — «Не собрано»)", "0.30%", "0.30%"},
	"|OperaType":       {"Operation type", "Тип операции", "Rule matched", "Сработало правило"},
	"|Server":          {"Server", "Сервер", "samwaf-01", "samwaf-01"},
	"|Domain":          {"Domain", "Домен", "www.example.com", "www.example.com"},
	"|RuleInfo":        {"Rule info", "Правило", "SQL injection detection", "Обнаружение SQL-инъекций"},
	"|Ip":              {"Source IP", "IP-источник", "1.2.3.4", "1.2.3.4"},
	"|AttackType":      {"Attack type", "Тип атаки", "SQL injection", "SQL-инъекция"},
	"|Url":             {"URL", "Адрес", "https://www.example.com/api?id=1", "https://www.example.com/api?id=1"},
	"|Location":        {"IP location", "Местоположение IP", "China, Guangdong, Shenzhen", "Китай, Гуандун, Шэньчжэнь"},
	"|Reason":          {"Ban reason", "Причина блокировки", "CC attack", "CC-атака"},
	"|Duration":        {"Ban duration (minutes)", "Длительность блокировки (минуты)", "30", "30"},
	"|Remaining":       {"Remaining time", "Осталось времени", "29m 30s", "29 мин 30 с"},
	"|ExpireTime":      {"Expiry time", "Срок действия", "2026-09-01 00:00:00", "2026-09-01 00:00:00"},
	"|DaysLeft":        {"Days left", "Осталось дней", "7", "7"},
	"|Username":        {"Username", "Имя пользователя", "admin", "admin"},
	"|LastIp":          {"Previous login IP", "Предыдущий IP входа", "192.168.1.10", "192.168.1.10"},
	"|LastLocation":    {"Previous login location", "Предыдущее местоположение входа", "Private IP", "Внутренний IP"},
	"|LastTime":        {"Previous login time", "Предыдущее время входа", "2026-08-05 09:12:30", "2026-08-05 09:12:30"},
	"|WeekRange":       {"Reporting period (weekly compatibility variable)", "Период отчёта (переменная совместимости недельного отчёта)", "2026-07-29 ~ 2026-08-04", "2026-07-29 ~ 2026-08-04"},
	"|ErrorType":       {"Error type", "Тип ошибки", "Database connection failed", "Ошибка подключения к базе данных"},
	"|ErrorMsg":        {"Error message", "Описание ошибки", "connection refused", "connection refused"},
	"|OperaCnt":        {"Operation content", "Содержимое операции", "www.example.com", "www.example.com"},
	"|EventName":       {"Event name", "Название события", "Access authentication login succeeded", "Вход через единую аутентификацию выполнен"},
	"|AccountName":     {"Access account", "Учётная запись доступа", "zhangsan", "zhangsan"},
	"|Host":            {"Host", "Домен", "oa.example.com", "oa.example.com"},
	"|Message":         {"Event details", "Подробности события", "Login succeeded", "Вход выполнен"},
}

func localizeTemplateVar(messageType string, v NotifyTemplateVar, lang string) NotifyTemplateVar {
	l := notifyLangKey(lang)
	if l == "zh" {
		return v
	}
	keyType := messageType
	if keyType == model.MSG_TYPE_ACCESS_ABNORMAL {
		keyType = model.MSG_TYPE_ACCESS_LOGIN
	}
	if tr, ok := notifyVarI18nMap[keyType+"|"+v.Name]; ok {
		if l == "en" {
			v.Desc, v.Example = tr.enDesc, tr.enExample
		} else {
			v.Desc, v.Example = tr.ruDesc, tr.ruExample
		}
		return v
	}
	if tr, ok := notifyVarI18nMap["|"+v.Name]; ok {
		if l == "en" {
			v.Desc, v.Example = tr.enDesc, tr.enExample
		} else {
			v.Desc, v.Example = tr.ruDesc, tr.ruExample
		}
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
		return pickNotifyText(lang, "管理端登录来源变化告警", "Admin login source change alert", "Тревога: смена источника входа администратора"),
			buildManageLoginAbnormalContentForLang(lang, vars["Username"], vars["Ip"], vars["Time"], vars["LastIp"], vars["LastLocation"], vars["LastTime"])
	case model.MSG_TYPE_ATTACK_INFO:
		title, content := FormatAttackInfoMessageForLang(lang, vars["AttackType"], vars["Url"], formatIPWithLocationForLang(lang, vars["Ip"], vars["Location"]), vars["Time"])
		if vars["Domain"] != "" {
			content = pickNotifyText(lang, "**域名:** ", "**Domain:** ", "**Домен:** ") + vars["Domain"] + "\n\n" + content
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
		title := pickNotifyText(lang, "统一访问认证登录通知", "Access authentication login notification", "Вход в единую аутентификацию")
		if messageType == model.MSG_TYPE_ACCESS_ABNORMAL {
			title = pickNotifyText(lang, "统一访问认证异常告警", "Access authentication anomaly alert", "Тревога единой аутентификации")
		}
		content := fmt.Sprintf(pickNotifyText(lang,
			"**事件:** %s\n\n**账号:** %s\n\n**来源IP:** %s\n\n**归属地:** %s\n\n**访问域名:** %s\n\n**时间:** %s",
			"**Event:** %s\n\n**Account:** %s\n\n**Source IP:** %s\n\n**Location:** %s\n\n**Host:** %s\n\n**Time:** %s",
			"**Событие:** %s\n\n**Учётная запись:** %s\n\n**IP-источник:** %s\n\n**Местоположение:** %s\n\n**Домен:** %s\n\n**Время:** %s"),
			vars["EventName"], vars["AccountName"], vars["Ip"], vars["Location"], vars["Host"], vars["Time"])
		return title, content
	}
	return GetMessageTypeNameForLang(messageType, lang), sampleFallbackContentForLang(lang)
}
