package waf_service

import (
	"SamWaf/common/i18n"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// Хелперы локализации «сырых» системных полей уведомлений (OperaType, RuleInfo,
// AttackType, Location, LastLocation, Ip и т.п.). Продюсеры пишут их по-китайски,
// поэтому на en_US/ru_RU любая такая строка обязана выйти без unicode.Han.

type notifyTriText struct {
	zh, en, ru string
}

func pickNotifyTri(lang string, tr notifyTriText) string {
	switch notifyLangKey(lang) {
	case "en":
		return tr.en
	case "ru":
		if tr.ru != "" {
			return tr.ru
		}
		return tr.en
	default:
		return tr.zh
	}
}

func hasHanNotify(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

// NormalizeNotifyChannelLang нормализует язык канала: ” -> ”, zh/zh_CN -> zh_CN,
// en/en_US -> en_US, ru/ru_RU -> ru_RU. ok=false для неподдерживаемого непустого значения.
func NormalizeNotifyChannelLang(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", true
	}
	switch strings.ToLower(strings.ReplaceAll(s, "-", "_")) {
	case "zh", "zh_cn":
		return "zh_CN", true
	case "en", "en_us":
		return "en_US", true
	case "ru", "ru_ru":
		return "ru_RU", true
	}
	return "", false
}

// notifyOperaTypeI18n — системные значения BaseMessageInfo.OperaType.
var notifyOperaTypeI18n = map[string]notifyTriText{
	"AI训练数据导出":      {"AI训练数据导出", "AI training data export", "Экспорт данных для обучения ИИ"},
	"提示信息":          {"提示信息", "Notice", "Информационное сообщение"},
	"登录错误":          {"登录错误", "Login error", "Ошибка входа"},
	"登录信息":          {"登录信息", "Login info", "Данные входа"},
	"系统即将重启":        {"系统即将重启", "System restart pending", "Предстоящая перезагрузка системы"},
	"升级结果":          {"升级结果", "Upgrade result", "Результат обновления"},
	"端口告警":          {"端口告警", "Port alert", "Оповещение о порте"},
	"IP库下载":         {"IP库下载", "IP database download", "Загрузка базы IP"},
	"OWASP 规则升级":    {"OWASP 规则升级", "OWASP rules upgrade", "Обновление правил OWASP"},
	"内置专项规则升级":      {"内置专项规则升级", "Built-in special rules upgrade", "Обновление встроенных специальных правил"},
	"搜索引擎爬虫库升级":     {"搜索引擎爬虫库升级", "Search engine crawler library upgrade", "Обновление базы поисковых краулеров"},
	"日志导出任务":        {"日志导出任务", "Log export task", "Задача экспорта журналов"},
	"统一访问认证":        {"统一访问认证", "Unified access authentication", "Единая аутентификация доступа"},
	"CC封禁提醒":        {"CC封禁提醒", "CC ban notice", "Уведомление о блокировке CC"},
	"攻击信息":          {"攻击信息", "Attack info", "Данные атаки"},
	"命中保护规则":        {"命中保护规则", "Protection rule matched", "Сработало правило защиты"},
	"SSL证书申请失败":     {"SSL证书申请失败", "SSL certificate application failed", "Ошибка заявки на SSL-сертификат"},
	"SSL证书申请成功":     {"SSL证书申请成功", "SSL certificate application succeeded", "SSL-сертификат успешно заказан"},
	"SSL证书续期失败":     {"SSL证书续期失败", "SSL certificate renewal failed", "Ошибка продления SSL-сертификата"},
	"SSL证书续期成功":     {"SSL证书续期成功", "SSL certificate renewal succeeded", "SSL-сертификат успешно продлён"},
	"SSL证书导出失败":     {"SSL证书导出失败", "SSL certificate export failed", "Ошибка экспорта SSL-сертификата"},
	"SSL证书过期提醒":     {"SSL证书过期提醒", "SSL certificate expiry reminder", "Напоминание об истечении SSL-сертификата"},
	"网页防篡改":         {"网页防篡改", "Page tamper protection", "Защита от подмены страниц"},
	"反向代理环路拦截":      {"反向代理环路拦截", "Reverse proxy loop blocked", "Цикл обратного прокси заблокирован"},
	"主机远程登录爆破封禁":    {"主机远程登录爆破封禁", "Host remote login brute-force ban", "Блокировка за подбор удалённого входа на хост"},
	"实时动态-吞吐突增":     {"实时动态-吞吐突增", "Live traffic — throughput spike", "Трафик в реальном времени — рост пропускной способности"},
	"实时动态-吞吐恢复":     {"实时动态-吞吐恢复", "Live traffic — throughput recovered", "Трафик в реальном времени — восстановление пропускной способности"},
	"实时动态-持续攻击":     {"实时动态-持续攻击", "Live traffic — ongoing attack", "Трафик в реальном времени — продолжающаяся атака"},
	"实时动态-攻击平息":     {"实时动态-攻击平息", "Live traffic — attack subsided", "Трафик в реальном времени — атака прекратилась"},
	"实时动态-多IP分布式攻击": {"实时动态-多IP分布式攻击", "Live traffic — multi-IP distributed attack", "Трафик в реальном времени — распределённая атака с нескольких IP"},
	"实时动态-分布式攻击平息":  {"实时动态-分布式攻击平息", "Live traffic — distributed attack subsided", "Трафик в реальном времени — распределённая атака прекратилась"},
	"管理端证书续期":       {"管理端证书续期", "Admin certificate renewal", "Продление сертификата панели управления"},
	"管理端证书过期提醒":     {"管理端证书过期提醒", "Admin certificate expiry reminder", "Напоминание об истечении сертификата панели управления"},
	"汇总通知":          {"汇总通知", "Summary notification", "Сводное уведомление"},
	"系统统计信息":        {"系统统计信息", "System statistics", "Системная статистика"},
	"威胁情报订阅保存生效":    {"威胁情报订阅保存生效", "Threat intelligence subscription applied", "Подписка на базу угроз применена"},
	"威胁情报订阅删除生效":    {"威胁情报订阅删除生效", "Threat intelligence subscription removal applied", "Удаление подписки на базу угроз применено"},
	"威胁情报订阅同步":      {"威胁情报订阅同步", "Threat intelligence subscription sync", "Синхронизация подписки на базу угроз"},
	"未命名服务器":        {"未命名服务器", "Unnamed server", "Сервер без имени"},
	"操作通知":          {"操作通知", "Operation notification", "Уведомление об операции"},
}

// notifyRuleSystemI18n — системные подписи RuleInfo/AttackType, которых нет в i18n.RuleLabel.
var notifyRuleSystemI18n = map[string]notifyTriText{
	"CC攻击":       {"CC攻击", "CC attack", "CC-атака"},
	"CC防护":       {"CC防护", "CC protection", "Защита CC"},
	"网页篡改":       {"网页篡改", "Page tampering", "Подмена страницы"},
	"端口扫描":       {"端口扫描", "Port scan", "Сканирование портов"},
	"暴力破解":       {"暴力破解", "Brute-force attack", "Атака перебором"},
	"恶意扫描":       {"恶意扫描", "Malicious scan", "Вредоносное сканирование"},
	"规则临时封禁":     {"规则临时封禁", "Temporary rule ban", "Временная блокировка правилом"},
	"主机远程登录爆破":   {"主机远程登录爆破", "Host remote login brute force", "Подбор удалённого входа на хост"},
	"主机远程登录爆破封禁": {"主机远程登录爆破封禁", "Host remote login brute-force ban", "Блокировка за подбор удалённого входа на хост"},
}

var notifyTamperRulePrefixes = []notifyTriText{
	{"检测到网页被篡改（仅告警，未替换）", "Page tampering detected (alert only, not replaced)", "Обнаружена подмена страницы (только оповещение, без замены)"},
	{"检测到网页被篡改，已回吐正确副本", "Page tampering detected, correct copy served", "Обнаружена подмена страницы, отдан правильный экземпляр"},
	{"检测到网页被篡改", "Page tampering detected", "Обнаружена подмена страницы"},
}

// notifyFieldTextExact — точные системные тексты для полей без GeoIP-структуры
// (EventName/Message/Reason/ErrorType/Server и т.п.).
var notifyFieldTextExact = map[string]notifyTriText{
	"未命名服务器":       {"未命名服务器", "Unnamed server", "Сервер без имени"},
	"CC攻击，访问频次过高":  {"CC攻击，访问频次过高", "CC attack: excessive request frequency", "CC-атака: слишком высокая частота запросов"},
	"登录成功":         {"登录成功", "Login successful", "Вход выполнен"},
	"登录失败":         {"登录失败", "Login failed", "Ошибка входа"},
	"密码错误":         {"密码错误", "Incorrect password", "Неверный пароль"},
	"动态码错误":        {"动态码错误", "Invalid OTP", "Неверный одноразовый код"},
	"登录失败次数超限，已锁定": {"登录失败次数超限，已锁定", "Too many failed logins, locked", "Превышено число неудачных входов, учётная запись заблокирована"},
	"主动注销":         {"主动注销", "Logged out", "Выход из системы"},
	"管理端踢下线":       {"管理端踢下线", "Admin session terminated", "Сеанс завершён администратором"},
	"签发跨站点票据":      {"签发跨站点票据", "Cross-site ticket issued", "Межсайтовый билет выдан"},
	"票据兑换成功":       {"票据兑换成功", "Ticket redeemed", "Билет успешно обменян"},
	"票据重放或伪造":      {"票据重放或伪造", "Ticket replay or forgery", "Повторное использование или подделка билета"},
	"回跳地址异常，疑似开放重定向攻击": {"回跳地址异常，疑似开放重定向攻击", "Abnormal return URL, possible open redirect attack", "Некорректный адрес возврата, возможна атака открытого перенаправления"},
	"未认证访问被拦截":         {"未认证访问被拦截", "Unauthenticated access blocked", "Неаутентифицированный доступ заблокирован"},
	"命中免认证IP组放行":       {"命中免认证IP组放行", "Allowed by authentication-free IP group", "Пропуск по IP-группе без аутентификации"},
	"命中服务令牌放行":         {"命中服务令牌放行", "Allowed by service token", "Пропуск по сервисному токену"},
	"网站密码登录成功":         {"网站密码登录成功", "Website password login successful", "Успешный вход по паролю сайта"},
	"网站密码错误":           {"网站密码错误", "Website password incorrect", "Неверный пароль сайта"},
	"网站密码失败超限，已锁定":     {"网站密码失败超限，已锁定", "Website password attempts exceeded, locked", "Превышено число попыток пароля сайта, доступ заблокирован"},
	"网站密码会话被踢下线":       {"网站密码会话被踢下线", "Website password session terminated", "Сеанс входа по паролю сайта завершён"},
	"网站密码会话到期":         {"网站密码会话到期", "Website password session expired", "Сеанс входа по паролю сайта истёк"},
	"未登录访问被拦截":         {"未登录访问被拦截", "Unauthenticated access blocked", "Доступ без входа заблокирован"},
	"新增应用":             {"新增应用", "Application added", "Приложение добавлено"},
	"修改应用":             {"修改应用", "Application updated", "Приложение изменено"},
	"删除应用":             {"删除应用", "Application deleted", "Приложение удалено"},
	"启动应用":             {"启动应用", "Application started", "Приложение запущено"},
	"停止应用":             {"停止应用", "Application stopped", "Приложение остановлено"},
	"重启应用":             {"重启应用", "Application restarted", "Приложение перезапущено"},
	"上传应用文件":           {"上传应用文件", "Application file uploaded", "Файл приложения загружен"},
	"升级应用":             {"升级应用", "Application upgraded", "Приложение обновлено"},
	"回滚应用":             {"回滚应用", "Application rolled back", "Приложение откатано"},
	"清空应用日志":           {"清空应用日志", "Application logs cleared", "Журналы приложения очищены"},
	"应用操作被拒绝":          {"应用操作被拒绝", "Application operation denied", "Операция с приложением отклонена"},

	// wafenginecore/wafengine.go: SystemErrorMessageInfo.ErrorType.
	"反向代理环路": {"反向代理环路", "Reverse proxy loop", "Цикл обратного прокси"},

	// Аудит/уведомления统一访问认证 и HTTP Auth (real literals из access_*.go, wafworker.go, api/*).
	"动态验证码错误":               {"动态验证码错误", "Invalid OTP", "Неверный одноразовый код"},
	"回跳地址校验失败，疑似开放重定向尝试":    {"回跳地址校验失败，疑似开放重定向尝试", "Return URL validation failed, possible open redirect attempt", "Ошибка проверки адреса возврата, возможна атака открытого перенаправления"},
	"签发跨站点访问票据":             {"签发跨站点访问票据", "Cross-site access ticket issued", "Межсайтовый билет доступа выдан"},
	"票据兑换成功，本站点已放行":         {"票据兑换成功，本站点已放行", "Ticket redeemed, access to this site granted", "Билет обменян, доступ к этому сайту разрешён"},
	"账号未被授权访问该站点":           {"账号未被授权访问该站点", "Account is not authorized to access this site", "Учётная запись не авторизована для доступа к этому сайту"},
	"注销当前站点":                {"注销当前站点", "Signed out of current site", "Выход с текущего сайта"},
	"注销全部站点":                {"注销全部站点", "Signed out of all sites", "Выход со всех сайтов"},
	"网站密码连续输错10次，该IP已锁定3分钟": {"网站密码连续输错10次，该IP已锁定3分钟", "Website password entered incorrectly 10 times in a row, this IP is locked for 3 minutes", "Пароль сайта введён неверно 10 раз подряд, IP заблокирован на 3 минуты"},
	"网站密码会话到期，要求重新认证":       {"网站密码会话到期，要求重新认证", "Website password session expired, re-authentication required", "Сеанс входа по паролю сайта истёк, требуется повторная аутентификация"},
	"网站密码登录成功(浏览器弹窗方式)":     {"网站密码登录成功(浏览器弹窗方式)", "Website password login successful (browser prompt)", "Успешный вход по паролю сайта (окно браузера)"},
	"网站密码登录成功(自定义页面方式)":     {"网站密码登录成功(自定义页面方式)", "Website password login successful (custom page)", "Успешный вход по паролю сайта (настраиваемая страница)"},

	// Ошибки сервисов统一访问认证, попадающие в Message аудита.
	"票据为空": {"票据为空", "Ticket is empty", "Билет пуст"},
	"票据无效、已过期或已被使用": {"票据无效、已过期或已被使用", "Ticket is invalid, expired, or already used", "Билет недействителен, истёк или уже использован"},
	"票据读取失败":        {"票据读取失败", "Failed to load ticket", "Ошибка чтения билета"},
	"票据与当前站点不匹配":    {"票据与当前站点不匹配", "Ticket does not match the current site", "Билет не соответствует текущему сайту"},
	"票据与当前来源不匹配":    {"票据与当前来源不匹配", "Ticket does not match the current source", "Билет не соответствует текущему источнику"},
	"票据与当前设备不匹配":    {"票据与当前设备不匹配", "Ticket does not match the current device", "Билет не соответствует текущему устройству"},
	"会话已失效":         {"会话已失效", "Session is no longer valid", "Сеанс больше не действителен"},
	"会话已过期":         {"会话已过期", "Session expired", "Сеанс истёк"},
	"用户名或密码错误":      {"用户名或密码错误", "Invalid username or password", "Неверное имя пользователя или пароль"},
	"账号已禁用":         {"账号已禁用", "Account is disabled", "Учётная запись отключена"},
	"账号已过有效期":       {"账号已过有效期", "Account has expired", "Срок действия учётной записи истёк"},
	"账号不存在":         {"账号不存在", "Account does not exist", "Учётная запись не существует"},

	// События аудита (model/security_audit_log.go AccessEventNames), которых не было в словаре.
	"SSL证书导出落盘":      {"SSL证书导出落盘", "SSL certificate export written to disk", "Экспорт SSL-сертификата записан на диск"},
	"批量任务执行":         {"批量任务执行", "Batch task executed", "Выполнено пакетное задание"},
	"运行诊断包下载":        {"运行诊断包下载", "Runtime diagnostic package download", "Загрузка диагностического пакета"},
	"日志统一导出":         {"日志统一导出", "Unified log export", "Единый экспорт журналов"},
	"配置备份导出":         {"配置备份导出", "Configuration backup export", "Экспорт резервной копии конфигурации"},
	"配置备份导入":         {"配置备份导入", "Configuration backup import", "Импорт резервной копии конфигурации"},
	"配置快照回滚":         {"配置快照回滚", "Configuration snapshot rollback", "Откат снимка конфигурации"},
	"安全运营报告":         {"安全运营报告", "Security operations report", "Отчёт по безопасности"},
	"角色权限拒绝":         {"角色权限拒绝", "Role permission denied", "Доступ по роли отклонён"},
	"静态目录变更":         {"静态目录变更", "Static directory changed", "Статический каталог изменён"},
	"静态目录巡检":         {"静态目录巡检", "Static directory inspection", "Проверка статического каталога"},
	"隧道地区策略变更":       {"隧道地区策略变更", "Tunnel region policy changed", "Изменена региональная политика туннеля"},
	"隧道 DDNS 配置操作":   {"隧道 DDNS 配置操作", "Tunnel DDNS configuration change", "Изменение конфигурации DDNS туннеля"},
	"隧道 DDNS 地址变更":   {"隧道 DDNS 地址变更", "Tunnel DDNS address change", "Изменение адреса DDNS туннеля"},
	"隧道 DDNS 解析状态变更": {"隧道 DDNS 解析状态变更", "Tunnel DDNS resolution status change", "Изменение статуса разрешения DDNS туннеля"},
}

// notifyProducerTemplate — реальные шаблоны продюсеров с динамическими
// параметрами (домены, даты, IP, Host, числа, пути), которые сохраняются
// в переведённой строке без потерь.
type notifyProducerTemplate struct {
	pattern *regexp.Regexp
	en, ru  string
}

var notifyProducerTemplates = []notifyProducerTemplate{
	// wafenginecore/sslorder.go
	{
		regexp.MustCompile(`^SSL证书申请成功 - 域名: ([^,]+), 有效期至: (.+)$`),
		"SSL certificate application succeeded - Domain: $1, Valid until: $2",
		"SSL-сертификат успешно заказан — домен: $1, действителен до: $2",
	},
	{
		regexp.MustCompile(`^SSL证书申请失败 - 域名: ([^,]+), 错误: (.+)$`),
		"SSL certificate application failed - Domain: $1, Error: $2",
		"Ошибка заявки на SSL-сертификат — домен: $1, ошибка: $2",
	},
	{
		regexp.MustCompile(`^SSL证书续期成功 - 域名: ([^,]+), 有效期至: (.+)$`),
		"SSL certificate renewal succeeded - Domain: $1, Valid until: $2",
		"SSL-сертификат успешно продлён — домен: $1, действителен до: $2",
	},
	{
		regexp.MustCompile(`^SSL证书续期失败 - 域名: ([^,]+), 错误: (.+)$`),
		"SSL certificate renewal failed - Domain: $1, Error: $2",
		"Ошибка продления SSL-сертификата — домен: $1, ошибка: $2",
	},
	{
		regexp.MustCompile(`^SSL证书导出失败 - 域名: ([^,]+), 场景: ([^,]+), 错误: (.+)$`),
		"SSL certificate export failed - Domain: $1, Scenario: $2, Error: $3",
		"Ошибка экспорта SSL-сертификата — домен: $1, сценарий: $2, ошибка: $3",
	},
	// wafenginecore/wafengine.go: ErrorMsg обратного прокси-цикла.
	{
		regexp.MustCompile(`^检测到反向代理环路，已拦截。Host:(\S*) 访客IP:(\S*) 跳数:(\d+)\(阈值:(\d+)\)，请检查该站点后端是否回指SamWaf自身$`),
		"Reverse proxy loop detected, request blocked. Host: $1 Visitor IP: $2 Hops: $3 (threshold: $4), check whether the site backend points back to SamWaf itself",
		"Обнаружен цикл обратного прокси, запрос заблокирован. Host: $1 IP посетителя: $2 Прыжков: $3 (порог: $4), проверьте, не указывает ли backend сайта обратно на SamWaf",
	},
	// waftask/task_notify.go: OperaCnt汇总通知.
	{
		regexp.MustCompile(`^今日访问量：(\d+) 今天恶意访问量:(\d+) 昨日恶意访问量:(\d+)$`),
		"Today's visits: $1 today's malicious visits: $2 yesterday's malicious visits: $3",
		"Посещений сегодня: $1 вредоносных сегодня: $2 вредоносных вчера: $3",
	},
	// waftask/task_manager_cert.go: авто-продление сертификата панели.
	{
		regexp.MustCompile(`^管理端本地证书已自动续期至 (.+?)，重启管理端后生效$`),
		"Admin local certificate auto-renewed until $1; restart the admin panel to take effect",
		"Локальный сертификат панели управления автоматически продлён до $1; перезапустите панель управления",
	},
	// wafenginecore/access_login.go: блокировки входа.
	{
		regexp.MustCompile(`^登录失败次数过多，请 (\d+) 分钟后再试$`),
		"Too many failed logins, please try again in $1 minutes",
		"Слишком много неудачных попыток входа, повторите попытку через $1 мин",
	},
	{
		regexp.MustCompile(`^该账号登录失败次数过多，请 (\d+) 分钟后再试$`),
		"Too many failed logins for this account, please try again in $1 minutes",
		"Слишком много неудачных попыток входа для этой учётной записи, повторите попытку через $1 мин",
	},
	// wafenginecore/wafworker.go: HTTP Auth.
	{
		regexp.MustCompile(`^网站密码错误，剩余尝试次数：(\d+)$`),
		"Website password incorrect, remaining attempts: $1",
		"Неверный пароль сайта, осталось попыток: $1",
	},
	// service/waf_service/waf_httpauthsession_service.go / waf_log_export_task.go.
	{
		regexp.MustCompile(`^管理端踢下线，用户 (.+)$`),
		"Admin session terminated, user $1",
		"Сеанс завершён администратором, пользователь $1",
	},
	{
		regexp.MustCompile(`^管理端按用户踢下线，共 (\d+) 条会话$`),
		"Admin terminated all sessions of user, sessions: $1",
		"Администратор завершил все сеансы пользователя, сеансов: $1",
	},
	{
		regexp.MustCompile(`^管理端清空本站点会话，共 (\d+) 条$`),
		"Admin cleared all sessions of this site, sessions: $1",
		"Администратор очистил все сеансы этого сайта, сеансов: $1",
	},
	{
		regexp.MustCompile(`^日志导出 (.+) format=(.+) rows=(\d+) bytes=(\d+)$`),
		"Log export $1 format=$2 rows=$3 bytes=$4",
		"Экспорт журналов $1 format=$2 rows=$3 bytes=$4",
	},
}

type notifyFieldPrefix struct {
	zh string
	tr notifyTriText
}

// notifyFieldPrefixes — системные префиксы с динамическим хвостом.
var notifyFieldPrefixes = []notifyFieldPrefix{
	{"密码错误超限，", notifyTriText{"密码错误超限，", "Password attempt limit exceeded,", "Превышен лимит неверных паролей,"}},
	{"检测到反向代理环路，已拦截。", notifyTriText{"检测到反向代理环路，已拦截。", "Reverse proxy loop detected, request blocked.", "Обнаружен цикл обратного прокси, запрос заблокирован."}},
	{"换票时账号已不可用：", notifyTriText{"换票时账号已不可用：", "Account is unavailable while redeeming ticket:", "Учётная запись недоступна при обмене билета:"}},
	{"二次验证通过但账号已不可用：", notifyTriText{"二次验证通过但账号已不可用：", "Second factor passed but the account is unavailable:", "Двухфакторная проверка пройдена, но учётная запись недоступна:"}},
}

// notifyRuleHeadI18n — системные заголовки перед ':' в RuleInfo, когда
// i18n.RuleLabel не распознал их сам (кастомные правила).
var notifyRuleHeadI18n = map[string]notifyTriText{
	"自定义规则":   {"自定义规则", "Custom rule", "Пользовательское правило"},
	"自定义规则放行": {"自定义规则放行", "Custom rule allow", "Разрешено пользовательским правилом"},
	"自定义规则记录": {"自定义规则记录", "Custom rule log", "Запись пользовательского правила"},
	"敏感词检测":   {"敏感词检测", "Stop-word detected", "Обнаружено стоп-слово"},
}

// localizeNotifyOperaType локализует OperaType системных уведомлений.
func localizeNotifyOperaType(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || raw == "" || !hasHanNotify(raw) {
		return raw
	}
	s := strings.TrimSpace(raw)
	if tr, ok := notifyOperaTypeI18n[s]; ok {
		return pickNotifyTri(lang, tr)
	}
	return localizeNotifyFreeText(lang, raw)
}

// localizeNotifyRuleInfo локализует RuleInfo/AttackType: системные подписи и
// i18n.RuleLabel. Финальная строка RuleLabel используется как есть, а
// пользовательский хвост правила (например, слово из кастомного правила)
// сохраняется дословно, даже если он содержит Han.
func localizeNotifyRuleInfo(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || raw == "" || !hasHanNotify(raw) {
		return raw
	}
	s := strings.TrimSpace(raw)
	for _, p := range notifyTamperRulePrefixes {
		if strings.HasPrefix(s, p.zh) {
			label := pickNotifyTri(lang, p)
			rest := strings.TrimSpace(s[len(p.zh):])
			rest = strings.TrimSpace(strings.TrimLeft(rest, ":："))
			if rest == "" {
				return label
			}
			// tail (URL/заголовок страницы) — данные пользователя, не переводим
			return label + ": " + rest
		}
	}
	out := strings.TrimSpace(i18n.RuleLabel(lang, s))
	if !hasHanNotify(out) {
		return out
	}
	if tr, ok := notifyRuleSystemI18n[out]; ok {
		return pickNotifyTri(lang, tr)
	}
	if tr, ok := notifyRuleSystemI18n[s]; ok {
		return pickNotifyTri(lang, tr)
	}
	if idx := strings.IndexAny(out, ":："); idx > 0 {
		head := strings.TrimSpace(out[:idx])
		tail := strings.TrimSpace(out[idx+1:])
		if head != "" && tail != "" {
			if !hasHanNotify(head) {
				// RuleLabel уже перевёл префикс; хвост — пользовательские данные.
				return head + ": " + tail
			}
			if headOut, ok := localizeNotifyRuleHead(lang, head); ok {
				return headOut + ": " + tail
			}
		}
	}
	// Неизвестное чистое Han-имя правила — пользовательское имя, оставляем как есть.
	return out
}

func localizeNotifyRuleHead(lang, head string) (string, bool) {
	if tr, ok := notifyRuleHeadI18n[strings.TrimSpace(head)]; ok {
		return pickNotifyTri(lang, tr), true
	}
	out := strings.TrimSpace(i18n.RuleLabel(lang, head))
	if out != "" && !hasHanNotify(out) {
		return out, true
	}
	return "", false
}

func localizeNotifyServer(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || raw == "" {
		return raw
	}
	if strings.TrimSpace(raw) == "未命名服务器" {
		return pickNotifyText(lang, "未命名服务器", "Unnamed server", "Сервер без имени")
	}
	// GWAF_CUSTOM_SERVER_NAME / имя сервера — пользовательские данные.
	return raw
}

// localizeNotifyOperaCnt локализует системное содержимое операции; неизвестное
// значение — пользовательское имя правила/операции, сохраняется дословно.
func localizeNotifyOperaCnt(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || raw == "" || !hasHanNotify(raw) {
		return raw
	}
	if out, ok := localizeNotifyKnownSystem(lang, raw); ok {
		return out
	}
	return raw
}

func localizeNotifyGeoToken(lang, tok string) string {
	tok = strings.Trim(tok, "[]（）() \t")
	if tok == "" {
		return ""
	}
	if code := i18n.CountryCodeFromName(tok); code != "" {
		if v := i18n.CountryName(lang, code); v != "" && !hasHanNotify(v) {
			return v
		}
	}
	if v := i18n.KnownRegionLabel(lang, tok); v != "" && v != tok && !hasHanNotify(v) {
		return v
	}
	if v := i18n.GeoDetailLabel(lang, tok); v != "" && !hasHanNotify(v) {
		return v
	}
	if !hasHanNotify(tok) {
		return tok
	}
	return ""
}

// localizeNotifyLocation локализует строку GeoIP вида «[中国 华东 浙江省 杭州市 电信]».
// Скобки и пробелы у токенов снимаются; неизвестные китайские токены пропускаются,
// а не сбрасывают весь результат в Unknown.
func localizeNotifyLocation(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || strings.TrimSpace(raw) == "" || !hasHanNotify(raw) {
		return raw
	}
	s := strings.TrimSpace(raw)
	tokens := strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == '，' || r == '、'
	})
	parts := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		tok = strings.Trim(tok, "[]（）() \t")
		if tok == "" {
			continue
		}
		if v := localizeNotifyGeoToken(lang, tok); v != "" {
			parts = append(parts, v)
		}
	}
	if len(parts) == 0 {
		return pickNotifyText(lang, "未知", "Unknown", "Неизвестно")
	}
	out := strings.Join(parts, " ")
	if hasHanNotify(out) {
		return pickNotifyText(lang, "未知", "Unknown", "Неизвестно")
	}
	return out
}

// localizeNotifyIPForLang локализует «1.2.3.4 ([中国 浙江省 杭州市 电信])»:
// IP до '(' сохраняется, содержимое скобок — как GeoIP-область.
func localizeNotifyIPForLang(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || raw == "" || !hasHanNotify(raw) {
		return raw
	}
	if idx := strings.IndexAny(raw, "(（"); idx >= 0 {
		head := strings.TrimSpace(raw[:idx])
		content := raw[idx+1:]
		if closeIdx := strings.IndexAny(content, ")）"); closeIdx >= 0 {
			content = content[:closeIdx]
		}
		loc := localizeNotifyLocation(lang, strings.TrimSpace(content))
		if strings.TrimSpace(loc) == "" {
			loc = pickNotifyText(lang, "未知", "Unknown", "Неизвестно")
		}
		if head == "" {
			return "(" + loc + ")"
		}
		return head + " (" + loc + ")"
	}
	return localizeNotifyLocation(lang, raw)
}

func formatIPWithLocationForLang(lang, ip, location string) string {
	ip = localizeNotifyIPForLang(lang, ip)
	loc := strings.TrimSpace(localizeNotifyLocation(lang, location))
	if loc == "" {
		return ip
	}
	return fmt.Sprintf("%s (%s)", ip, loc)
}

// localizeParensGeoTokens локализует китайские GeoIP-вставки в скобках внутри строки.
func localizeParensGeoTokens(lang, s string) string {
	open := strings.IndexAny(s, "(（")
	if open < 0 {
		return s
	}
	rest := s[open+1:]
	closeRel := strings.IndexAny(rest, ")）")
	if closeRel < 0 {
		return s
	}
	content := rest[:closeRel]
	if hasHanNotify(content) {
		loc := localizeNotifyLocation(lang, content)
		return s[:open] + "(" + loc + ")" + localizeParensGeoTokens(lang, rest[closeRel+1:])
	}
	prefixLen := open + 1 + closeRel + 1
	return s[:prefixLen] + localizeParensGeoTokens(lang, s[prefixLen:])
}

// localizeNotifyKnownSystem пробует точное совпадение, реальный шаблон
// продюсера или системный префикс; ok=false — текст не распознан.
func localizeNotifyKnownSystem(lang, raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if tr, ok := notifyFieldTextExact[s]; ok {
		return pickNotifyTri(lang, tr), true
	}
	if tr, ok := notifyFieldTextExact[raw]; ok {
		return pickNotifyTri(lang, tr), true
	}
	for _, tpl := range notifyProducerTemplates {
		if tpl.pattern.MatchString(s) {
			repl := tpl.en
			if notifyLangKey(lang) == "ru" {
				repl = tpl.ru
			}
			return tpl.pattern.ReplaceAllString(s, repl), true
		}
	}
	for _, pe := range notifyFieldPrefixes {
		if !strings.HasPrefix(s, pe.zh) {
			continue
		}
		label := pickNotifyTri(lang, pe.tr)
		rest := strings.TrimSpace(s[len(pe.zh):])
		rest = localizeParensGeoTokens(lang, rest)
		if rest == "" {
			return strings.TrimSpace(label), true
		}
		if !hasHanNotify(rest) {
			return joinNotifyLabelRest(label, rest), true
		}
		if restOut, ok := localizeNotifyKnownSystem(lang, rest); ok {
			return joinNotifyLabelRest(label, restOut), true
		}
		return joinNotifyLabelRest(label, notifyNeutralFallbackForLang(lang, rest)), true
	}
	return "", false
}

func joinNotifyLabelRest(label, rest string) string {
	label = strings.TrimSpace(label)
	rest = strings.TrimSpace(rest)
	if label == "" {
		return rest
	}
	if rest == "" {
		return label
	}
	return label + " " + rest
}

// notifyNeutralFallbackForLang — нейтральная метка события для нераспознанного
// системного Han-текста; никогда не «неудача» (событие могло быть успешным).
// Все не-Han параметры (домены, IP, пути, числа, коды) сохраняются.
func notifyNeutralFallbackForLang(lang, raw string) string {
	label := pickNotifyText(lang, "事件通知", "Notification", "Уведомление")
	tokens := notifyNonHanTokens(localizeParensGeoTokens(lang, raw))
	if len(tokens) == 0 {
		return label
	}
	return label + ": " + strings.Join(tokens, " ")
}

func notifyNonHanTokens(s string) []string {
	isSep := func(r rune) bool {
		if unicode.Is(unicode.Han, r) || unicode.IsSpace(r) {
			return true
		}
		switch r {
		case '，', '。', '：', '；', '、', '（', '）', '【', '】', '「', '」', '！', '？', '“', '”', '‘', '’':
			return true
		}
		return false
	}
	fields := strings.FieldsFunc(s, isSep)
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.Trim(f, " \t\r\n:;,.")
		if f == "" {
			continue
		}
		hasALNUM := false
		for _, r := range f {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				hasALNUM = true
				break
			}
		}
		if hasALNUM {
			out = append(out, f)
		}
	}
	return out
}

// localizeNotifyFreeText — best-effort локализация свободного системного текста
// (EventName/Message/Reason/ErrorType/ErrorMsg). Никогда не подставляет
// generic «Operation failed»; гарантирует отсутствие системного Han.
func localizeNotifyFreeText(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || raw == "" || !hasHanNotify(raw) {
		return raw
	}
	if out, ok := localizeNotifyKnownSystem(lang, raw); ok {
		return out
	}
	return notifyNeutralFallbackForLang(lang, raw)
}

// localizeNotifyVars локализует системные поля в map переменных шаблона события.
func localizeNotifyVars(vars map[string]string, lang string) {
	if vars == nil || notifyLangKey(lang) == "zh" {
		return
	}
	for k, v := range vars {
		switch k {
		case "OperaType":
			vars[k] = localizeNotifyOperaType(lang, v)
		case "RuleInfo", "AttackType":
			vars[k] = localizeNotifyRuleInfo(lang, v)
		case "Location", "LastLocation":
			vars[k] = localizeNotifyLocation(lang, v)
		case "Ip", "LastIp":
			vars[k] = localizeNotifyIPForLang(lang, v)
		case "Server", "ServerName":
			vars[k] = localizeNotifyServer(lang, v)
		case "OperaCnt":
			vars[k] = localizeNotifyOperaCnt(lang, v)
		case "EventName", "Message", "Reason", "ErrorType", "ErrorMsg":
			vars[k] = localizeNotifyFreeText(lang, v)
		}
	}
}
