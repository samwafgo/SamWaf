package i18n

import "strings"

type be3Translation struct {
	En string
	Ru string
}

func be3Pick(lang string, tr be3Translation) string {
	if lang == langRU {
		if tr.Ru != "" {
			return tr.Ru
		}
		return tr.En
	}
	return tr.En
}

func be3Simple(lang, raw string, table map[string]be3Translation) string {
	lang = NormalizeLang(lang)
	if lang == langZH || raw == "" {
		return raw
	}
	tr, ok := table[raw]
	if !ok {
		return raw
	}
	if out := be3Pick(lang, tr); out != "" {
		return out
	}
	return raw
}

// LocationLabel локализует строку местоположения из utils.FormatIPLocation
// (токены через пробел и отдельные системные метки-плейсхолдеры).
func LocationLabel(lang, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	parts := strings.Fields(raw)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := GeoDetailLabel(lang, p)
		if t == "" || t == p {
			t = KnownRegionLabel(lang, p)
		}
		if t == "" || hasHanLabel(t) {
			if code := CountryCodeFromName(p); code != "" {
				if c := CountryName(lang, code); c != "" {
					t = c
				}
			}
		}
		if t == "" || hasHanLabel(t) {
			continue
		}
		out = append(out, t)
	}
	return strings.Join(out, " ")
}

// HostConnUnavailableLabel локализует причину недоступности панели удалённых
// подключений (service/waf_service/waf_host_conn_service.go:60,67,130,134).
func HostConnUnavailableLabel(lang, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH || raw == "" {
		return raw
	}
	switch raw {
	case "远程连接看板已在系统配置中关闭":
		if lang == langRU {
			return "Панель удалённых подключений отключена в системных настройках"
		}
		return "Remote connections dashboard is disabled in system configuration"
	}
	const collectFailPrefix = "采集连接表失败："
	if strings.HasPrefix(raw, collectFailPrefix) {
		tail := raw[len(collectFailPrefix):]
		if lang == langRU {
			return "Не удалось собрать таблицу подключений: " + tail
		}
		return "Failed to collect connection table: " + tail
	}
	return raw
}

var be3TopPortLabels = map[string]be3Translation{
	"其他": {En: "Other", Ru: "Прочие"},
}

func TopPortLabel(lang, raw string) string {
	return be3Simple(lang, raw, be3TopPortLabels)
}

var be3AccountRemarksLabels = map[string]be3Translation{
	"系统初始化生成": {En: "Generated during system initialization", Ru: "Создано при инициализации системы"},
}

func AccountRemarksLabel(lang, raw string) string {
	return be3Simple(lang, raw, be3AccountRemarksLabels)
}

var be3AntiCCRuleLabels = map[string]be3Translation{
	"动态接口频次": {
		En: "Dynamic API rate",
		Ru: "Частота запросов к API",
	},
	"全站兜底": {
		En: "Site-wide fallback",
		Ru: "Общий резерв по сайту",
	},
	"排除静态资源后按IP限频，超限转人机验证": {
		En: "Rate-limit per IP after excluding static assets; switch to CAPTCHA when exceeded",
		Ru: "Ограничение частоты по IP без учёта статических ресурсов; при превышении — проверка CAPTCHA",
	},
	"含静态资源的整站兜底阈值，仅封禁本站点": {
		En: "Site-wide fallback threshold including static assets; blocks this site only",
		Ru: "Общий резервный порог по сайту с учётом статических ресурсов; блокирует только этот сайт",
	},
}

func AntiCCRuleLabel(lang, raw string) string {
	return be3Simple(lang, raw, be3AntiCCRuleLabels)
}

var be3CDNProviderNames = map[string]be3Translation{
	"腾讯云 EdgeOne":  {En: "Tencent Cloud EdgeOne", Ru: "Tencent Cloud EdgeOne"},
	"阿里云 CDN/DCDN": {En: "Alibaba Cloud CDN/DCDN", Ru: "Alibaba Cloud CDN/DCDN"},
}

func CDNProviderName(lang, raw string) string {
	return be3Simple(lang, raw, be3CDNProviderNames)
}

var be3SystemConfigOptionLabels = map[string]be3Translation{
	"不同步":                  {En: "Do not sync", Ru: "Не синхронизировать"},
	"不强制":                  {En: "Do not force", Ru: "Не принуждать"},
	"不注入（透传源站）":            {En: "Do not inject (pass through to origin)", Ru: "Не внедрять (пропускать к источнику)"},
	"不要求":                  {En: "Not required", Ru: "Не требуется"},
	"不计入":                  {En: "Not counted", Ru: "Не учитывать"},
	"不豁免":                  {En: "No exemption", Ru: "Без исключений"},
	"不通知":                  {En: "Do not notify", Ru: "Не уведомлять"},
	"中文":                   {En: "Chinese", Ru: "Китайский"},
	"仅SSH/RDP端口":           {En: "SSH/RDP ports only", Ru: "Только порты SSH/RDP"},
	"仅安全事件":                {En: "Security events only", Ru: "Только события безопасности"},
	"仅记录":                  {En: "Log only", Ru: "Только запись"},
	"允许":                   {En: "Allow", Ru: "Разрешить"},
	"全端口":                  {En: "All ports", Ru: "Все порты"},
	"全部":                   {En: "All", Ru: "Все"},
	"全部入库":                 {En: "Store all", Ru: "Хранить все"},
	"关闭":                   {En: "Off", Ru: "Отключено"},
	"关闭脱敏":                 {En: "Masking off", Ru: "Маскирование отключено"},
	"同步":                   {En: "Sync", Ru: "Синхронизировать"},
	"否":                    {En: "No", Ru: "Нет"},
	"启用":                   {En: "Enable", Ru: "Включить"},
	"封禁模式":                 {En: "Block mode", Ru: "Режим блокировки"},
	"开启":                   {En: "On", Ru: "Включено"},
	"开启脱敏":                 {En: "Masking on", Ru: "Маскирование включено"},
	"开源版":                  {En: "Open-source edition", Ru: "Версия с открытым кодом"},
	"强制":                   {En: "Enforce", Ru: "Принудительно"},
	"拦截":                   {En: "Block", Ru: "Блокировать"},
	"拦截页":                  {En: "Blocking page", Ru: "Страница блокировки"},
	"按官方推荐":                {En: "Follow official recommendation", Ru: "По официальной рекомендации"},
	"新增统一先观察":              {En: "New rules start in observe mode", Ru: "Новые правила сначала в режиме наблюдения"},
	"新增默认关闭":               {En: "New rules disabled by default", Ru: "Новые правила отключены по умолчанию"},
	"显示":                   {En: "Show", Ru: "Показывать"},
	"标准版":                  {En: "Standard edition", Ru: "Стандартная версия"},
	"满载版":                  {En: "Full edition", Ru: "Полная версия"},
	"直接断开":                 {En: "Drop connection directly", Ru: "Сразу разорвать соединение"},
	"禁用":                   {En: "Disable", Ru: "Отключить"},
	"精简版":                  {En: "Compact edition", Ru: "Компактная версия"},
	"老版本":                  {En: "Legacy version", Ru: "Старая версия"},
	"腾讯DNS":                {En: "Tencent DNS", Ru: "DNS Tencent"},
	"自动":                   {En: "Auto", Ru: "Авто"},
	"自动豁免":                 {En: "Auto-exempt", Ru: "Автоматическое исключение"},
	"自定义格式":                {En: "Custom format", Ru: "Пользовательский формат"},
	"要求":                   {En: "Required", Ru: "Требуется"},
	"观察(只记录)":              {En: "Observe (log only)", Ru: "Наблюдение (только запись)"},
	"观察模式":                 {En: "Observe mode", Ru: "Режим наблюдения"},
	"计入":                   {En: "Counted", Ru: "Учитывать"},
	"设为 0（关闭浏览器XSS过滤）":     {En: "Set to 0 (disables browser XSS filtering)", Ru: "Установить 0 (отключает XSS-фильтр браузера)"},
	"设为 1; mode=block（默认）": {En: "Set to 1; mode=block (default)", Ru: "Установить 1; mode=block (по умолчанию)"},
	"谷歌DNS":                {En: "Google DNS", Ru: "DNS Google"},
	"逐条规则":                 {En: "Per-rule entries", Ru: "Отдельными правилами"},
	"通知":                   {En: "Notify", Ru: "Уведомлять"},
	"采样入库":                 {En: "Sampled storage", Ru: "Выборочное хранение"},
	"集合":                   {En: "Set (ipset)", Ru: "Набор (ipset)"},
	"非正常":                  {En: "Abnormal", Ru: "Аномальные"},
	"默认":                   {En: "Default", Ru: "По умолчанию"},
}

// SystemConfigOptions переводит только label после "|" в строке вида
// "value|label,value2|label2"; значения и запятые сохраняются байт-в-байт.
func SystemConfigOptions(lang, options string) string {
	lang = NormalizeLang(lang)
	if lang == langZH || options == "" || !hasHanLabel(options) {
		return options
	}
	items := strings.Split(options, ",")
	changed := false
	for i, item := range items {
		idx := strings.IndexByte(item, '|')
		if idx < 0 {
			continue
		}
		label := item[idx+1:]
		tr, ok := be3SystemConfigOptionLabels[label]
		if !ok {
			continue
		}
		if out := be3Pick(lang, tr); out != "" && out != label {
			items[i] = item[:idx+1] + out
			changed = true
		}
	}
	if !changed {
		return options
	}
	return strings.Join(items, ",")
}

var be3RuleVersionNames = map[string]be3Translation{
	"初版": {En: "Initial version", Ru: "Начальная версия"},
}

func RuleVersionName(lang, raw string) string {
	return be3Simple(lang, raw, be3RuleVersionNames)
}

// GlobalHostLabel локализует системное имя全局网站 "全局网站", "全局网站:0",
// "全局网站:0(SSL,备注)" и "全局网站(SSL)", сохраняя хвост в скобках.
func GlobalHostLabel(lang, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH || raw == "" {
		return raw
	}
	label := "All sites (global)"
	if lang == langRU {
		label = "Все сайты (глобально)"
	}
	switch {
	case raw == "全局网站":
		return label
	case strings.HasPrefix(raw, "全局网站:0"):
		return label + raw[len("全局网站:0"):]
	case strings.HasPrefix(raw, "全局网站("), strings.HasPrefix(raw, "全局网站（"):
		return label + raw[len("全局网站"):]
	default:
		return raw
	}
}

var be3WebVersionLabels = map[string]be3Translation{
	"本地构建": {En: "Local build", Ru: "Локальная сборка"},
}

func WebVersionLabel(lang, raw string) string {
	return be3Simple(lang, raw, be3WebVersionLabels)
}

var be3ThreatExcludeReasonLabels = map[string]be3Translation{
	"环回地址":        {En: "Loopback address", Ru: "Адрес loopback"},
	"本机网卡IP":      {En: "Local network interface IP", Ru: "IP сетевого интерфейса машины"},
	"内网段自动豁免":     {En: "Private network range auto-exempt", Ru: "Автоматическое исключение частных сетей"},
	"用户配置白名单":     {En: "User-configured whitelist", Ru: "Белый список из настроек"},
	"管理端IP白名单":    {En: "Admin-side IP whitelist", Ru: "Белый список IP админ-панели"},
	"当前活跃的管理会话IP": {En: "IP of the current active admin session", Ru: "IP текущей активной сессии администратора"},
	"主流搜索引擎官方IP段": {En: "Official IP ranges of major search engines", Ru: "Официальные IP-диапазоны крупных поисковых систем"},
}

func ThreatExcludeReasonLabel(lang, raw string) string {
	return be3Simple(lang, raw, be3ThreatExcludeReasonLabels)
}

// LocalCertProblemLabel переводит системный префикс ошибок CheckServerCert,
// сохраняя имя файла, OS-ошибку и дату как есть.
func LocalCertProblemLabel(lang, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH || raw == "" {
		return raw
	}
	ru := lang == langRU
	if rest, ok := strings.CutPrefix(raw, "读取证书文件失败("); ok {
		if idx := strings.Index(rest, "): "); idx >= 0 {
			name, detail := rest[:idx], rest[idx+3:]
			if ru {
				return "Не удалось прочитать файл сертификата (" + name + "): " + detail
			}
			return "Failed to read certificate file (" + name + "): " + detail
		}
	}
	if rest, ok := strings.CutPrefix(raw, "读取私钥文件失败("); ok {
		if idx := strings.Index(rest, "): "); idx >= 0 {
			name, detail := rest[:idx], rest[idx+3:]
			if ru {
				return "Не удалось прочитать файл закрытого ключа (" + name + "): " + detail
			}
			return "Failed to read private key file (" + name + "): " + detail
		}
	}
	if detail, ok := strings.CutPrefix(raw, "证书与私钥不可用: "); ok {
		if ru {
			return "Сертификат и закрытый ключ непригодны: " + detail
		}
		return "Certificate and private key are unusable: " + detail
	}
	if detail, ok := strings.CutPrefix(raw, "证书解析失败: "); ok {
		if ru {
			return "Не удалось разобрать сертификат: " + detail
		}
		return "Failed to parse certificate: " + detail
	}
	const notYetPrefix = "证书尚未生效（生效时间 "
	const notYetSuffix = "），请检查服务器时间"
	if strings.HasPrefix(raw, notYetPrefix) && strings.HasSuffix(raw, notYetSuffix) {
		when := strings.TrimSuffix(strings.TrimPrefix(raw, notYetPrefix), notYetSuffix)
		if ru {
			return "Сертификат ещё не действует (действует с " + when + "); проверьте системное время сервера"
		}
		return "Certificate is not yet valid (valid from " + when + "); check the server time"
	}
	if strings.HasPrefix(raw, "证书已于 ") && strings.HasSuffix(raw, " 过期") {
		when := strings.TrimSuffix(strings.TrimPrefix(raw, "证书已于 "), " 过期")
		if ru {
			return "Срок действия сертификата истёк " + when
		}
		return "Certificate expired on " + when
	}
	return raw
}

var be3TemplateVarDescs = map[string]be3Translation{
	"客户端IP":      {En: "Client IP", Ru: "IP клиента"},
	"客户端端口":      {En: "Client port", Ru: "Порт клиента"},
	"请求主机名":      {En: "Request host name", Ru: "Имя хоста запроса"},
	"请求URL":      {En: "Request URL", Ru: "URL запроса"},
	"URL查询参数":    {En: "URL query parameters", Ru: "Параметры строки запроса URL"},
	"请求方法":       {En: "Request method", Ru: "Метод запроса"},
	"协议":         {En: "Protocol", Ru: "Протокол"},
	"Referer头":   {En: "Referer header", Ru: "Заголовок Referer"},
	"User-Agent": {En: "User-Agent", Ru: "User-Agent"},
	"HTTP状态码":    {En: "HTTP status code", Ru: "Код состояния HTTP"},
	"响应大小":       {En: "Response size", Ru: "Размер ответа"},
	"请求时间":       {En: "Request time", Ru: "Время запроса"},
	"耗时(ms)":     {En: "Duration (ms)", Ru: "Длительность (мс)"},
	"国家":         {En: "Country", Ru: "Страна"},
	"省份":         {En: "Province", Ru: "Провинция"},
	"城市":         {En: "City", Ru: "Город"},
	"防御动作":       {En: "Protection action", Ru: "Действие защиты"},
	"触发规则":       {En: "Triggered rule", Ru: "Сработавшее правило"},
	"风险等级":       {En: "Risk level", Ru: "Уровень риска"},
	"Cookies":    {En: "Cookies", Ru: "Cookies"},
	"请求ID":       {En: "Request ID", Ru: "ID запроса"},
	"是否机器人":      {En: "Whether a bot", Ru: "Является ли ботом"},
	"访客标识":       {En: "Visitor identifier", Ru: "Идентификатор посетителя"},
}

func TemplateVarDescLabel(lang, raw string) string {
	return be3Simple(lang, raw, be3TemplateVarDescs)
}

var be3TemplateVarExamples = map[string]be3Translation{
	"中国":      {En: "China", Ru: "Китай"},
	"广东省":     {En: "Guangdong Province", Ru: "Провинция Гуандун"},
	"深圳市":     {En: "Shenzhen", Ru: "Шэньчжэнь"},
	"放行":      {En: "Allow", Ru: "Пропускать"},
	"SQL注入检测": {En: "SQL injection detection", Ru: "Обнаружение SQL-инъекций"},
}

func TemplateVarExampleLabel(lang, raw string) string {
	return be3Simple(lang, raw, be3TemplateVarExamples)
}

// FirewallNoCapabilityReason оборачивает уже локализованную причину недоступности
// системного брандмауэра в стандартное сообщение о переходе на WAF-блокировку.
func FirewallNoCapabilityReason(lang, inner string) string {
	switch NormalizeLang(lang) {
	case langEN:
		return "No system firewall capability in the current environment (" + inner + "); falling back to WAF application-level blocking"
	case langRU:
		return "Системный брандмауэр недоступен в текущем окружении (" + inner + "); используется блокировка WAF на уровне приложения"
	default:
		return "当前环境无系统防火墙能力(" + inner + ")，回退WAF应用层封禁"
	}
}

var be3FirewallRecommendReasons = map[string]be3Translation{
	"该站点为代理模式，系统防火墙只能看到上游代理IP，封真实客户端无效，建议在WAF应用层封禁": {
		En: "This site is in proxy mode; the system firewall only sees the upstream proxy IP, so blocking the real client is ineffective — ban at the WAF application layer instead",
		Ru: "Сайт работает в режиме прокси: системный брандмауэр видит только IP вышестоящего прокси, блокировка реального клиента на нём неэффективна — блокируйте на уровне приложения WAF",
	},
	"该站点直连客户端，系统防火墙内核层DROP性能更优": {
		En: "This site connects directly to clients; kernel-level DROP in the system firewall has better performance",
		Ru: "Сайт подключён к клиентам напрямую; DROP на уровне ядра системного брандмауэра работает быстрее",
	},
}

func FirewallRecommendReasonLabel(lang, raw string) string {
	return be3Simple(lang, raw, be3FirewallRecommendReasons)
}
