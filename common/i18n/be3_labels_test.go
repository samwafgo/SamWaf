package i18n

import (
	"strings"
	"testing"
	"unicode"
)

func be3HasHan(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Han, r) })
}

func be3AssertNoHan(t *testing.T, label, s string) {
	t.Helper()
	if be3HasHan(s) {
		t.Fatalf("%s still has Han: %q", label, s)
	}
}

func TestBe3LocationLabel(t *testing.T) {
	exact := []struct {
		raw string
		en  string
		ru  string
	}{
		{"未知", "Unknown", "Неизвестно"},
		{"内网", "Local network", "Локальная сеть"},
		{"内网IP", "Local network", "Локальная сеть"},
		{"未配置", "Not configured", "Не настроено"},
		{"查询失败", "Lookup failed", "Ошибка запроса"},
		{"无效IP", "Invalid IP", "Некорректный IP"},
		{"美国", "United States", "Соединенные Штаты"},
	}
	for _, tc := range exact {
		if got := LocationLabel(langZH, tc.raw); got != tc.raw {
			t.Fatalf("zh %q = %q, want raw", tc.raw, got)
		}
		if got := LocationLabel(langEN, tc.raw); got != tc.en {
			t.Fatalf("en %q = %q, want %q", tc.raw, got, tc.en)
		}
		if got := LocationLabel(langRU, tc.raw); got != tc.ru {
			t.Fatalf("ru %q = %q, want %q", tc.raw, got, tc.ru)
		}
	}

	if got := LocationLabel(langEN, "中国 浙江省 杭州市 中国电信"); got != "China Zhejiang Hangzhou China Telecom" {
		t.Fatalf("en combined = %q", got)
	}
	ruCombined := LocationLabel(langRU, "中国 浙江省 杭州市 中国电信")
	if ruCombined == "" || !strings.Contains(ruCombined, "Китай") {
		t.Fatalf("ru combined = %q, want Китай", ruCombined)
	}
	be3AssertNoHan(t, "ru combined", ruCombined)

	for _, raw := range []string{"未知地点", "   ", ""} {
		if got := LocationLabel(langZH, raw); got != raw {
			t.Fatalf("zh %q = %q, want raw", raw, got)
		}
		for _, lang := range []string{langEN, langRU} {
			if got := LocationLabel(lang, raw); got != "" {
				t.Fatalf("%s %q = %q, want empty", lang, raw, got)
			}
		}
	}
	if got := LocationLabel(langZH, "中国 浙江省 杭州市 中国电信"); got != "中国 浙江省 杭州市 中国电信" {
		t.Fatalf("zh combined = %q, want raw", got)
	}
}

func TestBe3SimpleLabels(t *testing.T) {
	if got := TopPortLabel(langZH, "其他"); got != "其他" {
		t.Fatalf("TopPort zh = %q", got)
	}
	if got := TopPortLabel(langEN, "其他"); got != "Other" {
		t.Fatalf("TopPort en = %q", got)
	}
	if got := TopPortLabel(langRU, "其他"); got != "Прочие" {
		t.Fatalf("TopPort ru = %q", got)
	}
	if got := TopPortLabel(langEN, "SSH"); got != "SSH" {
		t.Fatalf("TopPort passthrough = %q", got)
	}

	if got := AccountRemarksLabel(langZH, "系统初始化生成"); got != "系统初始化生成" {
		t.Fatalf("AccountRemarks zh = %q", got)
	}
	if got := AccountRemarksLabel(langEN, "系统初始化生成"); got != "Generated during system initialization" {
		t.Fatalf("AccountRemarks en = %q", got)
	}
	if got := AccountRemarksLabel(langRU, "系统初始化生成"); got != "Создано при инициализации системы" {
		t.Fatalf("AccountRemarks ru = %q", got)
	}
	if got := AccountRemarksLabel(langEN, "我的备注"); got != "我的备注" {
		t.Fatalf("AccountRemarks user passthrough = %q", got)
	}

	if got := RuleVersionName(langZH, "初版"); got != "初版" {
		t.Fatalf("RuleVersion zh = %q", got)
	}
	if got := RuleVersionName(langEN, "初版"); got != "Initial version" {
		t.Fatalf("RuleVersion en = %q", got)
	}
	if got := RuleVersionName(langRU, "初版"); got != "Начальная версия" {
		t.Fatalf("RuleVersion ru = %q", got)
	}
	if got := RuleVersionName(langEN, "v2.0"); got != "v2.0" {
		t.Fatalf("RuleVersion custom = %q", got)
	}

	if got := WebVersionLabel(langZH, "本地构建"); got != "本地构建" {
		t.Fatalf("WebVersion zh = %q", got)
	}
	if got := WebVersionLabel(langEN, "本地构建"); got != "Local build" {
		t.Fatalf("WebVersion en = %q", got)
	}
	if got := WebVersionLabel(langRU, "本地构建"); got != "Локальная сборка" {
		t.Fatalf("WebVersion ru = %q", got)
	}
	if got := WebVersionLabel(langEN, "v1.2.3"); got != "v1.2.3" {
		t.Fatalf("WebVersion custom = %q", got)
	}
}

func TestBe3AntiCCRuleLabel(t *testing.T) {
	cases := []struct {
		raw string
		en  string
		ru  string
	}{
		{"动态接口频次", "Dynamic API rate", "Частота запросов к API"},
		{"全站兜底", "Site-wide fallback", "Общий резерв по сайту"},
		{
			"排除静态资源后按IP限频，超限转人机验证",
			"Rate-limit per IP after excluding static assets; switch to CAPTCHA when exceeded",
			"Ограничение частоты по IP без учёта статических ресурсов; при превышении — проверка CAPTCHA",
		},
		{
			"含静态资源的整站兜底阈值，仅封禁本站点",
			"Site-wide fallback threshold including static assets; blocks this site only",
			"Общий резервный порог по сайту с учётом статических ресурсов; блокирует только этот сайт",
		},
	}
	for _, tc := range cases {
		if got := AntiCCRuleLabel(langZH, tc.raw); got != tc.raw {
			t.Fatalf("AntiCC zh %q = %q", tc.raw, got)
		}
		if got := AntiCCRuleLabel(langEN, tc.raw); got != tc.en {
			t.Fatalf("AntiCC en %q = %q, want %q", tc.raw, got, tc.en)
		}
		if got := AntiCCRuleLabel(langRU, tc.raw); got != tc.ru {
			t.Fatalf("AntiCC ru %q = %q, want %q", tc.raw, got, tc.ru)
		}
	}
	if got := AntiCCRuleLabel(langEN, "我的自定义规则"); got != "我的自定义规则" {
		t.Fatalf("AntiCC user passthrough = %q", got)
	}
}

func TestBe3CDNProviderName(t *testing.T) {
	cases := []struct {
		raw string
		en  string
		ru  string
	}{
		{"腾讯云 EdgeOne", "Tencent Cloud EdgeOne", "Tencent Cloud EdgeOne"},
		{"阿里云 CDN/DCDN", "Alibaba Cloud CDN/DCDN", "Alibaba Cloud CDN/DCDN"},
		{"Cloudflare", "Cloudflare", "Cloudflare"},
	}
	for _, tc := range cases {
		if got := CDNProviderName(langZH, tc.raw); got != tc.raw {
			t.Fatalf("CDN zh %q = %q", tc.raw, got)
		}
		if got := CDNProviderName(langEN, tc.raw); got != tc.en {
			t.Fatalf("CDN en %q = %q, want %q", tc.raw, got, tc.en)
		}
		if got := CDNProviderName(langRU, tc.raw); got != tc.ru {
			t.Fatalf("CDN ru %q = %q, want %q", tc.raw, got, tc.ru)
		}
	}
}

func TestBe3SystemConfigOptions(t *testing.T) {
	realOptions := []string{
		`119.29.29.29|腾讯DNS,8.8.8.8|谷歌DNS`,
		`all|全部,abnormal|非正常`,
		`db|全部入库,sample|采样入库,off|仅安全事件`,
		`observe|仅记录,block|拦截`,
		`observe|观察(只记录),block|拦截,off|关闭`,
		`recommended|按官方推荐,observe|新增统一先观察,off|新增默认关闭`,
		`0|关闭,1|开启`,
		`0|不同步,1|同步`,
		`TLS 1.0|TLS 1.0,TLS 1.1|TLS 1.1,TLS 1.2|TLS 1.2,TLS 1.3|TLS 1.3`,
		`0|NewReno,1|BBR`,
		`0|关闭脱敏,1|开启脱敏`,
		`0|不要求,1|要求`,
		`0|否,1|强制`,
		`1; mode=block|设为 1; mode=block（默认）,0|设为 0（关闭浏览器XSS过滤）,off|不注入（透传源站）`,
		`0|不强制,1|强制`,
		`0|禁用,1|启用`,
		`0|关闭,1|显示`,
		`|默认,zh_CN|中文,en_US|English,ru_RU|Русский`,
		`0|拦截,1|允许`,
		`0|拦截页,1|直接断开`,
		`observe|观察模式,block|封禁模式`,
		`0|不计入,1|计入`,
		`0|不豁免,1|自动豁免`,
		`all|全端口,detected|仅SSH/RDP端口`,
		`auto|自动,ipset|集合,rule|逐条规则`,
		`0|不通知,1|通知`,
		`ip2region|ip2region,geolite2|GeoLite2`,
		`legacy|老版本,opensource|开源版,full|满载版,standard|标准版,compact|精简版`,
		`nginx|Nginx Combined,apache|Apache Combined,custom|自定义格式`,
	}

	checkValuesPreserved := func(t *testing.T, lang, raw, got string) {
		t.Helper()
		be3AssertNoHan(t, lang+" "+raw, got)
		rawItems := strings.Split(raw, ",")
		gotItems := strings.Split(got, ",")
		if len(rawItems) != len(gotItems) {
			t.Fatalf("%s %q: item count changed: %q", lang, raw, got)
		}
		for i, ri := range rawItems {
			rIdx := strings.IndexByte(ri, '|')
			gIdx := strings.IndexByte(gotItems[i], '|')
			if rIdx < 0 || gIdx < 0 || ri[:rIdx] != gotItems[i][:gIdx] {
				t.Fatalf("%s %q: value changed at item %d: raw %q got %q", lang, raw, i, ri, gotItems[i])
			}
		}
	}

	for _, raw := range realOptions {
		if got := SystemConfigOptions(langZH, raw); got != raw {
			t.Fatalf("zh option changed: %q -> %q", raw, got)
		}
		for _, lang := range []string{langEN, langRU} {
			got := SystemConfigOptions(lang, raw)
			checkValuesPreserved(t, lang, raw, got)
		}
	}

	exact := []struct {
		raw string
		en  string
		ru  string
	}{
		{
			`119.29.29.29|腾讯DNS,8.8.8.8|谷歌DNS`,
			`119.29.29.29|Tencent DNS,8.8.8.8|Google DNS`,
			`119.29.29.29|DNS Tencent,8.8.8.8|DNS Google`,
		},
		{
			`0|关闭,1|开启`,
			`0|Off,1|On`,
			`0|Отключено,1|Включено`,
		},
		{
			`|默认,zh_CN|中文,en_US|English,ru_RU|Русский`,
			`|Default,zh_CN|Chinese,en_US|English,ru_RU|Русский`,
			`|По умолчанию,zh_CN|Китайский,en_US|English,ru_RU|Русский`,
		},
		{
			`1; mode=block|设为 1; mode=block（默认）,0|设为 0（关闭浏览器XSS过滤）,off|不注入（透传源站）`,
			`1; mode=block|Set to 1; mode=block (default),0|Set to 0 (disables browser XSS filtering),off|Do not inject (pass through to origin)`,
			`1; mode=block|Установить 1; mode=block (по умолчанию),0|Установить 0 (отключает XSS-фильтр браузера),off|Не внедрять (пропускать к источнику)`,
		},
	}
	for _, tc := range exact {
		if got := SystemConfigOptions(langEN, tc.raw); got != tc.en {
			t.Fatalf("en option %q = %q, want %q", tc.raw, got, tc.en)
		}
		if got := SystemConfigOptions(langRU, tc.raw); got != tc.ru {
			t.Fatalf("ru option %q = %q, want %q", tc.raw, got, tc.ru)
		}
	}

	// латинские варианты без китайских меток не меняются
	for _, raw := range []string{`0|NewReno,1|BBR`, `ip2region|ip2region,geolite2|GeoLite2`} {
		for _, lang := range []string{langEN, langRU} {
			if got := SystemConfigOptions(lang, raw); got != raw {
				t.Fatalf("%s latin option changed: %q -> %q", lang, raw, got)
			}
		}
	}
}

func TestBe3GlobalHostLabel(t *testing.T) {
	cases := []struct {
		raw string
		en  string
		ru  string
	}{
		{"全局网站", "All sites (global)", "Все сайты (глобально)"},
		{"全局网站:0", "All sites (global)", "Все сайты (глобально)"},
		{"全局网站:0(SSL,备注)", "All sites (global)(SSL,备注)", "Все сайты (глобально)(SSL,备注)"},
		{"全局网站(SSL)", "All sites (global)(SSL)", "Все сайты (глобально)(SSL)"},
		{"我的网站", "我的网站", "我的网站"},
	}
	for _, tc := range cases {
		if got := GlobalHostLabel(langZH, tc.raw); got != tc.raw {
			t.Fatalf("GlobalHost zh %q = %q", tc.raw, got)
		}
		if got := GlobalHostLabel(langEN, tc.raw); got != tc.en {
			t.Fatalf("GlobalHost en %q = %q, want %q", tc.raw, got, tc.en)
		}
		if got := GlobalHostLabel(langRU, tc.raw); got != tc.ru {
			t.Fatalf("GlobalHost ru %q = %q, want %q", tc.raw, got, tc.ru)
		}
	}
}

func TestBe3ThreatExcludeReasonLabel(t *testing.T) {
	cases := []struct {
		raw string
		en  string
		ru  string
	}{
		{"环回地址", "Loopback address", "Адрес loopback"},
		{"本机网卡IP", "Local network interface IP", "IP сетевого интерфейса машины"},
		{"内网段自动豁免", "Private network range auto-exempt", "Автоматическое исключение частных сетей"},
		{"用户配置白名单", "User-configured whitelist", "Белый список из настроек"},
		{"管理端IP白名单", "Admin-side IP whitelist", "Белый список IP админ-панели"},
		{"当前活跃的管理会话IP", "IP of the current active admin session", "IP текущей активной сессии администратора"},
		{"主流搜索引擎官方IP段", "Official IP ranges of major search engines", "Официальные IP-диапазоны крупных поисковых систем"},
		{"手动备注", "手动备注", "手动备注"},
	}
	for _, tc := range cases {
		if got := ThreatExcludeReasonLabel(langZH, tc.raw); got != tc.raw {
			t.Fatalf("ThreatReason zh %q = %q", tc.raw, got)
		}
		if got := ThreatExcludeReasonLabel(langEN, tc.raw); got != tc.en {
			t.Fatalf("ThreatReason en %q = %q, want %q", tc.raw, got, tc.en)
		}
		if got := ThreatExcludeReasonLabel(langRU, tc.raw); got != tc.ru {
			t.Fatalf("ThreatReason ru %q = %q, want %q", tc.raw, got, tc.ru)
		}
	}
}

func TestBe3LocalCertProblemLabel(t *testing.T) {
	cases := []struct {
		raw string
		en  string
		ru  string
	}{
		{
			"读取证书文件失败(domain.crt): open /etc/ssl/domain.crt: no such file or directory",
			"Failed to read certificate file (domain.crt): open /etc/ssl/domain.crt: no such file or directory",
			"Не удалось прочитать файл сертификата (domain.crt): open /etc/ssl/domain.crt: no such file or directory",
		},
		{
			"读取私钥文件失败(domain.key): permission denied",
			"Failed to read private key file (domain.key): permission denied",
			"Не удалось прочитать файл закрытого ключа (domain.key): permission denied",
		},
		{
			"证书与私钥不可用: tls: private key does not match public key",
			"Certificate and private key are unusable: tls: private key does not match public key",
			"Сертификат и закрытый ключ непригодны: tls: private key does not match public key",
		},
		{
			"证书解析失败: x509: malformed certificate",
			"Failed to parse certificate: x509: malformed certificate",
			"Не удалось разобрать сертификат: x509: malformed certificate",
		},
		{
			"证书尚未生效（生效时间 2026-12-30 10:00:00），请检查服务器时间",
			"Certificate is not yet valid (valid from 2026-12-30 10:00:00); check the server time",
			"Сертификат ещё не действует (действует с 2026-12-30 10:00:00); проверьте системное время сервера",
		},
		{
			"证书已于 2026-12-01 00:00:00 过期",
			"Certificate expired on 2026-12-01 00:00:00",
			"Срок действия сертификата истёк 2026-12-01 00:00:00",
		},
		{"未知系统错误", "未知系统错误", "未知系统错误"},
	}
	for _, tc := range cases {
		if got := LocalCertProblemLabel(langZH, tc.raw); got != tc.raw {
			t.Fatalf("LocalCert zh %q = %q", tc.raw, got)
		}
		if got := LocalCertProblemLabel(langEN, tc.raw); got != tc.en {
			t.Fatalf("LocalCert en %q = %q, want %q", tc.raw, got, tc.en)
		}
		if got := LocalCertProblemLabel(langRU, tc.raw); got != tc.ru {
			t.Fatalf("LocalCert ru %q = %q, want %q", tc.raw, got, tc.ru)
		}
	}
}

func TestBe3TemplateVarLabels(t *testing.T) {
	descs := []struct {
		raw string
		en  string
		ru  string
	}{
		{"客户端IP", "Client IP", "IP клиента"},
		{"客户端端口", "Client port", "Порт клиента"},
		{"请求主机名", "Request host name", "Имя хоста запроса"},
		{"请求URL", "Request URL", "URL запроса"},
		{"URL查询参数", "URL query parameters", "Параметры строки запроса URL"},
		{"请求方法", "Request method", "Метод запроса"},
		{"协议", "Protocol", "Протокол"},
		{"Referer头", "Referer header", "Заголовок Referer"},
		{"User-Agent", "User-Agent", "User-Agent"},
		{"HTTP状态码", "HTTP status code", "Код состояния HTTP"},
		{"响应大小", "Response size", "Размер ответа"},
		{"请求时间", "Request time", "Время запроса"},
		{"耗时(ms)", "Duration (ms)", "Длительность (мс)"},
		{"国家", "Country", "Страна"},
		{"省份", "Province", "Провинция"},
		{"城市", "City", "Город"},
		{"防御动作", "Protection action", "Действие защиты"},
		{"触发规则", "Triggered rule", "Сработавшее правило"},
		{"风险等级", "Risk level", "Уровень риска"},
		{"Cookies", "Cookies", "Cookies"},
		{"请求ID", "Request ID", "ID запроса"},
		{"是否机器人", "Whether a bot", "Является ли ботом"},
		{"访客标识", "Visitor identifier", "Идентификатор посетителя"},
	}
	if len(descs) != 23 {
		t.Fatalf("want 23 template var descs, got %d", len(descs))
	}
	for _, tc := range descs {
		if got := TemplateVarDescLabel(langZH, tc.raw); got != tc.raw {
			t.Fatalf("TemplateDesc zh %q = %q", tc.raw, got)
		}
		if got := TemplateVarDescLabel(langEN, tc.raw); got != tc.en {
			t.Fatalf("TemplateDesc en %q = %q, want %q", tc.raw, got, tc.en)
		}
		if got := TemplateVarDescLabel(langRU, tc.raw); got != tc.ru {
			t.Fatalf("TemplateDesc ru %q = %q, want %q", tc.raw, got, tc.ru)
		}
		be3AssertNoHan(t, "TemplateDesc en", TemplateVarDescLabel(langEN, tc.raw))
		be3AssertNoHan(t, "TemplateDesc ru", TemplateVarDescLabel(langRU, tc.raw))
	}

	chineseExamples := []struct {
		raw string
		en  string
		ru  string
	}{
		{"中国", "China", "Китай"},
		{"广东省", "Guangdong Province", "Провинция Гуандун"},
		{"深圳市", "Shenzhen", "Шэньчжэнь"},
		{"放行", "Allow", "Пропускать"},
		{"SQL注入检测", "SQL injection detection", "Обнаружение SQL-инъекций"},
	}
	for _, tc := range chineseExamples {
		if got := TemplateVarExampleLabel(langZH, tc.raw); got != tc.raw {
			t.Fatalf("Example zh %q = %q", tc.raw, got)
		}
		if got := TemplateVarExampleLabel(langEN, tc.raw); got != tc.en {
			t.Fatalf("Example en %q = %q, want %q", tc.raw, got, tc.en)
		}
		if got := TemplateVarExampleLabel(langRU, tc.raw); got != tc.ru {
			t.Fatalf("Example ru %q = %q, want %q", tc.raw, got, tc.ru)
		}
	}

	nonHanExamples := []string{
		"192.168.1.100", "52341", "www.example.com", "/api/user?id=1", "id=1&name=test",
		"GET", "https", "https://example.com/", "Mozilla/5.0...", "200", "2048",
		"2026-02-09 10:00:00", "125", "0", "session=abc123", "a1b2c3d4-...", "Googlebot",
	}
	if len(nonHanExamples) != 17 {
		t.Fatalf("want 17 non-Han examples, got %d", len(nonHanExamples))
	}
	for _, raw := range nonHanExamples {
		for _, lang := range []string{langZH, langEN, langRU} {
			if got := TemplateVarExampleLabel(lang, raw); got != raw {
				t.Fatalf("Example %s %q changed to %q", lang, raw, got)
			}
		}
	}
}

func TestBe3FirewallReasons(t *testing.T) {
	if got := FirewallNoCapabilityReason(langZH, "iptables unavailable"); got != "当前环境无系统防火墙能力(iptables unavailable)，回退WAF应用层封禁" {
		t.Fatalf("FirewallNoCap zh = %q", got)
	}
	if got := FirewallNoCapabilityReason(langEN, "iptables unavailable"); got != "No system firewall capability in the current environment (iptables unavailable); falling back to WAF application-level blocking" {
		t.Fatalf("FirewallNoCap en = %q", got)
	}
	if got := FirewallNoCapabilityReason(langRU, "iptables недоступен"); got != "Системный брандмауэр недоступен в текущем окружении (iptables недоступен); используется блокировка WAF на уровне приложения" {
		t.Fatalf("FirewallNoCap ru = %q", got)
	}

	cases := []struct {
		raw string
		en  string
		ru  string
	}{
		{
			"该站点为代理模式，系统防火墙只能看到上游代理IP，封真实客户端无效，建议在WAF应用层封禁",
			"This site is in proxy mode; the system firewall only sees the upstream proxy IP, so blocking the real client is ineffective — ban at the WAF application layer instead",
			"Сайт работает в режиме прокси: системный брандмауэр видит только IP вышестоящего прокси, блокировка реального клиента на нём неэффективна — блокируйте на уровне приложения WAF",
		},
		{
			"该站点直连客户端，系统防火墙内核层DROP性能更优",
			"This site connects directly to clients; kernel-level DROP in the system firewall has better performance",
			"Сайт подключён к клиентам напрямую; DROP на уровне ядра системного брандмауэра работает быстрее",
		},
		{"自定义原因", "自定义原因", "自定义原因"},
	}
	for _, tc := range cases {
		if got := FirewallRecommendReasonLabel(langZH, tc.raw); got != tc.raw {
			t.Fatalf("FirewallReason zh %q = %q", tc.raw, got)
		}
		if got := FirewallRecommendReasonLabel(langEN, tc.raw); got != tc.en {
			t.Fatalf("FirewallReason en %q = %q, want %q", tc.raw, got, tc.en)
		}
		if got := FirewallRecommendReasonLabel(langRU, tc.raw); got != tc.ru {
			t.Fatalf("FirewallReason ru %q = %q, want %q", tc.raw, got, tc.ru)
		}
	}
}

func TestBe3Messages(t *testing.T) {
	cases := []struct {
		fn  func(string) string
		raw string
		en  string
		ru  string
	}{
		{
			AppManageDisabledMessage,
			"应用管理功能未开启，请在 conf/config.yml 中设置 application_manage: true 后重启",
			"Application management is not enabled. Set application_manage: true in conf/config.yml and restart.",
			"Управление приложениями не включено. Установите application_manage: true в conf/config.yml и перезапустите сервис.",
		},
		{
			AppOperationPasswordMessage,
			"应用操作密码错误或未设置",
			"Application operation password is incorrect or not set",
			"Пароль операции с приложением неверен или не задан",
		},
	}
	for _, tc := range cases {
		if got := tc.fn(langZH); got != tc.raw {
			t.Fatalf("Message zh %q = %q", tc.raw, got)
		}
		en := tc.fn(langEN)
		if en != tc.en || en == "" {
			t.Fatalf("Message en %q = %q, want %q", tc.raw, en, tc.en)
		}
		be3AssertNoHan(t, "Message en", en)
		ru := tc.fn(langRU)
		if ru != tc.ru || ru == "" {
			t.Fatalf("Message ru %q = %q, want %q", tc.raw, ru, tc.ru)
		}
		be3AssertNoHan(t, "Message ru", ru)
	}
}
