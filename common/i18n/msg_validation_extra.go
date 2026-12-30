package i18n

// Дополнительный каталог сообщений валидации: ошибки из utils/backend_addr.go,
// api/waf_host.go, waf_host_request_host.go, model/hosts.go (SNI/gRPC) и
// waftask (retention), которые создаются через errors.New/fmt.Errorf и
// попадают в API через response.FailWithMessage(err.Error(), c).
var validationExtraMessages = map[string]msgTranslation{
	// utils/backend_addr.go — NormalizeRemoteIP
	"后端IP不能为空，请填写纯 IP（IPv4/IPv6）或域名，例如 127.0.0.1 或 240e::1": {
		En: "Backend IP cannot be empty. Enter a plain IPv4/IPv6 address or domain, e.g. 127.0.0.1 or 240e::1",
		Ru: "IP бэкенда не может быть пустым. Укажите чистый IPv4/IPv6 или домен, например 127.0.0.1 или 240e::1",
	},
	"后端IP不能包含协议头（如 http:// 或 https://），请仅填写纯 IP（IPv4/IPv6）或域名，例如 127.0.0.1 或 240e::1": {
		En: "Backend IP must not include a scheme such as http:// or https://. Enter only a plain IPv4/IPv6 address or domain, e.g. 127.0.0.1 or 240e::1",
		Ru: "IP бэкенда не должен содержать схему http:// или https://. Укажите только чистый IPv4/IPv6 или домен, например 127.0.0.1 или 240e::1",
	},
	"后端IP不能包含空格、路径或查询参数，请仅填写纯 IP 或域名": {
		En: "Backend IP must not contain spaces, paths or query parameters. Enter only a plain IP or domain",
		Ru: "IP бэкенда не должен содержать пробелы, путь или параметры запроса. Укажите только чистый IP или домен",
	},
	"后端IP格式不正确：方括号未闭合，请填写纯 IPv6 地址（如 240e::1）": {
		En: "Invalid backend IP: unclosed bracket. Enter a plain IPv6 address (e.g. 240e::1)",
		Ru: "Неверный IP бэкенда: квадратная скобка не закрыта. Укажите чистый IPv6-адрес (например, 240e::1)",
	},
	"后端IP不能包含端口号，请将端口填写到「后端端口」中，后端IP仅填纯 IPv6（如 240e::1）": {
		En: "Backend IP must not contain a port. Set the port in Backend Port; Backend IP takes only a plain IPv6 address (e.g. 240e::1)",
		Ru: "IP бэкенда не должен содержать порт. Укажите порт в поле «Порт бэкенда»; в IP бэкенда указывается только чистый IPv6 (например, 240e::1)",
	},
	"后端IP格式不正确，请填写纯 IPv4、纯 IPv6（如 240e::1）或域名": {
		En: "Invalid backend IP. Enter a plain IPv4, plain IPv6 (e.g. 240e::1) or domain",
		Ru: "Неверный IP бэкенда. Укажите чистый IPv4, чистый IPv6 (например, 240e::1) или домен",
	},
	"后端IP格式不正确：方括号内不是有效的 IPv6 地址": {
		En: "Invalid backend IP: the bracketed value is not a valid IPv6 address",
		Ru: "Неверный IP бэкенда: значение в скобках не является допустимым IPv6-адресом",
	},
	"后端IP不能包含端口号，请将端口填写到「后端端口」中，后端IP仅填纯 IP 或域名": {
		En: "Backend IP must not contain a port. Set the port in Backend Port; Backend IP takes only a plain IP or domain",
		Ru: "IP бэкенда не должен содержать порт. Укажите порт в поле «Порт бэкенда»; в IP бэкенда указывается только чистый IP или домен",
	},
	"后端IP格式不正确：IPv6 地址无效或包含多余字符，请填写纯 IPv6（如 240e::1）": {
		En: "Invalid backend IP: IPv6 address is invalid or contains extra characters. Enter a plain IPv6 address (e.g. 240e::1)",
		Ru: "Неверный IP бэкенда: IPv6-адрес некорректен или содержит лишние символы. Укажите чистый IPv6 (например, 240e::1)",
	},
	"后端IP格式不正确，请填写有效的 IPv4、IPv6（如 240e::1）或域名": {
		En: "Invalid backend IP. Enter a valid IPv4, IPv6 (e.g. 240e::1) or domain",
		Ru: "Неверный IP бэкенда. Укажите допустимый IPv4, IPv6 (например, 240e::1) или домен",
	},

	// utils/backend_addr.go — NormalizeRemoteHost
	"后端域名不能为空，请填写「协议://域名或IP」（如 http://xxxx.com 或 http://[240e::1]）": {
		En: "Backend host cannot be empty. Enter \"scheme://domain-or-IP\" (e.g. http://xxxx.com or http://[240e::1])",
		Ru: "Адрес бэкенда не может быть пустым. Укажите «схема://домен-или-IP» (например, http://xxxx.com или http://[240e::1])",
	},
	"后端域名不能包含空格，请填写「协议://域名或IP」（如 http://xxxx.com 或 http://[240e::1]）": {
		En: "Backend host must not contain spaces. Enter \"scheme://domain-or-IP\" (e.g. http://xxxx.com or http://[240e::1])",
		Ru: "Адрес бэкенда не должен содержать пробелы. Укажите «схема://домен-или-IP» (например, http://xxxx.com или http://[240e::1])",
	},
	"后端域名必须以 http:// 或 https:// 开头，例如 http://xxxx.com 或 http://[240e::1]": {
		En: "Backend host must start with http:// or https://, e.g. http://xxxx.com or http://[240e::1]",
		Ru: "Адрес бэкенда должен начинаться с http:// или https://, например http://xxxx.com или http://[240e::1]",
	},
	"后端域名缺少主机地址，例如 http://xxxx.com 或 http://[240e::1]": {
		En: "Backend host is missing the host address, e.g. http://xxxx.com or http://[240e::1]",
		Ru: "В адресе бэкенда отсутствует имя хоста, например http://xxxx.com или http://[240e::1]",
	},
	"后端域名不能包含路径或查询参数，请仅填写「协议://域名或IP」（如 http://xxxx.com）": {
		En: "Backend host must not contain a path or query parameters. Enter only \"scheme://domain-or-IP\" (e.g. http://xxxx.com)",
		Ru: "Адрес бэкенда не должен содержать путь или параметры запроса. Укажите только «схема://домен-или-IP» (например, http://xxxx.com)",
	},
	"后端域名不能包含端口号，请将端口填写到「后端端口」中": {
		En: "Backend host must not contain a port. Set the port in Backend Port",
		Ru: "Адрес бэкенда не должен содержать порт. Укажите порт в поле «Порт бэкенда»",
	},
	"后端域名格式不正确：IPv6 方括号未闭合": {
		En: "Invalid backend host: unclosed IPv6 bracket",
		Ru: "Неверный адрес бэкенда: квадратная скобка IPv6 не закрыта",
	},
	"后端域名不能包含端口号，请将端口填写到「后端端口」中，例如 http://[240e::1]": {
		En: "Backend host must not contain a port. Set the port in Backend Port, e.g. http://[240e::1]",
		Ru: "Адрес бэкенда не должен содержать порт. Укажите порт в поле «Порт бэкенда», например http://[240e::1]",
	},
	"后端域名格式不正确，请填写「协议://域名或IP」（如 http://[240e::1]）": {
		En: "Invalid backend host. Enter \"scheme://domain-or-IP\" (e.g. http://[240e::1])",
		Ru: "Неверный адрес бэкенда. Укажите «схема://домен-или-IP» (например, http://[240e::1])",
	},
	"后端域名格式不正确：方括号内不是有效的 IPv6 地址": {
		En: "Invalid backend host: the bracketed value is not a valid IPv6 address",
		Ru: "Неверный адрес бэкенда: значение в скобках не является допустимым IPv6-адресом",
	},
	"后端域名不能包含端口号，请将端口填写到「后端端口」中，例如 http://%s": {
		En: "Backend host must not contain a port. Set the port in Backend Port, e.g. http://%s",
		Ru: "Адрес бэкенда не должен содержать порт. Укажите порт в поле «Порт бэкенда», например http://%s",
	},
	"后端域名格式不正确：IPv6 地址请用方括号包裹且不要包含端口，例如 http://[240e::1]": {
		En: "Invalid backend host: wrap the IPv6 address in brackets and omit the port, e.g. http://[240e::1]",
		Ru: "Неверный адрес бэкенда: заключите IPv6-адрес в квадратные скобки и не указывайте порт, например http://[240e::1]",
	},
	"后端域名格式不正确，请填写有效的「协议://域名或IP」": {
		En: "Invalid backend host. Enter a valid \"scheme://domain-or-IP\"",
		Ru: "Неверный адрес бэкенда. Укажите корректный «схема://домен-или-IP»",
	},

	// utils/backend_addr.go — NormalizePathRuleRemoteHost
	"路径规则后端主机不能包含协议头（如 http://），请在「后端协议」中选择协议": {
		En: "Path-rule backend host must not contain a scheme (e.g. http://). Choose the scheme in Backend Protocol",
		Ru: "Хост бэкенда для правила пути не должен содержать схему (например, http://). Выберите схему в поле «Протокол бэкенда»",
	},
	"路径规则后端主机不能包含空格或路径": {
		En: "Path-rule backend host must not contain spaces or paths",
		Ru: "Хост бэкенда для правила пути не должен содержать пробелы или путь",
	},
	"路径规则后端主机格式不正确：IPv6 方括号未闭合": {
		En: "Invalid path-rule backend host: unclosed IPv6 bracket",
		Ru: "Неверный хост бэкенда правила пути: квадратная скобка IPv6 не закрыта",
	},
	"路径规则后端主机不能包含端口号，请填写到「后端端口」中": {
		En: "Path-rule backend host must not contain a port. Set it in Backend Port",
		Ru: "Хост бэкенда для правила пути не должен содержать порт. Укажите его в поле «Порт бэкенда»",
	},
	"路径规则后端主机方括号内不是有效的 IPv6 地址": {
		En: "The bracketed value of the path-rule backend host is not a valid IPv6 address",
		Ru: "Значение в скобках хоста бэкенда правила пути не является допустимым IPv6-адресом",
	},
	"路径规则后端主机格式不正确，请填写有效的 IP 或域名": {
		En: "Invalid path-rule backend host. Enter a valid IP or domain",
		Ru: "Неверный хост бэкенда правила пути. Укажите корректный IP или домен",
	},

	// api/waf_host.go
	"真实IP来源模式不合法": {
		En: "Invalid real-client-IP source mode",
		Ru: "Неверный режим источника реального IP клиента",
	},
	"CDN厂商不合法": {
		En: "Invalid CDN provider",
		Ru: "Неверный CDN-провайдер",
	},
	"真实IP头名长度不能超过64": {
		En: "Real-client-IP header name cannot exceed 64 characters",
		Ru: "Имя заголовка реального IP клиента не может превышать 64 символа",
	},
	"真实IP头名只能包含字母、数字、- 和 _": {
		En: "Real-client-IP header name may contain only letters, digits, '-' and '_'",
		Ru: "Имя заголовка реального IP клиента может содержать только буквы, цифры, '-' и '_'",
	},
	"可信代理层数需在 1-10 之间": {
		En: "Trusted proxy depth must be between 1 and 10",
		Ru: "Глубина доверенных прокси должна быть от 1 до 10",
	},
	"可信代理网段不合法: %s": {
		En: "Invalid trusted proxy network segment: %s",
		Ru: "Неверный доверенный сегмент прокси: %s",
	},
	"指定HTTP头模式必须填写真实IP头名": {
		En: "Header mode requires a real-client-IP header name",
		Ru: "В режиме заголовка необходимо указать имя заголовка реального IP клиента",
	},
	"CDN厂商预设模式必须选择CDN厂商": {
		En: "CDN preset mode requires selecting a CDN provider",
		Ru: "В режиме предустановки CDN необходимо выбрать CDN-провайдера",
	},
	"中心库尚未拉取到 [%s] 的回源段，且未填写可信代理网段：这样来源校验会全部失败，WAF 只能取到 CDN 回源节点的IP，一旦触发封禁会误封整个节点导致全站不可访问。请到【CDN回源IP】页开启自动拉取或立即拉取一次；若该厂商不开放回源段API(如 EdgeOne/阿里云免费版)，请把控制台里的回源IP段填到「可信代理网段」": {
		En: "The central database has not fetched origin IP ranges for [%s] and no trusted proxy network segment is specified: source verification would fail entirely, WAF would only see CDN origin node IPs, and any ban would block the whole node and make the site unreachable. Open the CDN Origin IP page to enable or trigger automatic fetching; if the provider does not expose an origin-range API (e.g. EdgeOne or Alibaba Cloud free edition), paste the origin IP ranges from its console into Trusted Proxy Segments",
		Ru: "Центральная база ещё не получила диапазоны адресов источника для [%s], а доверенные сегменты прокси не указаны: проверка источника полностью сломается, WAF увидит только IP узлов CDN, и любая блокировка заблокирует весь узел и сделает сайт недоступным. Откройте страницу «IP-адреса источника CDN», включите или запустите автоматическую загрузку; если провайдер не предоставляет API диапазонов источника (например, EdgeOne или бесплатная версия Alibaba Cloud), введите диапазоны IP из его консоли в поле «Доверенные сегменты прокси»",
	},
	"排除记录日志的IP清单过长（上限10000字符）": {
		En: "The list of IPs excluded from access logging is too long (limit 10000 characters)",
		Ru: "Список IP, исключённых из журнала доступа, слишком длинный (предел 10000 символов)",
	},
	"排除清单里的 group: 后面缺少组短码": {
		En: "The 'group:' entry in the exclusion list is missing the group code",
		Ru: "В записи «group:» списка исключений отсутствует код группы",
	},
	"排除清单无法识别的IP模式: %s": {
		En: "Unrecognized IP pattern in the exclusion list: %s",
		Ru: "Нераспознанный шаблон IP в списке исключений: %s",
	},

	// api/waf_host_request_host.go
	"自定义请求头配置格式不正确": {
		En: "Invalid custom request header configuration format",
		Ru: "Неверный формат конфигурации пользовательских заголовков запроса",
	},
	"自定义请求头 Host 只能配置一次": {
		En: "Custom request header Host can be configured only once",
		Ru: "Пользовательский заголовок Host можно настроить только один раз",
	},
	"自定义请求头 Host 需填写域名或 IP（可带端口），或使用 ${host}、${hostname}": {
		En: "Custom request header Host must be a domain or IP (port allowed), or use ${host} or ${hostname}",
		Ru: "В пользовательском заголовке Host укажите домен или IP (можно с портом), либо используйте ${host} или ${hostname}",
	},

	// model/hosts.go — ValidateTransportSNI / ValidateTransportGRPC
	"当前站点主域名为泛域名或IP，无法使用「使用站点主域名」作为回源SNI，请改用「透传访客域名」或「自定义域名」": {
		En: "The site primary domain is a wildcard or IP, so \"Use site primary domain\" cannot be used as origin SNI. Use \"Pass through visitor domain\" or \"Custom domain\" instead",
		Ru: "Основной домен сайта является подстановочным или IP, поэтому «Использовать основной домен сайта» нельзя выбрать как SNI источника. Выберите «Передавать домен посетителя» или «Пользовательский домен»",
	},
	"自定义回源SNI仅支持填写纯域名（如 origin.example.com），不能包含协议头、端口、通配符或IP地址": {
		En: "Custom origin SNI accepts only a plain domain (e.g. origin.example.com); it must not contain a scheme, port, wildcard or IP address",
		Ru: "Пользовательский SNI источника принимает только обычный домен (например, origin.example.com); он не должен содержать схему, порт, подстановочный знак или IP-адрес",
	},
	"不支持的回源SNI模式: %s": {
		En: "Unsupported origin SNI mode: %s",
		Ru: "Неподдерживаемый режим SNI источника: %s",
	},
	"gRPC透传开关仅支持 0(关闭) 或 1(开启)": {
		En: "The gRPC passthrough switch supports only 0 (off) or 1 (on)",
		Ru: "Переключатель сквозной передачи gRPC поддерживает только 0 (выкл.) или 1 (вкл.)",
	},
	"不支持的gRPC回源方式: %s（仅支持 auto/h2c/tls_h2）": {
		En: "Unsupported gRPC origin mode: %s (only auto/h2c/tls_h2 are supported)",
		Ru: "Неподдерживаемый режим источника gRPC: %s (поддерживаются только auto/h2c/tls_h2)",
	},
	"gRPC 依赖 HTTP/2，不能在「关闭对外 HTTP/2」的同时开启 gRPC 透传，请先启用对外 HTTP/2": {
		En: "gRPC requires HTTP/2; gRPC passthrough cannot be enabled while external HTTP/2 is disabled. Enable external HTTP/2 first",
		Ru: "gRPC требует HTTP/2: нельзя включать сквозную передачу gRPC при отключённом внешнем HTTP/2. Сначала включите внешний HTTP/2",
	},

	// notify_default_lang validation
	"通知默认语言不合法，仅支持 zh_CN、en_US、ru_RU 或留空": {
		En: "Invalid default notification language. Supported values: zh_CN, en_US, ru_RU, or empty",
		Ru: "Неверный язык уведомлений по умолчанию. Допустимо: zh_CN, en_US, ru_RU или пустое значение",
	},

	// waftask retention (api/waf_data_retention_api.go errors + status last_op_error)
	"统计库清理或压缩任务正在执行中，请稍候再试": {
		En: "A statistics database cleanup or compaction task is already running. Please try again later",
		Ru: "Задача очистки или сжатия статистической БД уже выполняется. Повторите попытку позже",
	},
	"当前没有已启用的数据保留策略，请先启用至少一条策略或对单表执行立即清理": {
		En: "No data retention policy is enabled. Enable at least one policy or run an immediate cleanup for a single table",
		Ru: "Нет включённых политик хранения данных. Включите хотя бы одну политику или запустите немедленную очистку для одной таблицы",
	},
	"MySQL 在线压缩(OPTIMIZE TABLE)可能锁表，建议在维护窗口由 DBA 手动执行": {
		En: "MySQL online compaction (OPTIMIZE TABLE) may lock tables; have a DBA run it manually during a maintenance window",
		Ru: "Онлайн-сжатие MySQL (OPTIMIZE TABLE) может блокировать таблицы; рекомендуется выполнить его вручную во время окна обслуживания силами DBA",
	},
	"统计数据库未初始化": {
		En: "Statistics database is not initialized",
		Ru: "Статистическая база данных не инициализирована",
	},
	"核心数据库未初始化": {
		En: "Core database is not initialized",
		Ru: "Основная база данных не инициализирована",
	},
	"日志数据库未初始化": {
		En: "Log database is not initialized",
		Ru: "База данных журналов не инициализирована",
	},
	"日志清理或压缩任务正在执行中，请稍候": {
		En: "A log cleanup or compaction task is already running. Please wait",
		Ru: "Задача очистки или сжатия журналов уже выполняется. Подождите",
	},
	"未找到表 %s 对应的保留策略": {
		En: "No retention policy found for table %s",
		Ru: "Не найдена политика хранения для таблицы %s",
	},
	"表不在清理白名单内: %q": {
		En: "Table is not in the cleanup allowlist: %q",
		Ru: "Таблица отсутствует в списке разрешённых для очистки: %q",
	},
	"非法天数字段: %q": {
		En: "Invalid retention-days field: %q",
		Ru: "Недопустимое поле срока хранения в днях: %q",
	},
	"非法天数字段类型: %q": {
		En: "Invalid retention-days field type: %q",
		Ru: "Недопустимый тип поля срока хранения в днях: %q",
	},
	"非法排序字段: %q": {
		En: "Invalid sort field: %q",
		Ru: "Недопустимое поле сортировки: %q",
	},
	"非法排序方向: %q": {
		En: "Invalid sort direction: %q",
		Ru: "Недопустимое направление сортировки: %q",
	},
	"可用磁盘空间不足，无法安全执行 VACUUM：需要至少 %v MB，当前仅剩 %v MB": {
		En: "Insufficient free disk space to run VACUUM safely: at least %v MB required, only %v MB available",
		Ru: "Недостаточно свободного места на диске для безопасного запуска VACUUM: требуется не менее %v MB, доступно только %v MB",
	},
	"统计库 VACUUM 失败: %w": {
		En: "Statistics database VACUUM failed: %w",
		Ru: "Ошибка VACUUM статистической базы данных: %w",
	},
	"PostgreSQL VACUUM 失败: %w": {
		En: "PostgreSQL VACUUM failed: %w",
		Ru: "Ошибка PostgreSQL VACUUM: %w",
	},
	"当前数据库驱动 %s 不支持在线空间压缩": {
		En: "The current database driver %s does not support online space compaction",
		Ru: "Текущий драйвер базы данных %s не поддерживает онлайн-сжатие пространства",
	},
	"wal_checkpoint 失败: %w": {
		En: "wal_checkpoint failed: %w",
		Ru: "Ошибка wal_checkpoint: %w",
	},
	"VACUUM 失败: %w": {
		En: "VACUUM failed: %w",
		Ru: "Ошибка VACUUM: %w",
	},
	"日志库写锁繁忙，压缩已延后，请稍后重试": {
		En: "Log database write lock is busy; compaction has been deferred. Please try again later",
		Ru: "Блокировка записи базы данных журналов занята; сжатие отложено. Повторите попытку позже",
	},
	"日志库写锁被其他任务占用超过 30 秒，本轮已延后清理": {
		En: "The log database write lock was held by another task for over 30 seconds; cleanup has been deferred this round",
		Ru: "Блокировка записи базы данных журналов удерживалась другой задачей более 30 секунд; очистка в этом раунде отложена",
	},
	"获取分库列表失败: %s": {
		En: "Failed to get shard database list: %s",
		Ru: "Не удалось получить список баз данных-шардов: %s",
	},
	"获取统计库状态失败:": {
		En: "Failed to get statistics database status:",
		Ru: "Не удалось получить состояние статистической базы данных:",
	},
	"获取日志库状态失败:": {
		En: "Failed to get log database status:",
		Ru: "Не удалось получить состояние базы данных журналов:",
	},

	// api/waf_ip_lookup.go / waf_ip_lookup_service.go error strings
	"请输入要查询的IP": {
		En: "Enter the IP address to look up",
		Ru: "Введите IP-адрес для проверки",
	},
	"不是合法的IP地址或网段：%s": {
		En: "Not a valid IP address or network: %s",
		Ru: "Недопустимый IP-адрес или сеть: %s",
	},
}

func init() {
	registerMessages(validationExtraMessages)
}
