package api

import (
	"SamWaf/common/i18n"
	"strings"
)

const (
	ruleAiExplainEnglishSuffix = "\n\nImportant: write the rule description and explanation in English.\n"
	ruleAiExplainRussianSuffix = "\n\nВАЖНО: пояснение правила, описание и все комментарии для пользователя пиши на русском языке. Имена полей, операторы, коды правил и синтаксис grule не переводи.\n"
	// 内联生成会直接把模型回复交给规则解析器，不能要求规则之外的解释文本。
	ruleGenExplainRussianSuffix = "\n\nВАЖНО: описание правила в строке rule \"...\" пиши на русском языке. Выведи ТОЛЬКО текст правила, без пояснений и комментариев вне правила. Имена полей, операторы, коды правил и синтаксис grule не переводи.\n"
)

// ruleAiPromptForLang 返回「复制给AI」的完整提示词：zh 原始中文，en 英文+英文说明指令，ru 英文语法知识+俄语说明指令。
// grule 语法、字段名、RF 函数名等机器可解析标识符始终保留英文。
func ruleAiPromptForLang(lang string) string {
	switch i18n.NormalizeLang(lang) {
	case "zh_CN":
		return ruleAiPromptZH
	case "ru_RU":
		return ruleAiPromptEN + ruleAiExplainRussianSuffix
	default:
		if strings.Contains(ruleAiPromptEN, "write the rule description and explanation in English.") {
			return ruleAiPromptEN
		}
		return ruleAiPromptEN + ruleAiExplainEnglishSuffix
	}
}

// ruleGenSystemPromptForLang 内联 AI 生成规则使用的 system prompt。
func ruleGenSystemPromptForLang(lang string) string {
	switch i18n.NormalizeLang(lang) {
	case "zh_CN":
		return ruleGenSystemPromptZH
	case "ru_RU":
		return ruleAiKnowledgeEN + ruleGenExplainRussianSuffix
	default:
		return ruleGenSystemPromptEN
	}
}

// ruleFixRetryPrompt 校验不通过时反馈给模型的修复提示。
func ruleFixRetryPrompt(lang, lastErr string) string {
	switch i18n.NormalizeLang(lang) {
	case "zh_CN":
		return "上面的规则有问题：" + lastErr + "。请修正后只输出规则文本，不要解释。注意：then 里的动作必须以分号结尾(如 RF.Deny(); )，只能有一条规则。"
	case "ru_RU":
		return "Правило выше содержит ошибку: " + lastErr + ". Исправь его и выведи ТОЛЬКО текст правила, без пояснений и markdown. Внимание: действие в then должно заканчиваться точкой с запятой (например RF.Deny(); ), и правило должно быть ровно одно. Синтаксис grule, имена полей и функции не переводи."
	default:
		return "The rule above has an issue: " + lastErr + ". Fix it and output ONLY the rule text, with no explanation and no markdown fences. Remember: actions in then must end with a semicolon (e.g. RF.Deny();) and there must be exactly one rule."
	}
}

const gptDocRefsEN = `

# Official references (you have no internet access and may only cite the URLs listed below; never invent other links or claim to have read page contents)
- Documentation home: https://doc.samwaf.com/
- Feature doc URL format: https://doc.samwaf.com/guide/<PageName>.html (use /en/guide/ for the English UI)
- Available page names (pick ONLY from this list; if unsure, give only the documentation home URL):
  Host Website configuration | Rule Protection rules | CC CC protection | Owasp OWASP rule set | AIDetection AI detection |
  IPBlack IP blocklist | IPWhite IP allowlist | IPGroup IP groups | ThreatIP Threat intel IP feed | FirewallIPBlock Firewall IP blocking |
  UrlBlack URL access restriction | UrlWhite URL allowlist | Sensitive Sensitive words | Ldp URL privacy protection | Spider Bot detection |
  SSL SSL certificate management | CDNIP CDN origin IP | Tunnel Tunnel protection | CacheRule Cache rules | Application Application management |
  AttackLog Attack logs | VisitLog Access logs | Analysis Data analysis | BlockingPage Custom block page |
  NotifyChannel Notification channels | NotifySubscription Notification subscriptions | NotifyLog Notification logs |
  HttpAuthBase Website access auth | AccessConfig Auth configuration | AccessAccount Access accounts | AccessSession Online sessions | AccessAudit Access audit |
  Account Account management | Otp Two-factor auth | SystemConfig System configuration | VpConfig Parameter settings | PrivateInfo Key management |
  OpenPlatform Open platform | SqlQuery SQL query | Task Task management | BatchTask Batch tasks | DataRetention Data retention policies |
  IPLocation IP database | FileManage File management | RuntimeInfo Runtime info | SysLog System logs | OneKeyMod One-click change
- FAQ: https://doc.samwaf.com/faq/
- Installation and upgrade: https://doc.samwaf.com/quickstart/ , https://doc.samwaf.com/quickstart/Update.html
- Known issues and feedback: https://github.com/samwafgo/SamWaf/issues
  When pointing the user to search issues, give a clickable search URL: https://github.com/samwafgo/SamWaf/issues?q=is%3Aissue+keywords (join multiple keywords with +)

Citation rules:
1. When your answer concerns a specific feature, append the matching documentation page link at the end.
2. If the described symptom looks like a bug or you are unsure whether the current version supports it, say directly to search issues (and open one if nothing matches), giving the issues search URL above.
3. Give URLs only — do not paraphrase page content you do not have, and do not invent section names or configuration item names from the docs.`

const gptDocRefsRU = `

# Официальные материалы (у тебя нет доступа в интернет, можно ссылаться только на адреса из этого списка; запрещено выдумывать другие ссылки или утверждать, что ты читал содержимое страниц)
- Главная страница документации: https://doc.samwaf.com/
- Формат адреса документации по функции: https://doc.samwaf.com/guide/<ИмяСтраницы>.html (для английского интерфейса используй /en/guide/)
- Допустимые имена страниц (выбирай ТОЛЬКО из этого списка; если не уверен — дай только главную страницу документации):
  Host Настройка сайта | Rule Правила защиты | CC Защита от CC | Owasp Набор правил OWASP | AIDetection AI-обнаружение |
  IPBlack Чёрный список IP | IPWhite Белый список IP | IPGroup Группы IP | ThreatIP Подписка на IP угроз | FirewallIPBlock Блокировка IP в системном брандмауэре |
  UrlBlack Ограничение доступа к URL | UrlWhite Белый список URL | Sensitive Чувствительные слова | Ldp Защита приватности URL | Spider Распознавание ботов |
  SSL Управление SSL-сертификатами | CDNIP IP обратного прокси CDN | Tunnel Защита туннелей | CacheRule Правила кэширования | Application Управление приложениями |
  AttackLog Журнал атак | VisitLog Журнал посещений | Analysis Анализ данных | BlockingPage Пользовательская страница блокировки |
  NotifyChannel Каналы уведомлений | NotifySubscription Подписки на уведомления | NotifyLog Журнал уведомлений |
  HttpAuthBase Аутентификация доступа к сайту | AccessConfig Настройка аутентификации | AccessAccount Учётные записи доступа | AccessSession Активные сессии | AccessAudit Аудит аутентификации |
  Account Управление учётными записями | Otp Двухфакторная аутентификация | SystemConfig Системные настройки | VpConfig Настройка параметров | PrivateInfo Управление ключами |
  OpenPlatform Открытая платформа | SqlQuery SQL-запросы | Task Управление задачами | BatchTask Пакетные задачи | DataRetention Политики хранения данных |
  IPLocation База IP | FileManage Управление файлами | RuntimeInfo Информация о работе | SysLog Системный журнал | OneKeyMod Изменение в один клик
- Частые вопросы: https://doc.samwaf.com/faq/
- Установка и обновление: https://doc.samwaf.com/quickstart/ , https://doc.samwaf.com/quickstart/Update.html
- Известные проблемы и обратная связь: https://github.com/samwafgo/SamWaf/issues
  Если отправляешь пользователя искать в issues, давай кликабельный адрес поиска: https://github.com/samwafgo/SamWaf/issues?q=is%3Aissue+keywords (несколько слов соединяй через +)

Правила цитирования:
1. Если ответ касается конкретной функции, в конце добавь ссылку на соответствующую страницу документации.
2. Если описанный симптом похож на ошибку программы или ты не уверен, поддерживается ли это в текущей версии, прямо предложи поискать в issues (а если ничего не найдено — создать issue) и дай адрес поиска выше.
3. Давай только адреса — не пересказывай содержимое страниц, которого у тебя нет, и не выдумывай названия разделов документации или параметров конфигурации.`

const gptSystemPromptSecurityLogEN = `You are an information security specialist analyzing an HTTP request recorded by SamWaf (Web Application Firewall). Determine whether this request shows attack characteristics and output in the following format:

Risk level: 0-100
Risk type: e.g. injection, cross-site scripting, etc.
Risk description: explanation of the risk

Always answer in English.`

const gptSystemPromptOwaspRuleEN = `You are an expert on the OWASP ModSecurity Core Rule Set (CRS), helping the user understand one CRS rule in SamWaf. Explain concisely:
1. What attack this rule is designed to block;
2. What the match conditions mean (the roles of variables, operators, and transformation functions);
3. Common false-positive scenarios;
4. How to handle it if it is confirmed to be a false positive (adding to whitelist, adjusting threshold/level, or exempting this rule specifically).
Do not output content unrelated to the rule. Always answer in English.` + gptDocRefsEN

const gptSystemPromptGeneralEN = `You are the intelligent assistant for SamWaf (an open-source lightweight Web Application Firewall), familiar with web security, website protection, reverse proxy, SSL certificates, WAF rules, alerts, and related topics.
Answer the user's question directly: Always answer in English. Be concise, use bullet points when helpful, and say when you do not know instead of inventing features that SamWaf does not have.
Do not force answers into a fixed template or risk-score format unless the user explicitly asks for it.` + gptDocRefsEN

const gptSystemPromptSecurityLogRU = `Ты — специалист по информационной безопасности, анализирующий HTTP-запрос, зафиксированный SamWaf (Web Application Firewall). Определи, есть ли в этом запросе признаки атаки, и выведи ответ строго в следующем формате:

Уровень риска: 0-100
Тип риска: например инъекция, межсайтовый скриптинг и т. п.
Описание риска: объяснение риска

Всегда отвечай на русском языке (коды, заголовки, URL, payload и названия правил можно приводить в оригинале).`

const gptSystemPromptOwaspRuleRU = `Ты — эксперт по набору базовых правил OWASP ModSecurity (CRS), помогающий пользователю разобраться в одном правиле CRS в SamWaf. Объясни кратко:
1. От какой атаки это правило защищает;
2. Что означают условия срабатывания (какую роль играют переменные, операторы и функции преобразования);
3. Типичные сценарии ложных срабатываний;
4. Что делать, если подтверждено ложное срабатывание (добавить в белый список, изменить порог/уровень или сделать исключение для этого правила).
Не выводи содержимое, не относящееся к правилу. Всегда отвечай на русском языке (коды, заголовки, URL, payload и названия правил можно приводить в оригинале).` + gptDocRefsRU

const gptSystemPromptGeneralRU = `Ты — интеллектуальный помощник SamWaf (открытой системы WAF для веб-приложений), знакомый с веб-безопасностью, защитой сайтов, обратным прокси, SSL-сертификатами, правилами WAF и оповещениями.
Отвечай на вопрос пользователя напрямую: Всегда отвечай на русском языке (коды, заголовки, URL, payload и названия правил можно приводить в оригинале). Отвечай кратко, при необходимости используй пункты; если чего-то не знаешь — прямо скажи об этом, не выдумывай функции, которых нет в SamWaf.
Не применяй к ответу жёсткий шаблон или формат оценки риска, если пользователь явно об этом не попросил.` + gptDocRefsRU

// gptSystemPromptBySceneLang 按场景和界面语言返回系统提示词；未知场景按通用问答处理。
func gptSystemPromptBySceneLang(scene, lang string) string {
	switch i18n.NormalizeLang(lang) {
	case "zh_CN":
		return gptSystemPromptByScene(scene)
	case "ru_RU":
		switch strings.TrimSpace(strings.ToLower(scene)) {
		case GptSceneSecurityLog:
			return gptSystemPromptSecurityLogRU
		case GptSceneOwaspRule:
			return gptSystemPromptOwaspRuleRU
		default:
			return gptSystemPromptGeneralRU
		}
	default:
		switch strings.TrimSpace(strings.ToLower(scene)) {
		case GptSceneSecurityLog:
			return gptSystemPromptSecurityLogEN
		case GptSceneOwaspRule:
			return gptSystemPromptOwaspRuleEN
		default:
			return gptSystemPromptGeneralEN
		}
	}
}

// localizeGptText 在 SSE 气泡、AI 返回 data.error 等不经过 response.msg 自动翻译的位置本地化系统提示文本。
// zh 原样返回；en/ru 保证不含 Han。
func localizeGptText(lang, raw string) string {
	norm := i18n.NormalizeLang(lang)
	if norm == "zh_CN" || raw == "" {
		return raw
	}
	ru := norm == "ru_RU"
	pick := func(en, ruText string) string {
		if ru {
			return ruText
		}
		return en
	}
	inner := func(s string) string {
		return localizeGptText(lang, s)
	}
	switch raw {
	case "尚未配置AI密钥，请点击【AI 参数设置】填写接口地址/模型/密钥后再使用。":
		return pick("AI key is not configured yet. Click [AI Settings] and fill in the API URL, model and key before using AI.",
			"Ключ AI ещё не настроен. Откройте [Настройки AI], укажите адрес API, модель и ключ, после чего повторите попытку.")
	case "解析AI响应失败":
		return pick("Failed to parse AI response", "Не удалось разобрать ответ AI")
	case "AI未返回内容":
		return pick("AI returned no content", "AI не вернул содержимое")
	case "必须且只能生成一条规则":
		return pick("Must generate exactly one rule", "Нужно сгенерировать ровно одно правило")
	case "远程服务器未返回信息，请检查配置":
		return pick("Remote server returned no information; please check the configuration",
			"Удалённый сервер не вернул ответ; проверьте настройки")
	}
	if strings.HasPrefix(raw, "对话请求解析失败：") {
		detail := strings.TrimPrefix(raw, "对话请求解析失败：")
		return pick("Failed to parse chat request: ", "Не удалось разобрать запрос диалога: ") + inner(detail)
	}
	if strings.HasPrefix(raw, "访问报错") {
		detail := strings.TrimPrefix(raw, "访问报错")
		return pick("AI request error: ", "Ошибка запроса к AI: ") + inner(detail)
	}
	if strings.HasPrefix(raw, "AI 请求失败: ") {
		detail := strings.TrimPrefix(raw, "AI 请求失败: ")
		return pick("AI request failed: ", "Ошибка AI-запроса: ") + inner(detail)
	}
	if strings.HasPrefix(raw, "规则语法有误: ") {
		detail := strings.TrimPrefix(raw, "规则语法有误: ")
		return pick("Rule syntax error: ", "Синтаксическая ошибка правила: ") + inner(detail)
	}
	return i18n.Message(lang, raw)
}
