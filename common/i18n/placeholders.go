package i18n

// placeholderTranslations — системные метки-плейсхолдеры (не пользовательские
// тексты). Ключ — исходная китайская строка; для zh возвращается raw.
var placeholderTranslations = map[string]msgTranslation{
	"未知":   {En: "Unknown", Ru: "Неизвестно"},
	"内网":   {En: "Local network", Ru: "Локальная сеть"},
	"内网IP": {En: "Local network", Ru: "Локальная сеть"},
	"无效IP": {En: "Invalid IP", Ru: "Некорректный IP"},
	"查询失败": {En: "Lookup failed", Ru: "Ошибка запроса"},
	"未配置":  {En: "Not configured", Ru: "Не настроено"},
}

// PlaceholderLabel переводит системную метку-плейсхолдер. Неизвестные и
// латинские строки возвращаются как есть (не generic).
func PlaceholderLabel(lang, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH || raw == "" {
		return raw
	}
	if tr, ok := placeholderTranslations[raw]; ok {
		if out := pickSysText(lang, tr); out != "" {
			return out
		}
	}
	return raw
}
