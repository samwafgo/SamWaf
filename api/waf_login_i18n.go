package api

import (
	"SamWaf/common/i18n"
	"SamWaf/model"
	"regexp"
	"strings"
)

var loginIPChangedRe = regexp.MustCompile(`^登录IP:(\S+) 归属地区：([^（]*)（与上次不一致，上次 IP:(\S+) 归属地区：([^（]*?) 时间：(.+)）$`)
var loginIPRe = regexp.MustCompile(`^登录IP:(\S+) 归属地区：(.*)$`)
var loginPasswordErrRe = regexp.MustCompile(`^输入密码错误超过次数限制，IP:(\S+) 归属地区：(.*)$`)

// localizeLoginArea 翻译 FormatIPLocation 用空格拼接的归属地片段（国家/省/市/内网/未知）。
func localizeLoginArea(lang, raw string) string {
	lang = i18n.NormalizeLang(lang)
	if lang == "zh_CN" || strings.TrimSpace(raw) == "" {
		return raw
	}
	parts := strings.Fields(raw)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := i18n.GeoDetailLabel(lang, p)
		if t == "" || t == p {
			t = i18n.KnownRegionLabel(lang, p)
		}
		if t == "" || hasHanText(t) {
			if code := i18n.CountryCodeFromName(p); code != "" {
				if c := i18n.CountryName(lang, code); c != "" {
					t = c
				}
			}
		}
		if t == "" || hasHanText(t) {
			continue // неизвестный китайский топоним: не выводим Han в ru/en
		}
		out = append(out, t)
	}
	return strings.Join(out, " ")
}

func localizeLoginType(lang, raw string) string {
	lang = i18n.NormalizeLang(lang)
	if lang == "zh_CN" {
		return raw
	}
	switch raw {
	case "web":
		if lang == "ru_RU" {
			return "Веб"
		}
		return "Web"
	case "mobile":
		if lang == "ru_RU" {
			return "Мобильный"
		}
		return "Mobile"
	default:
		return raw
	}
}

func localizeChangePasswordReason(lang, raw string) string {
	lang = i18n.NormalizeLang(lang)
	if lang == "zh_CN" {
		return raw
	}
	ru := lang == "ru_RU"
	switch raw {
	case "首次登录或密码已被重置，请立即修改密码":
		if ru {
			return "Первый вход или пароль был сброшен — немедленно измените пароль"
		}
		return "First login or password has been reset; please change your password immediately"
	case "密码已超过有效期，请修改密码":
		if ru {
			return "Срок действия пароля истёк — измените пароль"
		}
		return "The password has expired; please change it"
	default:
		return raw
	}
}

func localizeLoginHistory(lang string, bean model.LoginHistory) model.LoginHistory {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return bean
	}
	bean.LoginArea = localizeLoginArea(lang, bean.LoginArea)
	bean.PrevArea = localizeLoginArea(lang, bean.PrevArea)
	bean.LoginType = localizeLoginType(lang, bean.LoginType)
	return bean
}

func localizeLoginHistoryList(lang string, beans []model.LoginHistory) []model.LoginHistory {
	out := make([]model.LoginHistory, len(beans))
	for idx, bean := range beans {
		out[idx] = localizeLoginHistory(lang, bean)
	}
	return out
}

var sysLogOpTypeTranslations = map[string]struct {
	en string
	ru string
}{
	"登录信息":    {en: "Login info", ru: "Информация о входе"},
	"登录错误":    {en: "Login error", ru: "Ошибка входа"},
	"首次登录":    {en: "First login", ru: "Первый вход"},
	"系统运行错误":  {en: "System runtime error", ru: "Ошибка работы системы"},
	"SSL证书申请": {en: "SSL certificate request", ru: "Запрос SSL-сертификата"},
	"SSL证书续期": {en: "SSL certificate renewal", ru: "Продление SSL-сертификата"},
	"SSL证书导出": {en: "SSL certificate export", ru: "Экспорт SSL-сертификата"},
	"信息":      {en: "Info", ru: "Информация"},
}

func localizeSysLogOpType(lang, raw string) string {
	lang = i18n.NormalizeLang(lang)
	if lang == "zh_CN" {
		return raw
	}
	tr, ok := sysLogOpTypeTranslations[raw]
	if !ok {
		return raw
	}
	if lang == "ru_RU" {
		return tr.ru
	}
	return tr.en
}

func localizeSysLogContent(lang, raw string) string {
	lang = i18n.NormalizeLang(lang)
	if lang == "zh_CN" {
		return raw
	}
	ru := lang == "ru_RU"
	if m := loginIPChangedRe.FindStringSubmatch(raw); m != nil {
		area := localizeLoginArea(lang, m[2])
		prevArea := localizeLoginArea(lang, m[4])
		if ru {
			return "IP входа: " + m[1] + " Местоположение: " + area + " (отличается от предыдущего входа — предыдущий IP: " + m[3] + " Местоположение: " + prevArea + " Время: " + m[5] + ")"
		}
		return "Login IP: " + m[1] + " Location: " + area + " (differs from the last login — previous IP: " + m[3] + " Location: " + prevArea + " Time: " + m[5] + ")"
	}
	if m := loginIPRe.FindStringSubmatch(raw); m != nil {
		area := localizeLoginArea(lang, m[2])
		if ru {
			return "IP входа: " + m[1] + " Местоположение: " + area
		}
		return "Login IP: " + m[1] + " Location: " + area
	}
	if m := loginPasswordErrRe.FindStringSubmatch(raw); m != nil {
		area := localizeLoginArea(lang, m[2])
		if ru {
			return "Превышено число неверных попыток ввода пароля — IP: " + m[1] + " Местоположение: " + area
		}
		return "Too many failed password attempts — IP: " + m[1] + " Location: " + area
	}
	switch raw {
	case "WAF启动":
		if ru {
			return "WAF запущен"
		}
		return "WAF started"
	case "WAF关闭":
		if ru {
			return "WAF остановлен"
		}
		return "WAF stopped"
	case "WAF零空档重载":
		if ru {
			return "Перезагрузка WAF без простоя"
		}
		return "WAF zero-downtime reload"
	}
	return raw
}

func localizeSysLog(lang string, bean model.WafSysLog) model.WafSysLog {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return bean
	}
	bean.OpType = localizeSysLogOpType(lang, bean.OpType)
	bean.OpContent = localizeSysLogContent(lang, bean.OpContent)
	return bean
}

func localizeSysLogList(lang string, beans []model.WafSysLog) []model.WafSysLog {
	out := make([]model.WafSysLog, len(beans))
	for idx, bean := range beans {
		out[idx] = localizeSysLog(lang, bean)
	}
	return out
}
