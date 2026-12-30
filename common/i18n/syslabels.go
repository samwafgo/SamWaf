package i18n

import (
	"math"
	"regexp"
	"strings"
	"time"
)

// sysLabelEntry хранит стабильный ключ, исходную китайскую строку и переводы
// для системных списков (настройки, модули бэкапа, IP-базы и т.п.).
type sysLabelEntry struct {
	Key string
	Zh  string
	En  string
	Ru  string
}

type backupExcludedCategory struct {
	Title   sysLabelEntry
	Summary sysLabelEntry
	Reason  sysLabelEntry
}

var (
	systemConfigRemarks     = map[string]msgTranslation{}
	systemConfigRemarkByRaw = map[string]msgTranslation{}
	backupGroupTitles       = map[string]msgTranslation{}
	backupGroupTitleByRaw   = map[string]msgTranslation{}
	backupModuleNames       = map[string]msgTranslation{}
	backupModuleNameByRaw   = map[string]msgTranslation{}
	backupExcludedFields    = map[string]msgTranslation{}
	ipDatabaseDescs         = map[string]msgTranslation{}
	ipDatabaseDescByRaw     = map[string]msgTranslation{}
	ipDatabaseHints         = map[string]msgTranslation{}
	ipDatabaseHintByRaw     = map[string]msgTranslation{}
)

func init() {
	fillSysLabelMaps(systemConfigRemarkEntries, systemConfigRemarks, systemConfigRemarkByRaw)
	fillSysLabelMaps(backupGroupEntries, backupGroupTitles, backupGroupTitleByRaw)
	fillSysLabelMaps(backupModuleEntries, backupModuleNames, backupModuleNameByRaw)
	fillSysLabelMaps(ipDatabaseDescEntries, ipDatabaseDescs, ipDatabaseDescByRaw)
	fillSysLabelMaps(ipDatabaseHintEntries, ipDatabaseHints, ipDatabaseHintByRaw)
	for _, cat := range backupExcludedCategories {
		for _, f := range []sysLabelEntry{cat.Title, cat.Summary, cat.Reason} {
			backupExcludedFields[f.Zh] = msgTranslation{En: f.En, Ru: f.Ru}
		}
	}
}

func fillSysLabelMaps(entries []sysLabelEntry, byKey, byRaw map[string]msgTranslation) {
	for _, e := range entries {
		tr := msgTranslation{En: e.En, Ru: e.Ru}
		if e.Key != "" {
			byKey[e.Key] = tr
		}
		if e.Zh != "" {
			byRaw[e.Zh] = tr
		}
	}
}

func pickSysText(lang string, tr msgTranslation) string {
	var out string
	switch lang {
	case langEN:
		out = tr.En
	case langRU:
		out = tr.Ru
		if out == "" {
			out = tr.En
		}
	}
	if out == "" || hasHan(out) {
		return ""
	}
	return out
}

func lookupSysText(lang, key, raw string, byKey, byRaw map[string]msgTranslation) string {
	if tr, ok := byKey[key]; ok {
		if out := pickSysText(lang, tr); out != "" {
			return out
		}
	}
	if raw != "" {
		if tr, ok := byRaw[raw]; ok {
			if out := pickSysText(lang, tr); out != "" {
				return out
			}
		}
	}
	return raw
}

// SystemConfigRemark переводит человекочитаемое описание системной настройки
// по ключу item (с запасным поиском по исходному китайскому raw).
func SystemConfigRemark(lang, item, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	return lookupSysText(lang, item, raw, systemConfigRemarks, systemConfigRemarkByRaw)
}

// BackupGroupTitle переводит название группы разделов резервной копии по id "A".."G".
func BackupGroupTitle(lang, id, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	return lookupSysText(lang, id, raw, backupGroupTitles, backupGroupTitleByRaw)
}

// BackupModuleName переводит название модуля резервной копии по его Key.
func BackupModuleName(lang, key, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	return lookupSysText(lang, key, raw, backupModuleNames, backupModuleNameByRaw)
}

// BackupExcludedField переводит Title/Summary/Reason категории исключённых данных.
// originalTitle — исходный китайский заголовок категории; raw — одно из её полей.
func BackupExcludedField(lang, originalTitle, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	if tr, ok := backupExcludedFields[raw]; ok {
		if out := pickSysText(lang, tr); out != "" {
			return out
		}
	}
	if originalTitle != "" {
		for _, cat := range backupExcludedCategories {
			if cat.Title.Zh != originalTitle {
				continue
			}
			for _, f := range []sysLabelEntry{cat.Title, cat.Summary, cat.Reason} {
				if f.Zh == raw {
					if out := pickSysText(lang, msgTranslation{En: f.En, Ru: f.Ru}); out != "" {
						return out
					}
				}
			}
		}
	}
	return raw
}

// RuntimeMetricName переводит имя метрики из StatHomeRumtimeSysinfo.
func RuntimeMetricName(lang, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	if tr, ok := runtimeMetricNames[raw]; ok {
		if out := pickSysText(lang, tr); out != "" {
			return out
		}
	}
	return raw
}

// TaskName переводит встроенное имя задачи; пользовательские имена возвращаются как есть.
func TaskName(lang, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	if tr, ok := taskNames[raw]; ok {
		if out := pickSysText(lang, tr); out != "" {
			return out
		}
	}
	return raw
}

// IPDatabaseDesc переводит описание базы IP по key (с запасным поиском по raw).
func IPDatabaseDesc(lang, key, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	return lookupSysText(lang, key, raw, ipDatabaseDescs, ipDatabaseDescByRaw)
}

// IPDatabaseHint переводит подсказку о получении базы IP по key (с запасным поиском по raw).
func IPDatabaseHint(lang, key, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	return lookupSysText(lang, key, raw, ipDatabaseHints, ipDatabaseHintByRaw)
}

var (
	sslExpiresDaysRe = regexp.MustCompile(`^还有\s*(\d+)\s*天到期$`)
	sslExpiredDaysRe = regexp.MustCompile(`^已过期\s*(\d+)\s*天$`)
)

const sslConnectErrZh = "无法连接到主机"

// SSLStatus локализует строку статуса SSL на выдаче API.
// Распознанные шаблоны и статусы переводятся; неизвестное и строки без Han
// возвращаются как есть. zh_CN возвращает raw без изменений.
func SSLStatus(lang, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH || raw == "" {
		return raw
	}
	if m := sslExpiresDaysRe.FindStringSubmatch(raw); m != nil {
		if lang == langRU {
			return "Истекает через " + m[1] + " дн."
		}
		return "Expires in " + m[1] + " days"
	}
	if m := sslExpiredDaysRe.FindStringSubmatch(raw); m != nil {
		if lang == langRU {
			return "Истёк " + m[1] + " дн. назад"
		}
		return "Expired " + m[1] + " days ago"
	}
	if strings.HasPrefix(raw, sslConnectErrZh) {
		detail := strings.TrimLeft(strings.TrimPrefix(raw, sslConnectErrZh), " ")
		if detail == "" {
			if lang == langRU {
				return "Не удалось подключиться к хосту"
			}
			return "Cannot connect to host"
		}
		if lang == langRU {
			return "Не удалось подключиться к хосту " + detail
		}
		return "Cannot connect to host " + detail
	}
	if tr, ok := sslStatusLabels[raw]; ok {
		if out := pickSysText(lang, tr); out != "" {
			return out
		}
	}
	return raw
}

// SSLDaysLeft возвращает целое число оставшихся суток до истечения сертификата,
// округлённое вниз (отрицательное для просроченных). nil только при нулевом
// validTo; при заданной дате (включая истекающий сегодня) возвращается
// указатель на 0.
func SSLDaysLeft(now, validTo time.Time) *int {
	if validTo.IsZero() {
		return nil
	}
	days := int(math.Floor(validTo.Sub(now).Hours() / 24))
	return &days
}

var uptimeValueRe = regexp.MustCompile(`^(\d+) 天 (\d+) (?:小时|时) (\d+) 分 (\d+) 秒$`)

var queueSizesValueRe = regexp.MustCompile(`^主数据：(\S+)\s+日志数据：(\S+)\s+统计数据：(\S+)\s+消息队列：(\S+)$`)

func isRuntimeMetricName(rawName, zh string) bool {
	if rawName == zh {
		return true
	}
	if tr, ok := runtimeMetricNames[zh]; ok {
		return rawName == tr.En || rawName == tr.Ru
	}
	return false
}

// RuntimeMetricValue локализует значение встроенной метрики. Строгие форматы:
// аптайм, Win7内核 (是/否), 当前队列数, 运行环境 (замена системных подписей);
// всё остальное и пользовательские значения возвращаются как есть.
func RuntimeMetricValue(lang, rawName, rawValue string) string {
	lang = NormalizeLang(lang)
	if lang == langZH {
		return rawValue
	}
	if isRuntimeMetricName(rawName, "系统已运行时长") || isRuntimeMetricName(rawName, "程序已运行时长") {
		m := uptimeValueRe.FindStringSubmatch(rawValue)
		if m == nil {
			return rawValue
		}
		if lang == langRU {
			return m[1] + " дн. " + m[2] + " ч " + m[3] + " мин " + m[4] + " с"
		}
		return m[1] + " d " + m[2] + " h " + m[3] + " min " + m[4] + " s"
	}
	if isRuntimeMetricName(rawName, "Win7内核") {
		switch rawValue {
		case "是":
			if lang == langRU {
				return "Да"
			}
			return "Yes"
		case "否":
			if lang == langRU {
				return "Нет"
			}
			return "No"
		}
		return rawValue
	}
	if isRuntimeMetricName(rawName, "当前队列数") {
		m := queueSizesValueRe.FindStringSubmatch(rawValue)
		if m == nil {
			return rawValue
		}
		if lang == langRU {
			return "Основные данные: " + m[1] + " Журналы: " + m[2] + "  Статистика: " + m[3] + "  Очередь сообщений: " + m[4]
		}
		return "Main data: " + m[1] + " Logs: " + m[2] + "  Stats: " + m[3] + "  Message queue: " + m[4]
	}
	if isRuntimeMetricName(rawName, "运行环境") {
		out := rawValue
		if lang == langRU {
			out = strings.ReplaceAll(out, "容器(", "Контейнер(")
			out = strings.ReplaceAll(out, "虚拟化(", "Виртуализация(")
		} else {
			out = strings.ReplaceAll(out, "容器(", "Container(")
			out = strings.ReplaceAll(out, "虚拟化(", "Virtualization(")
		}
		if hasHan(out) {
			return rawValue
		}
		return out
	}
	return rawValue
}
