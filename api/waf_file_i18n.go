package api

import "SamWaf/common/i18n"

// fileDescriptionTranslations 与 api/waf_file.go getFileDescription 返回的原始中文一一对应。
// 翻译只发生在列表响应组装时，不改变路径、文件名和删除逻辑。
var fileDescriptionTranslations = map[string]struct {
	en string
	ru string
}{
	"主数据库文件，存储WAF配置和规则": {
		en: "Main database file storing WAF configuration and rules",
		ru: "Основная база данных: конфигурация WAF и правила",
	},
	"统计数据库文件，存储访问统计信息": {
		en: "Statistics database file storing access statistics",
		ru: "База статистики: данные об обращениях",
	},
	"主日志数据库文件，存储访问日志和攻击记录删除后会情况重新创建一个新的日志文件": {
		en: "Main log database file storing access logs and attack records; after deletion it is recreated as a new log file",
		ru: "Основная база журналов: журналы доступа и записи атак; после удаления создаётся новый файл журнала",
	},
	"日志数据库文件，存储访问日志和攻击记录": {
		en: "Log database file storing access logs and attack records",
		ru: "База журналов: журналы доступа и записи атак",
	},
	"数据库备份文件": {
		en: "Database backup file",
		ru: "Файл резервной копии базы данных",
	},
	"OWASP规则集文件": {
		en: "OWASP rule set file",
		ru: "Файл набора правил OWASP",
	},
	"验证码相关文件": {
		en: "CAPTCHA related file",
		ru: "Файл, связанный с CAPTCHA",
	},
	"SSL证书文件": {
		en: "SSL certificate file",
		ru: "Файл SSL-сертификата",
	},
	"虚拟主机配置文件": {
		en: "Virtual host configuration file",
		ru: "Файл конфигурации виртуального хоста",
	},
	"系统日志文件": {
		en: "System log file",
		ru: "Файл системного журнала",
	},
	"缓存文件": {
		en: "Cache file",
		ru: "Файл кэша",
	},
	"临时文件": {
		en: "Temporary file",
		ru: "Временный файл",
	},
	"IP地理位置数据库": {
		en: "IP geolocation database",
		ru: "База геолокации IP",
	},
	"GeoIP数据库文件": {
		en: "GeoIP database file",
		ru: "Файл базы GeoIP",
	},
	"数据文件": {
		en: "Data file",
		ru: "Файл данных",
	},
}

func localizeFileDescription(lang, raw string) string {
	lang = i18n.NormalizeLang(lang)
	if lang == "zh_CN" {
		return raw
	}
	tr, ok := fileDescriptionTranslations[raw]
	if !ok {
		return raw
	}
	if lang == "ru_RU" {
		return tr.ru
	}
	return tr.en
}

func localizeDataFilesCache(lang string, cache dataFilesCache) dataFilesCache {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return cache
	}
	out := dataFilesCache{
		Files: make([]FileInfo, len(cache.Files)),
		Total: cache.Total,
	}
	for idx, f := range cache.Files {
		f.Description = localizeFileDescription(lang, f.Description)
		out.Files[idx] = f
	}
	return out
}
