package api

import (
	"SamWaf/common/i18n"
	"SamWaf/model/response"
	"strings"
)

// localizeDiagnosticDBName переводит системную метку БД в снимке диагностики,
// сохраняя суффикс/динамическую часть (например имя файла) как есть.
func localizeDiagnosticDBName(lang, raw string) string {
	lang = i18n.NormalizeLang(lang)
	if lang == "zh_CN" || raw == "" {
		return raw
	}
	ru := lang == "ru_RU"
	switch raw {
	case "主数据库(Core)":
		if ru {
			return "Основная БД (Core)"
		}
		return "Main DB (Core)"
	case "日志数据库(Log)":
		if ru {
			return "Журналы (Log)"
		}
		return "Logs (Log)"
	case "统计数据库(Stats)":
		if ru {
			return "Статистика (Stats)"
		}
		return "Stats DB (Stats)"
	}
	const customPrefix = "自定义日志数据库("
	if strings.HasPrefix(raw, customPrefix) {
		rest := strings.TrimPrefix(raw, customPrefix)
		if idx := strings.Index(rest, ")"); idx >= 0 {
			inside, tail := rest[:idx], rest[idx+1:]
			if ru {
				return "Пользовательские журналы (" + inside + ")" + tail
			}
			return "Custom logs DB (" + inside + ")" + tail
		}
	}
	return raw
}

func localizeDiagnosticSnapshot(lang string, snap response.WafDiagnosticSnapshot) response.WafDiagnosticSnapshot {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return snap
	}
	if len(snap.Databases) == 0 {
		return snap
	}
	dbs := make([]response.WafDiagnosticDbInfo, len(snap.Databases))
	for idx, db := range snap.Databases {
		db.Name = localizeDiagnosticDBName(lang, db.Name)
		dbs[idx] = db
	}
	snap.Databases = dbs
	return snap
}
