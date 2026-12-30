package api

import (
	"SamWaf/common/i18n"
	"SamWaf/model"
)

func localizeAccessSessionsForAPI(lang string, list []model.AccessSession) []model.AccessSession {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return list
	}
	out := make([]model.AccessSession, len(list))
	for i, row := range list {
		row.Country = localizeGeoCountryWithCode(lang, row.Country, "")
		row.City = i18n.GeoDetailLabel(lang, row.City)
		out[i] = row
	}
	return out
}

func localizeSecurityAuditLogsForAPI(lang string, list []model.SecurityAuditLog) []model.SecurityAuditLog {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return list
	}
	out := make([]model.SecurityAuditLog, len(list))
	for i, row := range list {
		row.Country = localizeGeoCountryWithCode(lang, row.Country, "")
		row.City = i18n.GeoDetailLabel(lang, row.City)
		out[i] = row
	}
	return out
}
