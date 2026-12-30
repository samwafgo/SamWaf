package wafmangeweb

import (
	"SamWaf/global"
	"html/template"
	"strings"
)

// emergencyPageLangFromAcceptLanguage maps Accept-Language to a whitelisted
// emergency page language ("zh" | "en" | "ru"); empty/unknown falls back to zh.
func emergencyPageLangFromAcceptLanguage(acceptLanguage string) string {
	return global.PublicPageLangFromAcceptLanguage(acceptLanguage)
}

// emergencyPageLangWhitelist keeps only zh/en/ru, falling back to zh.
func emergencyPageLangWhitelist(lang string) string {
	switch lang {
	case "zh", "en", "ru":
		return lang
	}
	return "zh"
}

// renderEmergencyPage injects the secret emergency path and the whitelisted
// page language into the embedded emergency page template.
func renderEmergencyPage(emergencyPath, lang string) string {
	// {{EMERGENCY_PATH}} подставляется внутрь JS-литерала '...': экранируем,
	// чтобы кавычка/обратный слэш/</script> в пути не сломали скрипт.
	page := strings.ReplaceAll(emergencyPageHTML, "{{EMERGENCY_PATH}}", template.JSEscapeString(emergencyPath))
	return strings.ReplaceAll(page, "{{EMERGENCY_LANG}}", emergencyPageLangWhitelist(lang))
}
