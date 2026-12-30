package i18n

import (
	"sort"
	"strings"
)

var localNetworkNames = []string{"内网", "Local network", "Локальная сеть"}

func isLANName(raw string) bool {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "LAN", "PRIVATE":
		return true
	}
	switch countryNameKey(raw) {
	case countryNameKey("内网"), countryNameKey("内网IP"), countryNameKey("local network"), countryNameKey("локальная сеть"):
		return true
	}
	return false
}

// CountryName возвращает локализованное название страны по ISO-2 коду.
// Специальные коды "LAN"/"PRIVATE" дают локальную сеть. Неизвестный код
// возвращается как есть (trim).
func CountryName(lang string, iso2 string) string {
	lang = NormalizeLang(lang)
	raw := strings.TrimSpace(iso2)
	if raw == "" {
		return ""
	}
	upper := strings.ToUpper(raw)
	if upper == "LAN" || upper == "PRIVATE" {
		switch lang {
		case langEN:
			return localNetworkNames[1]
		case langRU:
			return localNetworkNames[2]
		default:
			return localNetworkNames[0]
		}
	}
	disp, ok := countryNames[upper]
	if !ok {
		return raw
	}
	var name string
	switch lang {
	case langEN:
		name = disp.En
	case langRU:
		name = disp.Ru
	default:
		name = disp.Zh
	}
	if name == "" {
		return raw
	}
	return name
}

// CountryCodeFromName распознаёт ISO-2 код (assigned), локальную сеть и
// названия стран на zh/en/ru. Неизвестное или агрегат -> "".
func CountryCodeFromName(rawName string) string {
	trimmed := strings.TrimSpace(rawName)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) == 2 {
		upper := strings.ToUpper(trimmed)
		if _, ok := assignedISOCodes[upper]; ok {
			return upper
		}
	}
	if isLANName(trimmed) {
		return "LAN"
	}
	return countryNameIndex[countryNameKey(trimmed)]
}

// CountryFilterValues возвращает все известные написания страны для SQL IN.
func CountryFilterValues(isoOrName string) []string {
	code := CountryCodeFromName(isoOrName)
	if code == "" {
		return nil
	}
	if code == "LAN" {
		out := make([]string, len(localNetworkNames))
		copy(out, localNetworkNames)
		return out
	}
	disp := countryNames[code]
	out := make([]string, 0, 8)
	seen := map[string]struct{}{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	add(code)
	add(disp.En)
	add(disp.Zh)
	add(disp.Ru)
	aliases := append([]string(nil), countryAliasNames[code]...)
	sort.Strings(aliases)
	for _, a := range aliases {
		add(a)
	}
	orig := strings.TrimSpace(isoOrName)
	if orig != "" && !strings.EqualFold(orig, code) {
		add(orig)
	}
	return out
}

type regionTranslation struct {
	Zh       string
	En       string
	Ru       string
	Variants []string
}

var regionTranslations = []regionTranslation{
	{Zh: "欧洲", En: "Europe", Ru: "Европа", Variants: []string{"欧洲", "歐洲", "Europe", "Европа"}},
	{Zh: "亚太地区", En: "Asia-Pacific", Ru: "Азиатско-Тихоокеанский регион", Variants: []string{"亚太地区", "亞太地區", "亚太", "Asia-Pacific", "Asia Pacific", "APAC", "Азиатско-Тихоокеанский регион", "АТР"}},
	{Zh: "北美洲", En: "North America", Ru: "Северная Америка", Variants: []string{"北美洲", "North America", "Северная Америка"}},
	{Zh: "南美洲", En: "South America", Ru: "Южная Америка", Variants: []string{"南美洲", "South America", "Южная Америка"}},
	{Zh: "非洲", En: "Africa", Ru: "Африка", Variants: []string{"非洲", "Africa", "Африка"}},
	{Zh: "大洋洲", En: "Oceania", Ru: "Океания", Variants: []string{"大洋洲", "Oceania", "Океания"}},
	{Zh: "亚洲", En: "Asia", Ru: "Азия", Variants: []string{"亚洲", "亞洲", "Asia", "Азия"}},
	{Zh: "中东", En: "Middle East", Ru: "Ближний Восток", Variants: []string{"中东", "中東", "Middle East", "Ближний Восток"}},
	{Zh: "其他", En: "Other", Ru: "Другое", Variants: []string{"其他", "其它", "Other", "Другое"}},
	{Zh: "未知", En: "Unknown", Ru: "Неизвестно", Variants: []string{"未知", "Unknown", "Неизвестно"}},
}

var regionTranslationIndex = func() map[string]regionTranslation {
	index := make(map[string]regionTranslation)
	for _, entry := range regionTranslations {
		if len(entry.Variants) == 0 {
			entry.Variants = []string{entry.Zh, entry.En, entry.Ru}
		}
		for _, variant := range entry.Variants {
			index[countryNameKey(variant)] = entry
		}
	}
	return index
}()

// KnownRegionLabel локализует агрегаты регионов (Европа, Азиатско-Тихоокеанский
// регион и т.п.), а для ISO/названия страны отдаёт CountryName.
func KnownRegionLabel(lang string, raw string) string {
	lang = NormalizeLang(lang)
	if raw == "" {
		return ""
	}
	if lang == langZH {
		return raw
	}
	if out := PlaceholderLabel(lang, raw); out != raw {
		return out
	}
	if entry, ok := regionTranslationIndex[countryNameKey(raw)]; ok {
		if lang == langRU {
			return entry.Ru
		}
		return entry.En
	}
	if code := CountryCodeFromName(raw); code != "" {
		return CountryName(lang, code)
	}
	return raw
}
