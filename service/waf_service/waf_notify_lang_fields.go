package waf_service

import (
	"SamWaf/common/i18n"
	"fmt"
	"strings"
	"unicode"
)

// Хелперы локализации «сырых» системных полей уведомлений (OperaType, RuleInfo,
// AttackType, Location, LastLocation, Ip и т.п.). Продюсеры пишут их по-китайски,
// поэтому на en_US/ru_RU любая такая строка обязана выйти без unicode.Han.
// Сами переводы загружаются из embedded YAML (data/notify_i18n/).

func hasHanNotify(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

// NormalizeNotifyChannelLang нормализует язык канала: "" -> "", zh/zh_CN -> zh_CN,
// en/en_US -> en_US, ru/ru_RU -> ru_RU. ok=false для неподдерживаемого непустого значения.
func NormalizeNotifyChannelLang(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", true
	}
	switch strings.ToLower(strings.ReplaceAll(s, "-", "_")) {
	case "zh", "zh_cn":
		return "zh_CN", true
	case "en", "en_us":
		return "en_US", true
	case "ru", "ru_ru":
		return "ru_RU", true
	}
	return "", false
}

// notifyRuleLabel локализует заголовок правила WAF; нераспознанный Han остаётся как есть.
func notifyRuleLabel(lang, raw string) string {
	if strings.TrimSpace(raw) == "" {
		return raw
	}
	lang = i18n.NormalizeLang(lang)
	base := strings.TrimSpace(raw)
	if strings.HasSuffix(base, ",") {
		base = strings.TrimSpace(strings.TrimSuffix(base, ","))
	}
	if lang == "zh_CN" || !hasHanNotify(base) {
		return base
	}
	segs := strings.Split(base, " / ")
	for i := range segs {
		segs[i] = notifyTranslateRulePart(strings.TrimSpace(segs[i]), lang)
	}
	return strings.Join(segs, " / ")
}

func notifyStripRulePrefix(s, prefix string) (string, bool) {
	if prefix == "" || !strings.HasPrefix(s, prefix) {
		return "", false
	}
	rest := s[len(prefix):]
	if rest != "" {
		switch []rune(rest)[0] {
		case ':', '：', ' ', '(', '（':
		default:
			return "", false
		}
	}
	rest = strings.TrimSpace(rest)
	rest = strings.TrimLeft(rest, ":：")
	return strings.TrimSpace(rest), true
}

func notifyTranslateRulePart(s, lang string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if strings.HasPrefix(strings.ToUpper(s), "OWASP:") {
		out := s
		for _, key := range []string{"引擎内置拦截", "请求体超限"} {
			if pair, ok := notifyI18n.rules.RuleTerms[key]; ok {
				out = strings.ReplaceAll(out, "("+key+")", "("+pickNotifyPair(lang, key, pair)+")")
				out = strings.ReplaceAll(out, "（"+key+"）", "("+pickNotifyPair(lang, key, pair)+")")
			}
		}
		return out
	}
	if pair, ok := notifyI18n.rules.RuleTerms[s]; ok {
		return pickNotifyPair(lang, s, pair)
	}
	if out, ok := notifyRuleLocalizedLookup(lang, s); ok {
		return out
	}
	for _, pe := range notifyI18n.rules.TailPrefixes {
		if rest, ok := notifyStripRulePrefix(s, pe.Zh); ok {
			label := pickNotifyTri(lang, pe)
			if rest == "" {
				return label
			}
			return label + ": " + rest
		}
	}
	return s
}

func notifyRuleLocalizedLookup(lang, s string) (string, bool) {
	key := notifyNormKey(s)
	for zh, pair := range notifyI18n.rules.RuleTerms {
		if notifyNormKey(pair.En) == key || notifyNormKey(pair.Ru) == key {
			return pickNotifyPair(lang, zh, pair), true
		}
	}
	return "", false
}

// localizeNotifyOperaType локализует OperaType системных уведомлений.
func localizeNotifyOperaType(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || raw == "" || !hasHanNotify(raw) {
		return raw
	}
	s := strings.TrimSpace(raw)
	if pair, ok := notifyI18n.fields.OperaType[s]; ok {
		return pickNotifyPair(lang, s, pair)
	}
	return localizeNotifyFreeText(lang, raw)
}

// localizeNotifyRuleInfo локализует RuleInfo/AttackType: системные подписи и
// label-словарь. Пользовательский хвост правила сохраняется дословно.
func localizeNotifyRuleInfo(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || raw == "" || !hasHanNotify(raw) {
		return raw
	}
	s := strings.TrimSpace(raw)
	for _, p := range notifyI18n.fields.TamperRulePrefixes {
		if strings.HasPrefix(s, p.Zh) {
			label := pickNotifyTri(lang, p)
			rest := strings.TrimSpace(s[len(p.Zh):])
			rest = strings.TrimSpace(strings.TrimLeft(rest, ":："))
			if rest == "" {
				return label
			}
			return label + ": " + rest
		}
	}
	out := strings.TrimSpace(notifyRuleLabel(lang, s))
	if !hasHanNotify(out) {
		return out
	}
	if pair, ok := notifyI18n.fields.RuleSystem[out]; ok {
		return pickNotifyPair(lang, out, pair)
	}
	if pair, ok := notifyI18n.fields.RuleSystem[s]; ok {
		return pickNotifyPair(lang, s, pair)
	}
	if idx := strings.IndexAny(out, ":："); idx > 0 {
		head := strings.TrimSpace(out[:idx])
		tail := strings.TrimSpace(out[idx+1:])
		if head != "" && tail != "" {
			if !hasHanNotify(head) {
				return head + ": " + tail
			}
			if headOut, ok := localizeNotifyRuleHead(lang, head); ok {
				return headOut + ": " + tail
			}
		}
	}
	return out
}

func localizeNotifyRuleHead(lang, head string) (string, bool) {
	key := strings.TrimSpace(head)
	if pair, ok := notifyI18n.fields.RuleHead[key]; ok {
		return pickNotifyPair(lang, key, pair), true
	}
	out := strings.TrimSpace(notifyRuleLabel(lang, head))
	if out != "" && !hasHanNotify(out) {
		return out, true
	}
	return "", false
}

func localizeNotifyServer(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || raw == "" {
		return raw
	}
	if strings.TrimSpace(raw) == "未命名服务器" {
		if pair, ok := notifyI18n.fields.FieldExact["未命名服务器"]; ok {
			return pickNotifyPair(lang, "未命名服务器", pair)
		}
	}
	return raw
}

// localizeNotifyOperaCnt локализует системное содержимое операции; неизвестное
// значение — пользовательское имя правила/операции, сохраняется дословно.
func localizeNotifyOperaCnt(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || raw == "" || !hasHanNotify(raw) {
		return raw
	}
	if out, ok := localizeNotifyKnownSystem(lang, raw); ok {
		return out
	}
	return raw
}

func notifyPlaceholderLabel(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || raw == "" {
		return raw
	}
	if pair, ok := notifyI18n.geo.Placeholders[raw]; ok {
		return pickNotifyPair(lang, raw, pair)
	}
	return raw
}

func notifyIsLANName(raw string) bool {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "LAN", "PRIVATE":
		return true
	}
	switch notifyNormKey(raw) {
	case notifyNormKey("内网"), notifyNormKey("内网IP"), notifyNormKey("local network"), notifyNormKey("локальная сеть"):
		return true
	}
	return false
}

func notifyCountryName(lang, iso2 string) string {
	lang = i18n.NormalizeLang(lang)
	raw := strings.TrimSpace(iso2)
	if raw == "" {
		return ""
	}
	upper := strings.ToUpper(raw)
	if upper == "LAN" || upper == "PRIVATE" {
		return notifyPlaceholderLabel(lang, "内网")
	}
	tr, ok := notifyI18n.geo.Countries[upper]
	if !ok {
		return raw
	}
	name := pickNotifyTri(lang, tr)
	if name == "" {
		return raw
	}
	return name
}

func notifyCountryCodeFromName(rawName string) string {
	trimmed := strings.TrimSpace(rawName)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) == 2 {
		upper := strings.ToUpper(trimmed)
		if _, ok := notifyI18n.geo.Countries[upper]; ok {
			return upper
		}
	}
	if notifyIsLANName(trimmed) {
		return "LAN"
	}
	return notifyI18n.countryByKey[notifyNormKey(trimmed)]
}

func notifyKnownRegionLabel(lang, raw string) string {
	lang = i18n.NormalizeLang(lang)
	if raw == "" || lang == "zh_CN" {
		return raw
	}
	if out := notifyPlaceholderLabel(lang, raw); out != raw {
		return out
	}
	if tr, ok := notifyI18n.regionByKey[notifyNormKey(raw)]; ok {
		return pickNotifyTri(lang, tr)
	}
	if code := notifyCountryCodeFromName(raw); code != "" {
		return notifyCountryName(lang, code)
	}
	return raw
}

func notifyGeoDetailLabel(lang, raw string) string {
	if raw == "" {
		return raw
	}
	lang = i18n.NormalizeLang(lang)
	if lang == "zh_CN" {
		return raw
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return raw
	}
	switch s {
	case "中国", "中华人民共和国":
		return notifyCountryName(lang, "CN")
	}
	key := notifyNormKey(s)
	if tr, ok := notifyI18n.regionByKey[key]; ok {
		return pickNotifyTri(lang, tr)
	}
	if pair, ok := notifyI18n.ispByKey[key]; ok {
		return pickNotifyPair(lang, s, pair)
	}
	for _, cand := range []string{s, strings.TrimSuffix(s, "市"), strings.TrimSuffix(s, "县")} {
		if cand == "" {
			continue
		}
		if pair, ok := notifyI18n.placeByKey[notifyNormKey(cand)]; ok {
			return pickNotifyPair(lang, cand, pair)
		}
	}
	if out := notifyPlaceholderLabel(lang, raw); out != raw {
		return out
	}
	if hasHanNotify(s) {
		return ""
	}
	return raw
}

func localizeNotifyGeoToken(lang, tok string) string {
	tok = strings.Trim(tok, "[]（）() \t")
	if tok == "" {
		return ""
	}
	if code := notifyCountryCodeFromName(tok); code != "" {
		if v := notifyCountryName(lang, code); v != "" && !hasHanNotify(v) {
			return v
		}
	}
	if v := notifyKnownRegionLabel(lang, tok); v != "" && v != tok && !hasHanNotify(v) {
		return v
	}
	if v := notifyGeoDetailLabel(lang, tok); v != "" && !hasHanNotify(v) {
		return v
	}
	if !hasHanNotify(tok) {
		return tok
	}
	return ""
}

// localizeNotifyLocation локализует строку GeoIP вида «[中国 华东 浙江省 杭州市 电信]».
func localizeNotifyLocation(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || strings.TrimSpace(raw) == "" || !hasHanNotify(raw) {
		return raw
	}
	s := strings.TrimSpace(raw)
	tokens := strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == '，' || r == '、'
	})
	parts := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		tok = strings.Trim(tok, "[]（）() \t")
		if tok == "" {
			continue
		}
		if v := localizeNotifyGeoToken(lang, tok); v != "" {
			parts = append(parts, v)
		}
	}
	if len(parts) == 0 {
		return notifyText("common.unknown", lang)
	}
	out := strings.Join(parts, " ")
	if hasHanNotify(out) {
		return notifyText("common.unknown", lang)
	}
	return out
}

// localizeNotifyIPForLang локализует «1.2.3.4 ([中国 浙江省 杭州市 电信])»:
// IP до '(' сохраняется, содержимое скобок — как GeoIP-область.
func localizeNotifyIPForLang(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || raw == "" || !hasHanNotify(raw) {
		return raw
	}
	if idx := strings.IndexAny(raw, "(（"); idx >= 0 {
		head := strings.TrimSpace(raw[:idx])
		content := raw[idx+1:]
		if closeIdx := strings.IndexAny(content, ")）"); closeIdx >= 0 {
			content = content[:closeIdx]
		}
		loc := localizeNotifyLocation(lang, strings.TrimSpace(content))
		if strings.TrimSpace(loc) == "" {
			loc = notifyText("common.unknown", lang)
		}
		if head == "" {
			return "(" + loc + ")"
		}
		return head + " (" + loc + ")"
	}
	return localizeNotifyLocation(lang, raw)
}

func formatIPWithLocationForLang(lang, ip, location string) string {
	ip = localizeNotifyIPForLang(lang, ip)
	loc := strings.TrimSpace(localizeNotifyLocation(lang, location))
	if loc == "" {
		return ip
	}
	return fmt.Sprintf("%s (%s)", ip, loc)
}

// localizeParensGeoTokens локализует китайские GeoIP-вставки в скобках внутри строки.
func localizeParensGeoTokens(lang, s string) string {
	open := strings.IndexAny(s, "(（")
	if open < 0 {
		return s
	}
	rest := s[open+1:]
	closeRel := strings.IndexAny(rest, ")）")
	if closeRel < 0 {
		return s
	}
	content := rest[:closeRel]
	if hasHanNotify(content) {
		loc := localizeNotifyLocation(lang, content)
		return s[:open] + "(" + loc + ")" + localizeParensGeoTokens(lang, rest[closeRel+1:])
	}
	prefixLen := open + 1 + closeRel + 1
	return s[:prefixLen] + localizeParensGeoTokens(lang, s[prefixLen:])
}

// localizeNotifyKnownSystem пробует точное совпадение, реальный шаблон
// продюсера или системный префикс; ok=false — текст не распознан.
func localizeNotifyKnownSystem(lang, raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if pair, ok := notifyI18n.fields.FieldExact[s]; ok {
		return pickNotifyPair(lang, s, pair), true
	}
	if pair, ok := notifyI18n.fields.FieldExact[raw]; ok {
		return pickNotifyPair(lang, raw, pair), true
	}
	for _, tpl := range notifyI18n.producerTemplates {
		if tpl.pattern.MatchString(s) {
			repl := tpl.en
			if notifyLangKey(lang) == "ru" {
				repl = tpl.ru
			}
			return tpl.pattern.ReplaceAllString(s, repl), true
		}
	}
	for _, pe := range notifyI18n.fields.FieldPrefixes {
		if !strings.HasPrefix(s, pe.Zh) {
			continue
		}
		label := pickNotifyTri(lang, pe)
		rest := strings.TrimSpace(s[len(pe.Zh):])
		rest = localizeParensGeoTokens(lang, rest)
		if rest == "" {
			return strings.TrimSpace(label), true
		}
		if !hasHanNotify(rest) {
			return joinNotifyLabelRest(label, rest), true
		}
		if restOut, ok := localizeNotifyKnownSystem(lang, rest); ok {
			return joinNotifyLabelRest(label, restOut), true
		}
		return joinNotifyLabelRest(label, notifyNeutralFallbackForLang(lang, rest)), true
	}
	return "", false
}

func joinNotifyLabelRest(label, rest string) string {
	label = strings.TrimSpace(label)
	rest = strings.TrimSpace(rest)
	if label == "" {
		return rest
	}
	if rest == "" {
		return label
	}
	return label + " " + rest
}

// notifyNeutralFallbackForLang — нейтральная метка события для нераспознанного
// системного Han-текста; никогда не «неудача».
func notifyNeutralFallbackForLang(lang, raw string) string {
	label := notifyText("fallback.event_label", lang)
	tokens := notifyNonHanTokens(localizeParensGeoTokens(lang, raw))
	if len(tokens) == 0 {
		return label
	}
	return label + ": " + strings.Join(tokens, " ")
}

func notifyNonHanTokens(s string) []string {
	isSep := func(r rune) bool {
		if unicode.Is(unicode.Han, r) || unicode.IsSpace(r) {
			return true
		}
		switch r {
		case '，', '。', '：', '；', '、', '（', '）', '【', '】', '「', '」', '！', '？', '“', '”', '‘', '’':
			return true
		}
		return false
	}
	fields := strings.FieldsFunc(s, isSep)
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.Trim(f, " \t\r\n:;,.")
		if f == "" {
			continue
		}
		hasALNUM := false
		for _, r := range f {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				hasALNUM = true
				break
			}
		}
		if hasALNUM {
			out = append(out, f)
		}
	}
	return out
}

// localizeNotifyFreeText — best-effort локализация свободного системного текста.
func localizeNotifyFreeText(lang, raw string) string {
	if notifyLangKey(lang) == "zh" || raw == "" || !hasHanNotify(raw) {
		return raw
	}
	if out, ok := localizeNotifyKnownSystem(lang, raw); ok {
		return out
	}
	return notifyNeutralFallbackForLang(lang, raw)
}

// localizeNotifyVars локализует системные поля в map переменных шаблона события.
func localizeNotifyVars(vars map[string]string, lang string) {
	if vars == nil || notifyLangKey(lang) == "zh" {
		return
	}
	for k, v := range vars {
		switch k {
		case "OperaType":
			vars[k] = localizeNotifyOperaType(lang, v)
		case "RuleInfo", "AttackType":
			vars[k] = localizeNotifyRuleInfo(lang, v)
		case "Location", "LastLocation":
			vars[k] = localizeNotifyLocation(lang, v)
		case "Ip", "LastIp":
			vars[k] = localizeNotifyIPForLang(lang, v)
		case "Server", "ServerName":
			vars[k] = localizeNotifyServer(lang, v)
		case "OperaCnt":
			vars[k] = localizeNotifyOperaCnt(lang, v)
		case "EventName", "Message", "Reason", "ErrorType", "ErrorMsg":
			vars[k] = localizeNotifyFreeText(lang, v)
		}
	}
}
