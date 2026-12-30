package i18n

import (
	"strings"
	"unicode"
)

// ----- индексы (только чтение, строятся один раз в init) -----

var (
	ruleExactZhIndex        = map[string]trEntry{}
	ruleExactLocalizedIndex = map[string]trEntry{}
	specialByKey            = map[string]specialProtectionEntry{}
	specialSuffixByZh       = map[string]trEntry{}
	actionTermZhIndex       = map[string]trEntry{}
	actionLocalizedIndex    = map[string]string{}
	statusZhIndex           = map[string]trEntry{}
	guestZhIndex            = map[string]trEntry{}
	geoRegionIndex          = map[string]trEntry{}
	geoISPIndex             = map[string]trEntry{}
	geoPlaceExtraIndex      = map[string]trEntry{}
)

func init() {
	for _, e := range ruleTermEntries {
		ruleExactZhIndex[e.Zh] = e
		if e.En != "" {
			ruleExactLocalizedIndex[countryNameKey(e.En)] = e
		}
		if e.Ru != "" {
			ruleExactLocalizedIndex[countryNameKey(e.Ru)] = e
		}
	}
	for _, e := range specialProtectionEntries {
		specialByKey[strings.ToUpper(e.ID)] = e
		specialByKey[countryNameKey(e.Name.Zh)] = e
		specialByKey[countryNameKey(e.Name.En)] = e
		specialByKey[countryNameKey(e.Name.Ru)] = e
	}
	for _, e := range specialSuffixEntries {
		specialSuffixByZh[e.Zh] = e
	}
	for _, e := range actionTermEntries {
		actionTermZhIndex[e.Zh] = e
		actionLocalizedIndex[countryNameKey(e.En)] = e.Zh
		actionLocalizedIndex[countryNameKey(e.Ru)] = e.Zh
	}
	for _, e := range statusTermEntries {
		statusZhIndex[e.Zh] = e
	}
	for _, e := range guestTermEntries {
		guestZhIndex[e.Zh] = e
	}
	for _, e := range geoRegions {
		geoRegionIndex[countryNameKey(e.Zh)] = e
		geoRegionIndex[countryNameKey(e.En)] = e
		geoRegionIndex[countryNameKey(e.Ru)] = e
		for _, v := range geoRegionVariants[e.Zh] {
			geoRegionIndex[countryNameKey(v)] = e
		}
	}
	for _, e := range geoISPs {
		geoISPIndex[countryNameKey(e.Zh)] = e
	}
	for k, e := range geoPlaceExtraEntries {
		geoPlaceExtraIndex[countryNameKey(k)] = e
	}
}

func pickTr(e trEntry, lang string) string {
	switch lang {
	case langEN:
		if e.En != "" {
			return e.En
		}
		return e.Zh
	case langRU:
		if e.Ru != "" {
			return e.Ru
		}
		if e.En != "" {
			return e.En
		}
		return e.Zh
	default:
		return e.Zh
	}
}

func hasHanLabel(s string) bool {
	for _, r := range s {
		if (r >= 0x3400 && r <= 0x4dbf) || (r >= 0x4e00 && r <= 0x9fff) || (r >= 0xf900 && r <= 0xfaff) {
			return true
		}
	}
	return false
}

// trimRuleTrailingComma повторяет cleanValue фронта: trim + снять одну хвостовую запятую.
func trimRuleTrailingComma(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, ",") {
		s = strings.TrimSpace(strings.TrimSuffix(s, ","))
	}
	return s
}

// stripRulePrefix как stripPrefix во фронте: префикс только если следом конец строки
// или разделитель (:, ：, пробел, скобки). Возвращает хвост без ведущих разделителей.
func stripRulePrefix(s, prefix string) (string, bool) {
	if prefix == "" || !strings.HasPrefix(s, prefix) {
		return "", false
	}
	rest := s[len(prefix):]
	if rest != "" {
		r := []rune(rest)[0]
		switch r {
		case ':', '：', ' ', '(', '（':
		default:
			return "", false
		}
	}
	rest = strings.TrimSpace(rest)
	rest = strings.TrimLeft(rest, ":：")
	return strings.TrimSpace(rest), true
}

func stripAnyRulePrefix(s string, prefixes ...string) (string, bool) {
	for _, p := range prefixes {
		if p == "" {
			continue
		}
		if rest, ok := stripRulePrefix(s, p); ok {
			return rest, true
		}
	}
	return "", false
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// ----- RuleLabel -----

// RuleLabel локализует сохранённый заголовок правила WAF (RULE/Title).
// zh_CN возвращает исходник без изменений (кроме склеенной хвостовой запятой).
func RuleLabel(lang, raw string) string {
	if strings.TrimSpace(raw) == "" {
		return raw
	}
	lang = NormalizeLang(lang)
	base := trimRuleTrailingComma(raw)
	if lang == langZH {
		return base
	}
	if !hasHanLabel(base) {
		return base
	}
	segs := strings.Split(base, " / ")
	for i := range segs {
		segs[i] = translateRulePartWithMulti(strings.TrimSpace(segs[i]), lang)
	}
	return strings.Join(segs, " / ")
}

// translateRulePartWithMulti переводит склеенные движком правила ("R1,R2"):
// сначала пробует строку целиком (префиксные метки с пользовательским хвостом
// не режутся), и только если целиком она не распознана — переводит части.
func translateRulePartWithMulti(s, lang string) string {
	whole := translateRulePart(s, lang)
	if whole != s || !strings.Contains(s, ",") {
		return whole
	}
	pieces := strings.Split(s, ",")
	out := make([]string, 0, len(pieces))
	for _, p := range pieces {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, translateRulePart(t, lang))
		}
	}
	if len(out) == 0 {
		return whole
	}
	return strings.Join(out, ", ")
}

func translateRulePart(s, lang string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if strings.HasPrefix(strings.ToUpper(s), "OWASP:") {
		out := s
		for _, suffix := range []trEntry{
			{"引擎内置拦截", "Built-in engine block", "Встроенная блокировка движка"},
			{"请求体超限", "Request body too large", "Превышен размер тела запроса"},
		} {
			out = strings.ReplaceAll(out, "("+suffix.Zh+")", "("+pickTr(suffix, lang)+")")
			out = strings.ReplaceAll(out, "（"+suffix.Zh+"）", "("+pickTr(suffix, lang)+")")
		}
		return out
	}
	if e, ok := ruleExactZhIndex[s]; ok {
		return pickTr(e, lang)
	}
	if e, ok := ruleExactLocalizedIndex[countryNameKey(s)]; ok {
		// уже локализованная подпись (повторный вызов)
		return pickTr(e, lang)
	}
	if rest, ok := stripAnyRulePrefix(s, "专项防护", "Special protection", "Специальная защита"); ok {
		return translateSpecial(rest, lang)
	}
	for _, e := range tailPrefixEntries {
		if rest, ok := stripAnyRulePrefix(s, e.Zh, e.En, e.Ru); ok {
			label := pickTr(e, lang)
			if rest == "" {
				return label
			}
			return label + ": " + rest
		}
	}
	// 观察模式:переводим вложенное правило, "疑似" сохраняем шаблоном.
	if rest, ok := stripAnyRulePrefix(s, "观察模式", "Watch mode", "Режим наблюдения"); ok {
		label := pickTr(trEntry{"观察模式", "Watch mode", "Режим наблюдения"}, lang)
		if rest == "" {
			return label
		}
		if strings.HasPrefix(rest, "疑似") {
			inner := translateRulePart(strings.TrimSpace(strings.TrimPrefix(rest, "疑似")), lang)
			return label + ": " + suspectedLabel(inner, lang)
		}
		for _, p := range []struct{ zh, loc string }{
			{"疑似", "Suspected"}, {"Suspected", "Suspected"}, {"Подозрение", "Подозрение"},
		} {
			if r2, ok := stripRulePrefix(rest, p.zh); ok && r2 != "" {
				return label + ": " + suspectedLabel(translateRulePart(r2, lang), lang)
			}
		}
		return label + ": " + translateRulePart(rest, lang)
	}
	if rest, ok := stripAnyRulePrefix(s, "AI检测", "AI detection", "Обнаружение AI"); ok {
		label := pickTr(trEntry{"AI检测", "AI detection", "Обнаружение AI"}, lang)
		if rest == "" {
			return label
		}
		if hasHanLabel(rest) {
			return label + ": " + translateRulePart(rest, lang)
		}
		return label + ": " + rest
	}
	if rest, ok := stripAnyRulePrefix(s, "静态文件安全检查", "Static file security check", "Проверка безопасности статических файлов"); ok {
		label := pickTr(trEntry{"静态文件安全检查", "Static file security check", "Проверка безопасности статических файлов"}, lang)
		if rest == "" {
			return label
		}
		if e, ok := ruleExactZhIndex[rest]; ok {
			return label + ": " + pickTr(e, lang)
		}
		if e, ok := ruleExactLocalizedIndex[countryNameKey(rest)]; ok {
			return label + ": " + pickTr(e, lang)
		}
		return label + ": " + rest
	}
	if rest, ok := stripAnyRulePrefix(s, "图形验证码行为校验未通过", "CAPTCHA behavior check failed", "Проверка поведения CAPTCHA не пройдена"); ok {
		label := pickTr(trEntry{"图形验证码行为校验未通过", "CAPTCHA behavior check failed", "Проверка поведения CAPTCHA не пройдена"}, lang)
		if rest == "" {
			return label
		}
		if e, ok := ruleExactZhIndex[rest]; ok {
			return label + ": " + pickTr(e, lang)
		}
		if e, ok := ruleExactLocalizedIndex[countryNameKey(rest)]; ok {
			return label + ": " + pickTr(e, lang)
		}
		return label + ": " + rest
	}
	if rest, ok := stripAnyRulePrefix(s, "RCE"); ok {
		if rest == "" {
			return "RCE"
		}
		name := rest
		if e, ok := ruleExactZhIndex[rest]; ok {
			name = pickTr(e, lang)
		} else if e, ok := ruleExactLocalizedIndex[countryNameKey(rest)]; ok {
			name = pickTr(e, lang)
		} else if hasHanLabel(rest) {
			name = translateRulePart(rest, lang)
		}
		return "RCE: " + name
	}
	return s
}

func suspectedLabel(inner, lang string) string {
	switch lang {
	case langEN:
		return "Suspected: " + inner
	case langRU:
		return "Подозрение: " + inner
	default:
		return "疑似" + inner
	}
}

func translateSpecial(rest, lang string) string {
	label := pickTr(trEntry{"专项防护", "Special protection", "Специальная защита"}, lang)
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return label
	}
	base, suffixZh := splitSpecialSuffix(rest)
	if lang == langZH {
		return "专项防护:" + rest
	}
	name := base
	if e, ok := specialEntryForBase(base); ok {
		name = pickTr(e.Name, lang)
	}
	suffix := ""
	if suffixZh != "" {
		if e, ok := specialSuffixByZh[suffixZh]; ok {
			suffix = "(" + pickTr(e, lang) + ")"
		}
	}
	if name == "" {
		return label + suffix
	}
	return label + ": " + name + suffix
}

// specialEntryForBase ищет спецправило по полному ключу или по ведущему ID в формате "ID shortName".
func specialEntryForBase(base string) (specialProtectionEntry, bool) {
	if e, ok := findSpecial(base); ok {
		return e, true
	}
	trimmed := strings.TrimSpace(base)
	if idx := strings.IndexAny(trimmed, " \t"); idx > 0 {
		idPart := strings.TrimSpace(trimmed[:idx])
		if e, ok := findSpecial(idPart); ok && strings.EqualFold(e.ID, idPart) {
			return e, true
		}
	}
	return specialProtectionEntry{}, false
}

func findSpecial(base string) (specialProtectionEntry, bool) {
	base = strings.TrimSpace(base)
	if base == "" {
		return specialProtectionEntry{}, false
	}
	if e, ok := specialByKey[strings.ToUpper(base)]; ok {
		return e, true
	}
	e, ok := specialByKey[countryNameKey(base)]
	return e, ok
}

func splitSpecialSuffix(rest string) (base, suffixZh string) {
	rest = strings.TrimSpace(rest)
	for _, pair := range []struct{ suffix, zh string }{
		{"(观察)", "观察"}, {"（观察）", "观察"},
		{"(脱敏)", "脱敏"}, {"（脱敏）", "脱敏"},
		{"(Observe)", "观察"}, {"(Наблюдение)", "观察"},
		{"(Masked)", "脱敏"}, {"(Маскирование)", "脱敏"},
		{" 观察", "观察"}, {" 脱敏", "脱敏"},
		{" Observe", "观察"}, {" Masked", "脱敏"},
		{" Наблюдение", "观察"}, {" Маскирование", "脱敏"},
	} {
		if strings.HasSuffix(rest, pair.suffix) {
			base = strings.TrimSpace(strings.TrimSuffix(rest, pair.suffix))
			if base != "" {
				return base, pair.zh
			}
		}
	}
	for _, pair := range []struct{ suffix, zh string }{{"观察", "观察"}, {"脱敏", "脱敏"}} {
		if strings.HasSuffix(rest, pair.suffix) {
			b := strings.TrimSpace(strings.TrimSuffix(rest, pair.suffix))
			if _, ok := findSpecial(b); ok && b != "" {
				return b, pair.zh
			}
		}
	}
	return rest, ""
}

// ----- RuleFilterValues / RuleFilterPrefix -----

// RuleFilterValues возвращает все варианты хранимых в SQLite значений RULE
// для сырого китайского значения, локализованной подписи или кода.
// Неизвестное значение -> []string{input} (точное совпадение).
func RuleFilterValues(input string) []string {
	raw := input
	s := strings.TrimSpace(input)
	if s == "" {
		return []string{input}
	}
	canonicalInput := trimRuleTrailingComma(s)
	if alias, ok := ruleCodeAliases[strings.ToLower(canonicalInput)]; ok {
		canonicalInput = alias
	}
	variants, ok := ruleStoredVariants(canonicalInput)
	if !ok {
		// Произвольное правило пользователя: движок склеивает описания с хвостовой
		// запятой ("My rule,"), поэтому фильтру нужны оба варианта.
		out := []string{raw}
		if s != raw {
			out = append(out, s)
		}
		if canonicalInput != "" && canonicalInput != raw && canonicalInput != s {
			out = append(out, canonicalInput)
		}
		if canonicalInput != "" && !strings.HasSuffix(canonicalInput, ",") {
			out = append(out, canonicalInput+",")
		}
		return dedupeStrings(out)
	}
	if s != canonicalInput {
		variants = append(variants, s)
	}
	if strings.HasSuffix(raw, ",") {
		variants = append(variants, raw)
	}
	return dedupeStrings(variants)
}

// RuleFilterPrefix возвращает префикс для LIKE 'prefix%' только для семейства
// без конкретного хвоста (например "OWASP:", "Special protection", "RCE").
func RuleFilterPrefix(input string) string {
	s := strings.TrimSpace(input)
	if s == "" {
		return ""
	}
	s = strings.TrimSpace(strings.TrimRight(s, ":： "))
	lower := strings.ToLower(s)
	if lower == "owasp" {
		return "OWASP:"
	}
	if lower == "rce" {
		return "RCE:"
	}
	families := []struct {
		zh     string
		prefix string
		names  []string
	}{
		{"专项防护", "专项防护:", []string{"专项防护", "Special protection", "Специальная защита"}},
		{"敏感词检测", "敏感词检测", []string{"敏感词检测", "Stop-word detected", "Обнаружено стоп-слово"}},
		{"自定义规则放行", "自定义规则放行", []string{"自定义规则放行", "Custom rule allow", "Разрешено пользовательским правилом"}},
		{"自定义规则记录", "自定义规则记录", []string{"自定义规则记录", "Custom rule log", "Запись пользовательского правила"}},
		{"触发CC防护规则", "触发CC防护规则", []string{"触发CC防护规则", "CC protection rule triggered", "Сработало правило защиты CC"}},
		{"CC人机验证", "CC人机验证", []string{"CC人机验证", "CC challenge", "Проверка CC"}},
		{"CC紧急模式", "CC紧急模式", []string{"CC紧急模式", "CC emergency mode", "Аварийный режим CC"}},
		{"CC观察", "CC观察", []string{"CC观察", "CC observation", "Наблюдение CC"}},
		{"威胁情报IP", "威胁情报IP", []string{"威胁情报IP", "Threat intelligence IP", "IP из базы угроз"}},
		{"观察模式", "观察模式", []string{"观察模式", "Watch mode", "Режим наблюдения"}},
		{"AI检测", "AI检测", []string{"AI检测", "AI detection", "Обнаружение AI"}},
		{"静态文件安全检查", "静态文件安全检查", []string{"静态文件安全检查", "Static file security check", "Проверка безопасности статических файлов"}},
		{"图形验证码行为校验未通过", "图形验证码行为校验未通过", []string{"图形验证码行为校验未通过", "CAPTCHA behavior check failed", "Проверка поведения CAPTCHA не пройдена"}},
		{"人机验证来源", "人机验证来源", []string{"人机验证来源", "CAPTCHA source", "Источник проверки"}},
	}
	for _, fam := range families {
		for _, name := range fam.names {
			if strings.EqualFold(s, name) {
				return fam.prefix
			}
		}
		_ = fam.zh
	}
	return ""
}

// ruleStoredVariants сопоставляет сырьё/локализованную подпись/код обратно
// набору хранимых в SQLite китайских значений.
func ruleStoredVariants(s string) ([]string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	if strings.Contains(s, " / ") {
		parts := strings.Split(s, " / ")
		combined := make([]string, 0, len(parts))
		okAll := true
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				okAll = false
				break
			}
			vs, ok := ruleStoredVariants(p)
			if !ok || len(vs) == 0 {
				okAll = false
				break
			}
			combined = append(combined, trimRuleTrailingComma(vs[0]))
		}
		if okAll {
			return []string{strings.Join(combined, " / ")}, true
		}
	}
	// Склеенные движком правила: "SQL注入,目录穿越漏洞" -> "SQL注入,目录穿越漏洞,".
	if strings.Contains(s, ",") {
		parts := strings.Split(s, ",")
		combined := make([]string, 0, len(parts))
		perPart := make([]string, 0)
		okAll := true
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			vs, ok := ruleStoredVariants(p)
			if !ok || len(vs) == 0 {
				okAll = false
				break
			}
			zh := trimRuleTrailingComma(vs[0])
			combined = append(combined, zh)
			perPart = append(perPart, zh, zh+",")
		}
		if okAll && len(combined) > 0 {
			joined := strings.Join(combined, ",")
			out := append([]string{joined, joined + ","}, perPart...)
			return dedupeStrings(out), true
		}
	}
	if e, ok := ruleExactZhIndex[s]; ok {
		return []string{e.Zh, e.Zh + ","}, true
	}
	if e, ok := ruleExactLocalizedIndex[countryNameKey(s)]; ok {
		return []string{e.Zh, e.Zh + ","}, true
	}
	if strings.HasPrefix(strings.ToUpper(s), "OWASP:") {
		canon := normalizeOwaspStored(s)
		return []string{canon, canon + ","}, true
	}
	if rest, ok := stripAnyRulePrefix(s, "专项防护", "Special protection", "Специальная защита"); ok {
		if vals, ok := reverseSpecial(rest); ok {
			return vals, true
		}
	}
	for _, e := range tailPrefixEntries {
		if rest, ok := stripAnyRulePrefix(s, e.Zh, e.En, e.Ru); ok {
			if rest == "" {
				return nil, false
			}
			return colonVariants(e.Zh, rest, true), true
		}
	}
	if rest, ok := stripAnyRulePrefix(s, "观察模式", "Watch mode", "Режим наблюдения"); ok {
		vals, ok := reverseObserve(rest)
		if ok {
			return vals, true
		}
	}
	if rest, ok := stripAnyRulePrefix(s, "AI检测", "AI detection", "Обнаружение AI"); ok {
		if rest == "" {
			return nil, false
		}
		zh, ok := ruleValueToZh(rest)
		if !ok {
			return nil, false
		}
		return colonVariants("AI检测", zh, false), true
	}
	if rest, ok := stripAnyRulePrefix(s, "静态文件安全检查", "Static file security check", "Проверка безопасности статических файлов"); ok {
		if rest == "" {
			return nil, false
		}
		zh, ok := ruleValueToZh(rest)
		if !ok {
			return nil, false
		}
		out := colonVariants("静态文件安全检查", zh, false)
		out = append(out, "静态文件安全检查: "+zh, "静态文件安全检查: "+zh+",")
		return dedupeStrings(out), true
	}
	if rest, ok := stripAnyRulePrefix(s, "图形验证码行为校验未通过", "CAPTCHA behavior check failed", "Проверка поведения CAPTCHA не пройдена"); ok {
		if rest == "" {
			return nil, false
		}
		zh, ok := ruleValueToZh(rest)
		if !ok {
			return nil, false
		}
		return colonVariants("图形验证码行为校验未通过", zh, false), true
	}
	if rest, ok := stripAnyRulePrefix(s, "RCE"); ok {
		rest = strings.TrimSpace(rest)
		if rest == "" {
			return nil, false
		}
		zh, ok := ruleValueToZh(rest)
		if !ok {
			return nil, false
		}
		out := colonVariants("RCE", zh, true)
		return append(out, "RCE: ", "RCE:"), true
	}
	return nil, false
}

func normalizeOwaspStored(s string) string {
	out := s
	for _, suffix := range []struct{ zh, en, ru string }{
		{"引擎内置拦截", "Built-in engine block", "Встроенная блокировка движка"},
		{"请求体超限", "Request body too large", "Превышен размер тела запроса"},
	} {
		out = strings.ReplaceAll(out, "("+suffix.en+")", "("+suffix.zh+")")
		out = strings.ReplaceAll(out, "("+suffix.ru+")", "("+suffix.zh+")")
		out = strings.ReplaceAll(out, "（"+suffix.en+"）", "（"+suffix.zh+"）")
		out = strings.ReplaceAll(out, "（"+suffix.ru+"）", "（"+suffix.zh+"）")
	}
	return out
}

// colonVariants: хранимые формы "префикс:<хвост>" с ASCII/полноширинным
// двоеточием, возможным пробелом и хвостовой запятой (склейка RuleDescription+",").
func colonVariants(prefix, tail string, comma bool) []string {
	out := []string{
		prefix + ":" + tail,
		prefix + "：" + tail,
		prefix + ": " + tail,
		prefix + "： " + tail,
	}
	if comma {
		extra := make([]string, 0, len(out))
		for _, v := range out {
			extra = append(extra, v+",")
		}
		out = append(out, extra...)
	}
	return dedupeStrings(out)
}

func ruleValueToZh(rest string) (string, bool) {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "", false
	}
	if e, ok := ruleExactZhIndex[rest]; ok {
		return e.Zh, true
	}
	if e, ok := ruleExactLocalizedIndex[countryNameKey(rest)]; ok {
		return e.Zh, true
	}
	if hasHanLabel(rest) {
		return rest, true
	}
	return "", false
}

func reverseSpecial(rest string) ([]string, bool) {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return nil, false
	}
	base, suffixZh := splitSpecialSuffix(rest)
	e, ok := specialEntryForBase(base)
	if !ok {
		return nil, false
	}
	bodyVariants := []string{e.ID, e.Name.Zh, strings.TrimSpace(e.ID + " " + e.Name.Zh)}
	sfxVariants := []string{""}
	if suffixZh != "" {
		sfxVariants = []string{"(" + suffixZh + ")", "（" + suffixZh + "）", " " + suffixZh, suffixZh}
	}
	var bases []string
	for _, body := range bodyVariants {
		if body == "" {
			continue
		}
		for _, sfx := range sfxVariants {
			bases = append(bases, "专项防护:"+body+sfx, "专项防护: "+body+sfx)
		}
	}
	return dedupeStrings(bases), true
}

func reverseObserve(rest string) ([]string, bool) {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return nil, false
	}
	suspected := false
	var innerRaw string
	if strings.HasPrefix(rest, "疑似") {
		suspected = true
		innerRaw = strings.TrimSpace(strings.TrimPrefix(rest, "疑似"))
	} else if r2, ok := stripAnyRulePrefix(rest, "Suspected", "Подозрение"); ok {
		suspected = true
		innerRaw = strings.TrimSpace(r2)
	} else {
		innerRaw = rest
	}
	innerVariants, ok := ruleStoredVariants(innerRaw)
	if !ok {
		if hasHanLabel(innerRaw) {
			innerVariants = []string{innerRaw}
		} else {
			return nil, false
		}
	}
	var out []string
	for _, iv := range innerVariants {
		iv = trimRuleTrailingComma(iv)
		if iv == "" {
			continue
		}
		tail := iv
		if suspected {
			tail = "疑似" + iv
		}
		out = append(out, "观察模式:"+tail, "观察模式："+tail, "观察模式: "+tail)
	}
	if len(out) == 0 {
		return nil, false
	}
	return dedupeStrings(out), true
}

// ----- ActionLabel / ActionCode / ActionFilterValues -----

func actionCanonicalZh(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	switch s {
	case "放行", "通过", "阻止", "禁止", "客户端断开", "其他":
		return s, true
	case "拦截":
		return "阻止", true
	}
	lower := strings.ToLower(s)
	if zh, ok := actionLocalizedIndex[countryNameKey(s)]; ok {
		return zh, true
	}
	switch lower {
	case "pass", "allow", "allowed":
		return "放行", true
	case "block", "blocked", "deny", "denied":
		return "阻止", true
	case "forbid", "forbidden":
		return "禁止", true
	case "close", "closed", "disconnect", "disconnected":
		return "客户端断开", true
	case "other":
		return "其他", true
	}
	for _, pat := range []struct {
		parts []string
		zh    string
	}{
		{[]string{"отключ", "disconnect"}, "客户端断开"},
		{[]string{"запрещ", "forbid"}, "禁止"},
		{[]string{"заблок", "блокир", "block", "deny"}, "阻止"},
		{[]string{"разреш", "пропуск", "пропущ", "allow", "pass"}, "放行"},
	} {
		for _, p := range pat.parts {
			if strings.Contains(lower, p) {
				return pat.zh, true
			}
		}
	}
	return "", false
}

// ActionLabel локализует ACTION журнала ('放行'/'阻止'/'客户端断开'/... и коды).
func ActionLabel(lang, raw string) string {
	if raw == "" {
		return raw
	}
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	s := strings.TrimSpace(raw)
	if !hasHanLabel(s) {
		if zh, ok := actionCanonicalZh(s); ok {
			if zh == "其他" {
				if lang == langRU {
					return "Прочее"
				}
				return "Other"
			}
			if e, ok := actionTermZhIndex[zh]; ok {
				return pickTr(e, lang)
			}
		}
		return raw
	}
	zh, ok := actionCanonicalZh(s)
	if !ok {
		return raw
	}
	if e, ok := actionTermZhIndex[zh]; ok {
		return pickTr(e, lang)
	}
	return raw
}

// ActionCode возвращает стабильный код действия: pass/block/forbid/close/other.
func ActionCode(raw string) string {
	zh, ok := actionCanonicalZh(raw)
	if !ok {
		return "other"
	}
	switch zh {
	case "放行", "通过":
		return "pass"
	case "阻止":
		return "block"
	case "禁止":
		return "forbid"
	case "客户端断开":
		return "close"
	}
	return "other"
}

// ActionFilterValues возвращает хранимые китайские значения ACTION для SQL IN.
func ActionFilterValues(input string) []string {
	s := strings.TrimSpace(input)
	if s == "" {
		return nil
	}
	lower := strings.ToLower(s)
	switch lower {
	case "pass":
		return []string{"放行", "通过"}
	case "block":
		return []string{"阻止", "拦截"}
	case "forbid":
		return []string{"禁止"}
	case "close":
		return []string{"客户端断开"}
	case "other":
		return []string{"其他"}
	}
	if zh, ok := actionCanonicalZh(s); ok {
		switch zh {
		case "放行":
			return []string{"放行"}
		case "通过":
			return []string{"通过"}
		case "阻止":
			return []string{"阻止", "拦截"}
		case "禁止":
			return []string{"禁止"}
		case "客户端断开":
			return []string{"客户端断开"}
		case "其他":
			return []string{"其他"}
		}
	}
	// вариант "Заблокировано"/"Blocked" и прочие формы, не попавшие в точный индекс
	for _, pat := range []struct {
		parts []string
		vals  []string
	}{
		{[]string{"отключ", "disconnect"}, []string{"客户端断开"}},
		{[]string{"запрещ", "forbid"}, []string{"禁止"}},
		{[]string{"заблок", "блокир", "block", "deny"}, []string{"阻止", "拦截"}},
		{[]string{"разреш", "пропуск", "allow"}, []string{"放行", "通过"}},
	} {
		for _, p := range pat.parts {
			if strings.Contains(lower, p) {
				return pat.vals
			}
		}
	}
	return []string{s}
}

// ----- StatusLabel / GuestLabel / MaskedBodyPrefix -----

func StatusLabel(lang, raw string) string {
	if raw == "" {
		return raw
	}
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	s := strings.TrimSpace(raw)
	if e, ok := statusZhIndex[s]; ok {
		return pickTr(e, lang)
	}
	return raw
}

func GuestLabel(lang, raw string) string {
	if raw == "" {
		return raw
	}
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	s := strings.TrimSpace(raw)
	if e, ok := guestZhIndex[s]; ok {
		return pickTr(e, lang)
	}
	// wafbot fake_name (伪装*爬虫) тоже попадает в guest_identification (wafenginecore/checkbot.go).
	if strings.HasPrefix(s, "伪装") {
		if e, ok := ruleExactZhIndex[s]; ok {
			return pickTr(e, lang)
		}
	}
	return raw
}

// MaskedBodyPrefix возвращает префикс тела, уже сохранённого в БД как "【已脱敏】".
func MaskedBodyPrefix(lang string) string {
	switch NormalizeLang(lang) {
	case langEN:
		return "[Redacted]"
	case langRU:
		return "【Скрыто】"
	default:
		return "【已脱敏】"
	}
}

// ----- GeoDetailLabel -----

// GeoDetailLabel локализует провинцию/регион КНР, города, зарубежные регионы и значения ISP
// из встроенной ip2region.xdb. Неизвестное значение с иероглифами на en/ru возвращает "" (не Han),
// латинские значения и zh_CN возвращаются как есть.
func GeoDetailLabel(lang, raw string) string {
	if raw == "" {
		return raw
	}
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return raw
	}
	switch s {
	case "中国", "中华人民共和国":
		return CountryName(lang, "CN")
	}
	key := countryNameKey(s)
	if e, ok := geoRegionIndex[key]; ok {
		return pickTr(e, lang)
	}
	if e, ok := geoISPIndex[key]; ok {
		if lang == langRU && e.Ru != "" {
			return e.Ru
		}
		return e.En
	}
	for _, cand := range []string{s, strings.TrimSuffix(s, "市"), strings.TrimSuffix(s, "县")} {
		if cand == "" {
			continue
		}
		if e, ok := geoPlaceExtraIndex[countryNameKey(cand)]; ok {
			if lang == langRU && e.Ru != "" {
				return e.Ru
			}
			if e.En != "" {
				return e.En
			}
		}
	}
	if p := PlaceholderLabel(lang, raw); p != raw {
		return p
	}
	if strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Han, r) }) {
		return ""
	}
	return raw
}
