package i18n

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// msgTranslation хранит переводы одной системной строки. Словарь наполняется
// через registerMessages из msg_data_*.go.
type msgTranslation struct {
	En string
	Ru string
}

var msgCatalog = map[string]msgTranslation{}

func registerMessages(entries map[string]msgTranslation) {
	for key, tr := range entries {
		msgCatalog[key] = tr
	}
}

const (
	genericEn = "Operation failed"
	genericRu = "Не удалось выполнить операцию"
)

func genericMessage(lang string) string {
	if lang == langRU {
		return genericRu
	}
	return genericEn
}

func hasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func pickTranslation(lang string, tr msgTranslation) string {
	var out string
	if lang == langRU {
		out = tr.Ru
		if out == "" {
			out = tr.En
		}
	} else {
		out = tr.En
	}
	if out == "" || hasHan(out) {
		return ""
	}
	return out
}

var validatorMsgRe = regexp.MustCompile(`Key: '([^']+)' Error:Field validation for '([^']+)' failed on the '([^']+)' tag`)

var ruValidationTags = map[string]string{
	"required": "обязательно",
}

func localizeValidatorMessages(lang, raw string) (string, bool) {
	if !strings.Contains(raw, "Error:Field validation for") {
		return "", false
	}
	matches := validatorMsgRe.FindAllStringSubmatch(raw, -1)
	if len(matches) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(matches))
	for _, m := range matches {
		field := m[2]
		if i := strings.LastIndexByte(field, '.'); i >= 0 {
			field = field[i+1:]
		}
		tag := m[3]
		if lang == langRU {
			if translated, ok := ruValidationTags[tag]; ok {
				tag = translated
			}
			parts = append(parts, "Неверные параметры запроса (поле "+field+": "+tag+")")
		} else {
			parts = append(parts, "Invalid request parameters (field "+field+": "+tag+")")
		}
	}
	return strings.Join(parts, "; "), true
}

// isSuffixDelimiterKey: ключ-суффикс начинается с разделителя (пробел или
// пунктуация), который естественно отделяет его от головы сообщения.
func isSuffixDelimiterKey(key string) bool {
	if key == "" {
		return false
	}
	r, _ := utf8.DecodeRuneInString(key)
	if unicode.IsSpace(r) {
		return true
	}
	return strings.ContainsRune(":：,，;；—–、", r)
}

// translateSuffix ищет ключ каталога, начинающийся с разделителя и являющийся
// суффиксом raw. Голова (head) — всё до суффикса; если в ней есть Han, она
// переводится рекурсивно (до depth 2), generic в качестве головы не берётся.
func translateSuffix(lang, raw string, depth int) (string, bool) {
	var bestKey string
	var bestTr msgTranslation
	found := false
	for key, tr := range msgCatalog {
		if !isSuffixDelimiterKey(key) || !strings.HasSuffix(raw, key) || len(raw) <= len(key) {
			continue
		}
		if !found || len(key) > len(bestKey) || (len(key) == len(bestKey) && key < bestKey) {
			bestKey = key
			bestTr = tr
			found = true
		}
	}
	if !found {
		return "", false
	}
	suffixTrans := pickTranslation(lang, bestTr)
	if suffixTrans == "" {
		return "", false
	}
	head := raw[:len(raw)-len(bestKey)]
	if head == "" {
		return "", false
	}
	if hasHan(head) {
		if depth >= 2 {
			return "", false
		}
		translated := messageDepth(lang, head, depth+1)
		if translated == "" || hasHan(translated) || translated == genericMessage(lang) {
			return "", false
		}
		head = translated
	}
	if lang == langRU {
		return head + " " + strings.TrimSpace(suffixTrans), true
	}
	if strings.HasPrefix(suffixTrans, " ") {
		return head + suffixTrans, true
	}
	return head + " " + strings.TrimSpace(suffixTrans), true
}

// isPrefixDelimiterKey: ключ-префикс заканчивается разделителем. Голые ключи
// (оканчивающиеся буквой/иероглифом) префиксами не считаются.
func isPrefixDelimiterKey(key string) bool {
	if key == "" {
		return false
	}
	r, _ := utf8.DecodeLastRuneInString(key)
	if unicode.IsSpace(r) {
		return true
	}
	switch r {
	case ':', '：', '(', '（', '[', '【', ',', '，', ';', '；':
		return true
	}
	return false
}

func prefixMatchKey(key, raw string) (string, bool) {
	if key == "" || key == raw {
		return "", false
	}
	if isPrefixDelimiterKey(key) && strings.HasPrefix(raw, key) {
		return key, true
	}
	trimmed := strings.TrimRight(key, " \t")
	if trimmed != key && trimmed != "" &&
		(strings.HasSuffix(trimmed, ":") || strings.HasSuffix(trimmed, "：")) &&
		strings.HasPrefix(raw, trimmed) {
		return trimmed, true
	}
	return "", false
}

func joinPrefix(matchKey, prefixTrans, detail string) string {
	base := strings.TrimRight(prefixTrans, " \t:：")
	trimmedKey := strings.TrimRight(matchKey, " \t")
	if strings.HasSuffix(trimmedKey, ":") || strings.HasSuffix(trimmedKey, "：") {
		return base + ": " + detail
	}
	return base + " " + detail
}

func translatePrefix(lang, raw string, depth int) (string, bool) {
	var bestKey string
	var bestTrans string
	found := false
	for key, tr := range msgCatalog {
		matchKey, ok := prefixMatchKey(key, raw)
		if !ok {
			continue
		}
		trans := pickTranslation(lang, tr)
		if trans == "" {
			continue
		}
		if !found || len(matchKey) > len(bestKey) || (len(matchKey) == len(bestKey) && matchKey < bestKey) {
			bestKey = matchKey
			bestTrans = trans
			found = true
		}
	}
	if !found {
		return "", false
	}
	prefixTrans := strings.TrimRight(bestTrans, " \t:：")
	detail := strings.TrimLeft(raw[len(bestKey):], " \t:：")
	if detail == "" {
		return prefixTrans, true
	}
	if hasHan(detail) {
		if depth < 2 {
			translated := messageDepth(lang, detail, depth+1)
			if translated != "" && !hasHan(translated) && translated != genericMessage(lang) {
				return joinPrefix(bestKey, prefixTrans, translated), true
			}
		}
		return prefixTrans, true
	}
	return joinPrefix(bestKey, prefixTrans, detail), true
}

// Message переводит системный китайский текст на язык lang. Для zh_CN
// возвращает исходную строку байт-в-байт; для ru/en никогда не возвращает Han.
func Message(lang string, rawMsg string) string {
	return messageDepth(NormalizeLang(lang), rawMsg, 0)
}

func messageDepth(lang, rawMsg string, depth int) string {
	if lang == langZH {
		return rawMsg
	}
	if rawMsg == "" {
		return ""
	}
	if out, ok := localizeValidatorMessages(lang, rawMsg); ok {
		return out
	}
	if tr, ok := msgCatalog[rawMsg]; ok {
		if out := pickTranslation(lang, tr); out != "" {
			return out
		}
	}
	if out, ok := translateFormatTemplate(lang, rawMsg, depth); ok {
		return out
	}
	if out, ok := translateSuffix(lang, rawMsg, depth); ok {
		return out
	}
	if !hasHan(rawMsg) {
		return rawMsg
	}
	if out, ok := translatePrefix(lang, rawMsg, depth); ok {
		return out
	}
	return genericMessage(lang)
}
