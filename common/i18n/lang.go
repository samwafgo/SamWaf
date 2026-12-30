package i18n

import "strings"

const (
	langZH = "zh_CN"
	langEN = "en_US"
	langRU = "ru_RU"
)

func normalizeLangCode(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if i := strings.IndexByte(s, ','); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if i := strings.IndexByte(s, ';'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if s == "" {
		return "", false
	}
	s = strings.ToLower(strings.ReplaceAll(s, "-", "_"))
	switch {
	case s == "zh" || strings.HasPrefix(s, "zh_"):
		return langZH, true
	case s == "en" || strings.HasPrefix(s, "en_"):
		return langEN, true
	case s == "ru" || strings.HasPrefix(s, "ru_"):
		return langRU, true
	}
	return "", false
}

// NormalizeLang приводит произвольную строку к "zh_CN" | "en_US" | "ru_RU".
// Пустая или неизвестная строка -> "zh_CN".
func NormalizeLang(raw string) string {
	if lang, ok := normalizeLangCode(raw); ok {
		return lang
	}
	return langZH
}

// NormalizeLangOr как NormalizeLang, но неизвестное/пустое -> NormalizeLang(fallback).
func NormalizeLangOr(raw string, fallback string) string {
	if lang, ok := normalizeLangCode(raw); ok {
		return lang
	}
	if lang, ok := normalizeLangCode(fallback); ok {
		return lang
	}
	return langZH
}

// LangFromHeaders выбирает язык: заголовок, затем query, затем "zh_CN".
func LangFromHeaders(headerLang, queryLang string) string {
	if strings.TrimSpace(headerLang) != "" {
		return NormalizeLang(headerLang)
	}
	if strings.TrimSpace(queryLang) != "" {
		return NormalizeLang(queryLang)
	}
	return langZH
}
