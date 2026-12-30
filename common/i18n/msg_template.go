package i18n

import (
	"regexp"
	"sort"
	"strings"
	"sync"
)

// msgFormatTemplate описывает ключ каталога с go-format глаголами и его
// переводы, разобранные на литералы. Сборка результата конкатенацией, без
// fmt.Sprintf, чтобы литеральный % в переводе был безопасен.
type msgFormatTemplate struct {
	key     string
	re      *regexp.Regexp
	verbs   int
	keySpec int
	enLits  []string
	enOK    bool
	ruLits  []string
	ruOK    bool
	// verbTypes — последовательность типов глаголов ключа (s/d/v/q/w).
	verbTypes []byte
}

// parseFormatPattern разбирает строку с %-глаголами на литералы (len(verbs)+1)
// и последовательность типов глаголов. %% даёт литеральный %. Поддерживаются
// только %s, %d, %v, %q, %w с опциональным индексом %[n]. Остальные формы
// (флаги, ширина, прочие глаголы) считаются неподдерживаемыми.
func parseFormatPattern(s string) (lits []string, verbs []byte, ok bool) {
	var lit strings.Builder
	i := 0
	for i < len(s) {
		if s[i] != '%' {
			j := strings.IndexByte(s[i:], '%')
			if j < 0 {
				lit.WriteString(s[i:])
				break
			}
			lit.WriteString(s[i : i+j])
			i += j
			continue
		}
		if i+1 < len(s) && s[i+1] == '%' {
			lit.WriteByte('%')
			i += 2
			continue
		}
		j := i + 1
		if j < len(s) && s[j] == '[' {
			k := strings.IndexByte(s[j:], ']')
			if k < 0 {
				return nil, nil, false
			}
			digits := s[j+1 : j+k]
			if digits == "" {
				return nil, nil, false
			}
			for _, c := range digits {
				if c < '0' || c > '9' {
					return nil, nil, false
				}
			}
			j += k + 1
		}
		if j >= len(s) {
			return nil, nil, false
		}
		v := s[j]
		switch v {
		case 's', 'd', 'v', 'q', 'w':
		default:
			return nil, nil, false
		}
		lits = append(lits, lit.String())
		lit.Reset()
		verbs = append(verbs, v)
		i = j + 1
	}
	lits = append(lits, lit.String())
	return lits, verbs, true
}

func sameFormatVerbs(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func compileFormatTemplate(key string, tr msgTranslation) *msgFormatTemplate {
	keyLits, keyVerbs, ok := parseFormatPattern(key)
	if !ok || len(keyVerbs) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("^")
	spec := 0
	for i, v := range keyVerbs {
		lit := keyLits[i]
		spec += len(lit)
		b.WriteString(regexp.QuoteMeta(lit))
		switch {
		case v == 'd':
			b.WriteString(`(-?\d+)`)
		case i == len(keyVerbs)-1 && keyLits[i+1] == "":
			b.WriteString(`(?s:(.+))`)
		default:
			b.WriteString(`(?s:(.+?))`)
		}
	}
	lastLit := keyLits[len(keyVerbs)]
	spec += len(lastLit)
	b.WriteString(regexp.QuoteMeta(lastLit))
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	tpl := &msgFormatTemplate{
		key:       key,
		re:        re,
		verbs:     len(keyVerbs),
		keySpec:   spec,
		verbTypes: keyVerbs,
	}
	if lits, verbs, ok := parseFormatPattern(tr.En); ok && sameFormatVerbs(verbs, keyVerbs) {
		tpl.enLits = lits
		tpl.enOK = true
	}
	if lits, verbs, ok := parseFormatPattern(tr.Ru); ok && sameFormatVerbs(verbs, keyVerbs) {
		tpl.ruLits = lits
		tpl.ruOK = true
	}
	if !tpl.enOK && !tpl.ruOK {
		return nil
	}
	return tpl
}

func (tpl *msgFormatTemplate) literalsFor(lang string) []string {
	if lang == langRU && tpl.ruOK {
		return tpl.ruLits
	}
	if tpl.enOK {
		return tpl.enLits
	}
	if tpl.ruOK {
		return tpl.ruLits
	}
	return nil
}

var (
	formatTemplatesOnce sync.Once
	formatTemplates     []*msgFormatTemplate
)

func formatTemplateIndex() []*msgFormatTemplate {
	formatTemplatesOnce.Do(func() {
		for key, tr := range msgCatalog {
			if !strings.Contains(key, "%") {
				continue
			}
			if tpl := compileFormatTemplate(key, tr); tpl != nil {
				formatTemplates = append(formatTemplates, tpl)
			}
		}
		sort.Slice(formatTemplates, func(i, j int) bool {
			a, b := formatTemplates[i], formatTemplates[j]
			if a.keySpec != b.keySpec {
				return a.keySpec > b.keySpec
			}
			if len(a.key) != len(b.key) {
				return len(a.key) > len(b.key)
			}
			return a.key < b.key
		})
	})
	return formatTemplates
}

func translateFormatTemplate(lang, raw string, depth int) (string, bool) {
	for _, tpl := range formatTemplateIndex() {
		m := tpl.re.FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		lits := tpl.literalsFor(lang)
		if len(lits) != tpl.verbs+1 {
			continue
		}
		var b strings.Builder
		for i := 0; i < tpl.verbs; i++ {
			b.WriteString(lits[i])
			capture := m[i+1]
			if hasHan(capture) {
				if depth < 2 {
					translated := messageDepth(lang, capture, depth+1)
					if translated != "" && !hasHan(translated) {
						capture = translated
					} else {
						capture = genericMessage(lang)
					}
				} else {
					capture = genericMessage(lang)
				}
			}
			b.WriteString(capture)
		}
		b.WriteString(lits[tpl.verbs])
		return b.String(), true
	}
	return "", false
}
