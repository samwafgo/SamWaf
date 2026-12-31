package waf_service

import (
	"embed"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/text/unicode/norm"
	"gopkg.in/yaml.v3"
)

//go:embed data/notify_i18n/*.yaml
var notifyI18nFS embed.FS

// notifyLangPair — перевод на en_US/ru_RU; ключ данных (zh) служит исходником.
type notifyLangPair struct {
	En string `yaml:"en"`
	Ru string `yaml:"ru"`
}

// notifyTri — полный триплет с исходным китайским текстом.
type notifyTri struct {
	Zh string `yaml:"zh"`
	En string `yaml:"en"`
	Ru string `yaml:"ru"`
}

type notifyVarLocale struct {
	Desc    notifyLangPair `yaml:"desc"`
	Example notifyLangPair `yaml:"example"`
}

type notifyMessagesYAML struct {
	TypeNames    map[string]notifyTri       `yaml:"type_names"`
	Texts        map[string]notifyTri       `yaml:"texts"`
	TemplateVars map[string]notifyVarLocale `yaml:"template_vars"`
}

type notifyTemplateYAML struct {
	Pattern string `yaml:"pattern"`
	En      string `yaml:"en"`
	Ru      string `yaml:"ru"`
}

type notifyFieldsYAML struct {
	OperaType          map[string]notifyLangPair `yaml:"opera_type"`
	RuleSystem         map[string]notifyLangPair `yaml:"rule_system"`
	TamperRulePrefixes []notifyTri               `yaml:"tamper_rule_prefixes"`
	FieldExact         map[string]notifyLangPair `yaml:"field_exact"`
	ProducerTemplates  []notifyTemplateYAML      `yaml:"producer_templates"`
	FieldPrefixes      []notifyTri               `yaml:"field_prefixes"`
	RuleHead           map[string]notifyLangPair `yaml:"rule_head"`
}

type notifyRulesYAML struct {
	RuleTerms    map[string]notifyLangPair `yaml:"rule_terms"`
	TailPrefixes []notifyTri               `yaml:"tail_prefixes"`
}

type notifyRegionYAML struct {
	En       string   `yaml:"en"`
	Ru       string   `yaml:"ru"`
	Variants []string `yaml:"variants"`
}

type notifyGeoYAML struct {
	Countries      map[string]notifyTri        `yaml:"countries"`
	CountryAliases map[string][]string         `yaml:"country_aliases"`
	Regions        map[string]notifyRegionYAML `yaml:"regions"`
	ISPs           map[string]notifyLangPair   `yaml:"isps"`
	Places         map[string]notifyLangPair   `yaml:"places"`
	Placeholders   map[string]notifyLangPair   `yaml:"placeholders"`
}

type notifyProducerTemplate struct {
	pattern *regexp.Regexp
	en, ru  string
}

type notifyI18nStore struct {
	messages notifyMessagesYAML
	fields   notifyFieldsYAML
	rules    notifyRulesYAML
	geo      notifyGeoYAML

	producerTemplates []notifyProducerTemplate
	countryByKey      map[string]string
	regionByKey       map[string]notifyTri
	ispByKey          map[string]notifyLangPair
	placeByKey        map[string]notifyLangPair
}

func notifyNormKey(s string) string {
	s = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "’", "'")
	return norm.NFC.String(s)
}

func loadNotifyYAML(name string, out interface{}) {
	raw, err := notifyI18nFS.ReadFile("data/notify_i18n/" + name)
	if err != nil {
		panic(fmt.Sprintf("notify i18n: read %s: %v", name, err))
	}
	if err := yaml.Unmarshal(raw, out); err != nil {
		panic(fmt.Sprintf("notify i18n: parse %s: %v", name, err))
	}
}

func loadNotifyI18nStore() *notifyI18nStore {
	st := &notifyI18nStore{
		countryByKey: map[string]string{},
		regionByKey:  map[string]notifyTri{},
		ispByKey:     map[string]notifyLangPair{},
		placeByKey:   map[string]notifyLangPair{},
	}
	loadNotifyYAML("messages.yaml", &st.messages)
	loadNotifyYAML("fields.yaml", &st.fields)
	loadNotifyYAML("rules.yaml", &st.rules)
	loadNotifyYAML("geo.yaml", &st.geo)

	for _, tpl := range st.fields.ProducerTemplates {
		re, err := regexp.Compile(tpl.Pattern)
		if err != nil {
			panic(fmt.Sprintf("notify i18n: bad producer pattern %q: %v", tpl.Pattern, err))
		}
		st.producerTemplates = append(st.producerTemplates, notifyProducerTemplate{pattern: re, en: tpl.En, ru: tpl.Ru})
	}
	for code, names := range st.geo.Countries {
		st.countryByKey[notifyNormKey(code)] = code
		for _, n := range []string{names.Zh, names.En, names.Ru} {
			if k := notifyNormKey(n); k != "" {
				st.countryByKey[k] = code
			}
		}
	}
	for code, aliases := range st.geo.CountryAliases {
		for _, a := range aliases {
			if k := notifyNormKey(a); k != "" {
				st.countryByKey[k] = code
			}
		}
	}
	for zh, reg := range st.geo.Regions {
		tr := notifyTri{Zh: zh, En: reg.En, Ru: reg.Ru}
		for _, n := range append([]string{zh, reg.En, reg.Ru}, reg.Variants...) {
			if k := notifyNormKey(n); k != "" {
				st.regionByKey[k] = tr
			}
		}
	}
	for zh, p := range st.geo.ISPs {
		st.ispByKey[notifyNormKey(zh)] = p
	}
	for zh, p := range st.geo.Places {
		st.placeByKey[notifyNormKey(zh)] = p
	}
	return st
}

var notifyI18n = loadNotifyI18nStore()

// notifyText берёт локализованный текст из messages.yaml; пустой/неизвестный ключ -> fallback.
func notifyText(key, lang string) string {
	tr, ok := notifyI18n.messages.Texts[key]
	if !ok {
		return ""
	}
	return pickNotifyTri(lang, tr)
}

func pickNotifyTri(lang string, tr notifyTri) string {
	switch notifyLangKey(lang) {
	case "en":
		if tr.En != "" {
			return tr.En
		}
		return tr.Zh
	case "ru":
		if tr.Ru != "" {
			return tr.Ru
		}
		if tr.En != "" {
			return tr.En
		}
		return tr.Zh
	default:
		return tr.Zh
	}
}

func pickNotifyPair(lang string, zh string, tr notifyLangPair) string {
	switch notifyLangKey(lang) {
	case "en":
		if tr.En != "" {
			return tr.En
		}
		return zh
	case "ru":
		if tr.Ru != "" {
			return tr.Ru
		}
		if tr.En != "" {
			return tr.En
		}
		return zh
	default:
		return zh
	}
}
