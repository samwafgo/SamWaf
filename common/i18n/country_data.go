package i18n

import (
	"sort"
	"strings"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
	"golang.org/x/text/unicode/norm"
)

// ISO 3166-1 assigned alpha-2 codes (same list as iplocation/country.go).
const isoAlpha2 = `AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ
BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ
DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY
HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP
KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY
MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ
NA NC NE NF NG NI NL NO NP NR NU NZ OM
PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW
SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ
TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ
VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW`

type countryDisplayNames struct {
	En string
	Zh string
	Ru string
}

var (
	assignedISOCodes  = map[string]struct{}{}
	countryNames      = map[string]countryDisplayNames{}
	countryNameIndex  = map[string]string{}
	countryAliasNames = map[string][]string{}
)

func countryNameKey(name string) string {
	return norm.NFC.String(strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "’", "'"))
}

// Explicit provider spellings and legacy names (ported from iplocation/country.go),
// plus common aliases for the three supported languages.
var countryAliasTable = map[string]string{
	"AE": "阿联酋|阿聯酋|United Arab Emirates|ОАЭ",
	"AG": "Antigua and Barbuda",
	"AX": "奥兰群岛|奧蘭群島|Åland",
	"BA": "波黑|Bosnia and Herzegovina",
	"BL": "圣巴泰勒米|聖巴泰勒米|Saint Barthélemy",
	"BN": "Brunei Darussalam",
	"CC": "Cocos Islands",
	"CD": "刚果金|剛果金|刚果（金）|剛果（金）|刚果(金)|剛果(金)|刚果民主共和国|剛果民主共和國|DR Congo|Democratic Republic of the Congo",
	"CF": "中非",
	"CG": "刚果布|剛果布|刚果（布）|剛果（布）|刚果(布)|剛果(布)|刚果共和国|剛果共和國|Congo|Republic of the Congo",
	"CN": "中国|中國|China|Китай|中华人民共和国|中華人民共和國",
	"CV": "Cabo Verde|Cape Verde",
	"CZ": "Czech Republic",
	"DE": "德国|德國|Germany|Германия",
	"DO": "多米尼加",
	"FK": "福克兰群岛|福克蘭群島",
	"FM": "密克罗尼西亚|密克羅尼西亞",
	"FR": "法国|法國|France|Франция",
	"GB": "大不列颠及北爱尔兰联合王国|Great Britain|UK|United Kingdom|Великобритания|英国|英國",
	"GS": "南乔治亚岛和南桑威奇群岛|South Georgia and the South Sandwich Islands",
	"HK": "香港|中国香港|中國香港|香港特别行政区|香港特別行政區|Hong Kong",
	"JP": "日本|Japan|Япония",
	"KN": "圣基茨和尼维斯|聖基茨和尼維斯|Saint Kitts and Nevis",
	"KR": "South Korea|Republic of Korea|Южная Корея|韩国|韓國|南韩|南韓",
	"LC": "Saint Lucia",
	"MK": "马其顿|馬其頓|North Macedonia|Macedonia",
	"MM": "Myanmar|Burma",
	"MO": "澳门|澳門|中国澳门|中國澳門|澳门特别行政区|澳門特別行政區|Macao|Macau",
	"MS": "蒙塞拉特岛|蒙塞拉特島",
	"NL": "Holland",
	"PM": "圣皮埃尔和密克隆群岛|Saint Pierre and Miquelon",
	"PN": "Pitcairn",
	"PS": "巴勒斯坦|Palestine",
	"RU": "Russia|Россия|俄罗斯|俄羅斯|Russian Federation|Российская Федерация",
	"SH": "阿森松岛|阿森松島|Saint Helena|Ascension Island",
	"SJ": "Svalbard and Jan Mayen",
	"ST": "圣多美和普林西比|Sao Tome and Principe",
	"SX": "荷属圣马丁|荷屬聖馬丁",
	"SZ": "斯威士兰|史瓦濟蘭|Eswatini|Swaziland",
	"TC": "Turks and Caicos Islands",
	"TF": "法国南部领地|French Southern Territories",
	"TK": "托克劳群岛|托克勞群島",
	"TR": "Turkey|Türkiye|Турция|土耳其",
	"TT": "Trinidad and Tobago",
	"TW": "台湾|台灣|臺灣|中国台湾|中國台灣|中國臺灣|Taiwan",
	"UM": "US Minor Outlying Islands",
	"US": "美利坚合众国|美利堅合眾國|United States of America|USA|США|美国|美國",
	"VA": "梵蒂冈|梵蒂岡|Holy See",
	"VC": "Saint Vincent and the Grenadines",
	"VI": "United States Virgin Islands",
	"VN": "Vietnam|Viet Nam|越南|Вьетнам",
	"WF": "瓦利斯和富图纳群岛|Wallis and Futuna",
}

func init() {
	codes := strings.Fields(isoAlpha2)
	for _, code := range codes {
		assignedISOCodes[code] = struct{}{}
	}

	enNamer := display.Regions(language.English)
	zhNamer := display.Regions(language.SimplifiedChinese)
	twNamer := display.Regions(language.TraditionalChinese)
	ruNamer := display.Regions(language.Russian)

	regions := make(map[string]language.Region, len(codes))
	for _, code := range codes {
		region, err := language.ParseRegion(code)
		if err != nil {
			continue
		}
		regions[code] = region
		countryNames[code] = countryDisplayNames{
			En: enNamer.Name(region),
			Zh: zhNamer.Name(region),
			Ru: ruNamer.Name(region),
		}
	}

	var recordName func(name, code string)
	recordName = func(name, code string) {
		key := countryNameKey(name)
		if key == "" {
			return
		}
		if prev, ok := countryNameIndex[key]; ok && prev != code {
			countryNameIndex[key] = ""
			return
		}
		countryNameIndex[key] = code
	}

	for _, code := range codes {
		region, ok := regions[code]
		if !ok {
			continue
		}
		for _, namer := range []display.Namer{enNamer, zhNamer, twNamer, ruNamer} {
			recordName(namer.Name(region), code)
		}
	}

	aliasCodes := make([]string, 0, len(countryAliasTable))
	for code := range countryAliasTable {
		aliasCodes = append(aliasCodes, code)
	}
	sort.Strings(aliasCodes)
	for _, code := range aliasCodes {
		seen := map[string]struct{}{}
		for _, spelling := range strings.Split(countryAliasTable[code], "|") {
			spelling = strings.TrimSpace(spelling)
			if spelling == "" {
				continue
			}
			countryNameIndex[countryNameKey(spelling)] = code
			if _, dup := seen[spelling]; dup {
				continue
			}
			seen[spelling] = struct{}{}
			countryAliasNames[code] = append(countryAliasNames[code], spelling)
		}
	}
}
