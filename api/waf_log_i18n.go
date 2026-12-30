package api

import (
	"SamWaf/common/i18n"
	"SamWaf/innerbean"
	"SamWaf/model"
	modelresp "SamWaf/model/response"
	"encoding/json"
	"strings"
)

// LocalizeWebLogForAPI локализует строку журнала только на выдаче API.
// В БД (и во внутренних вызовах сервисов) хранимые RULE/ACTION/STATUS/COUNTRY
// остаются сырыми; для фронта добавляются rule_raw/action_code/action_raw.
// zh_CN возвращает строку без изменений.
func LocalizeWebLogForAPI(lang string, row innerbean.WebLog) innerbean.WebLog {
	lang = i18n.NormalizeLang(lang)
	if lang == "zh_CN" {
		return row
	}
	rawRule := row.RULE
	row.RULE_RAW = rawRule
	row.RULE = i18n.RuleLabel(lang, rawRule)

	rawAction := row.ACTION
	if rawAction != "" && row.ACTION_RAW == "" {
		row.ACTION_RAW = rawAction
	}
	if row.ACTION_CODE == "" && rawAction != "" {
		row.ACTION_CODE = i18n.ActionCode(rawAction)
	}
	row.ACTION = i18n.ActionLabel(lang, rawAction)

	row.STATUS = i18n.StatusLabel(lang, row.STATUS)
	row.GUEST_IDENTIFICATION = i18n.GuestLabel(lang, row.GUEST_IDENTIFICATION)

	if strings.TrimSpace(row.COUNTRY_CODE) == "" {
		if cc := i18n.CountryCodeFromName(row.COUNTRY); cc != "" {
			row.COUNTRY_CODE = cc
		}
	}
	row.COUNTRY = localizeGeoCountryWithCode(lang, row.COUNTRY, row.COUNTRY_CODE)
	row.PROVINCE = i18n.GeoDetailLabel(lang, row.PROVINCE)
	row.CITY = i18n.GeoDetailLabel(lang, row.CITY)

	if strings.HasPrefix(row.BODY, "【已脱敏】") {
		row.BODY = i18n.MaskedBodyPrefix(lang) + strings.TrimPrefix(row.BODY, "【已脱敏】")
	}
	return row
}

// localizeGeoCountryWithCode 在 API 输出本地化国家名；en/ru 保证不含 Han。
func localizeGeoCountryWithCode(lang, country, code string) string {
	if i18n.NormalizeLang(lang) == "zh_CN" || strings.TrimSpace(country) == "" && strings.TrimSpace(code) == "" {
		return country
	}
	if strings.TrimSpace(code) != "" {
		return i18n.CountryName(lang, code)
	}
	c := i18n.KnownRegionLabel(lang, country)
	if hasHanText(c) {
		c = i18n.PlaceholderLabel(lang, country)
	}
	if hasHanText(c) {
		c = i18n.GeoDetailLabel(lang, country)
	}
	if hasHanText(c) {
		c = i18n.PlaceholderLabel(lang, "未知")
	}
	return c
}

// LocalizeWebLogRowsForAPI — пачка строк журнала для ответа API.
func LocalizeWebLogRowsForAPI(lang string, rows []innerbean.WebLog) {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return
	}
	for i := range rows {
		rows[i] = LocalizeWebLogForAPI(lang, rows[i])
	}
}

// LocalizeAllIPTagsForAPI: Value остаётся сырым (для фильтров/удаления),
// Label локализуется с сохранением хвоста " (count)".
func LocalizeAllIPTagsForAPI(lang string, tags []model.AllIPTag) []model.AllIPTag {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return tags
	}
	out := make([]model.AllIPTag, len(tags))
	copy(out, tags)
	for i := range out {
		raw := out[i].Value
		loc := i18n.RuleLabel(lang, raw)
		if loc == raw {
			continue
		}
		if raw != "" && strings.HasPrefix(out[i].Label, raw) {
			out[i].Label = loc + strings.TrimPrefix(out[i].Label, raw)
		} else {
			out[i].Label = loc
		}
	}
	return out
}

// LocalizeAttackIPTagsForAPI: ip_total_tag — склейка тегов через запятую;
// каждый тег переводится как правило WAF. Оригинал строки не меняется для zh_CN.
func LocalizeAttackIPTagsForAPI(lang string, rows []model.AttackIPTag) {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return
	}
	for i := range rows {
		if rows[i].IpTotalTag == "" {
			continue
		}
		parts := strings.Split(rows[i].IpTotalTag, ",")
		for j := range parts {
			t := strings.TrimSpace(parts[j])
			if t == "" {
				continue
			}
			parts[j] = i18n.RuleLabel(lang, t)
		}
		rows[i].IpTotalTag = strings.Join(parts, ", ")
	}
}

func toJSONMap(v interface{}) map[string]interface{} {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil
	}
	return m
}

// localizeWafIPStatsForAPI локализует ip_belong и ip_tag в рейтинге IP,
// добавляя ip_tag_raw (сырой тег) для фронта. zh_CN -> исходная структура.
func localizeWafIPStatsForAPI(lang string, data modelresp.WafIPStats) interface{} {
	lang = i18n.NormalizeLang(lang)
	if lang == "zh_CN" {
		return data
	}
	convertRows := func(rows []model.StatsIPCountMore) []interface{} {
		out := make([]interface{}, 0, len(rows))
		for _, row := range rows {
			m := toJSONMap(row)
			if m == nil {
				m = map[string]interface{}{
					"ip": row.IP, "ip_belong": row.IPBelong, "count": row.Count,
				}
			}
			m["ip_belong"] = i18n.KnownRegionLabel(lang, row.IPBelong)
			tags := make([]interface{}, 0, len(row.IPTag))
			for _, tag := range row.IPTag {
				tm := toJSONMap(tag)
				if tm == nil {
					tm = map[string]interface{}{"ip": tag.IP, "cnt": tag.Cnt, "remarks": tag.Remarks}
				}
				tm["ip_tag_raw"] = tag.IPTag
				tm["ip_tag"] = i18n.RuleLabel(lang, tag.IPTag)
				tags = append(tags, tm)
			}
			m["ip_tags"] = tags
			out = append(out, m)
		}
		return out
	}
	return map[string]interface{}{
		"AttackIPOfRange": convertRows(data.AttackIPOfRange),
		"NormalIPOfRange": convertRows(data.NormalIPOfRange),
	}
}
