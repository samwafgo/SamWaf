package api

import (
	"SamWaf/common/i18n"
	"SamWaf/model"
)

// builtinRetentionRemarks 映射在 wafdb/migrations_core.go 中以默认策略写入库里的备注。
// 只翻译与内置文本完全一致的备注，用户自定义备注保持原样。
var builtinRetentionRemarks = map[string]struct {
	en string
	ru string
}{
	"IP日统计-按day字段判断天数,保留day值最大(最新)的行": {
		en: "IP daily stats — retention days based on the day field; keep rows with the largest (latest) day value",
		ru: "Суточная статистика IP — срок хранения по полю day; сохраняются строки с наибольшим (самым новым) значением day",
	},
	"IP城市日统计-按day字段判断天数,保留day值最大(最新)的行": {
		en: "IP city daily stats — retention days based on the day field; keep rows with the largest (latest) day value",
		ru: "Суточная статистика IP по городам — срок хранения по полю day; сохраняются строки с наибольшим (самым новым) значением day",
	},
	"IP标签-按create_time判断天数,按update_time排序保留最近活跃的行": {
		en: "IP tags — retention days based on create_time; ordered by update_time, keep the most recently active rows",
		ru: "IP-теги — срок хранения по create_time; сортировка по update_time, сохраняются самые недавно активные строки",
	},
	"行为×目标日汇总-按day字段判断天数,保留day值最大(最新)的行": {
		en: "Action × target daily summary — retention days based on the day field; keep rows with the largest (latest) day value",
		ru: "Суточная сводка «действие × цель» — срок хранения по полю day; сохраняются строки с наибольшим (самым новым) значением day",
	},
	"行为×UA日汇总-按day字段判断天数,保留day值最大(最新)的行": {
		en: "Action × UA daily summary — retention days based on the day field; keep rows with the largest (latest) day value",
		ru: "Суточная сводка «действие × User-Agent» — срок хранения по полю day; сохраняются строки с наибольшим (самым новым) значением day",
	},
	"目标×规则日汇总-按day字段判断天数,保留day值最大(最新)的行": {
		en: "Target × rule daily summary — retention days based on the day field; keep rows with the largest (latest) day value",
		ru: "Суточная сводка «цель × правило» — срок хранения по полю day; сохраняются строки с наибольшим (самым новым) значением day",
	},
	"实时安全动态事件-按create_time判断天数,保留最新事件行": {
		en: "Real-time security incident events — retention days based on create_time; keep the latest event rows",
		ru: "События динамики безопасности в реальном времени — срок хранения по create_time; сохраняются самые новые строки событий",
	},
}

func localizeRetentionRemark(lang, raw string) string {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return raw
	}
	tr, ok := builtinRetentionRemarks[raw]
	if !ok {
		return raw
	}
	if i18n.NormalizeLang(lang) == "ru_RU" {
		return tr.ru
	}
	return tr.en
}

func localizeRetentionPolicy(lang string, p model.DataRetentionPolicy) model.DataRetentionPolicy {
	p.Remarks = localizeRetentionRemark(lang, p.Remarks)
	return p
}

func localizeRetentionPolicyList(lang string, policies []model.DataRetentionPolicy) []model.DataRetentionPolicy {
	out := make([]model.DataRetentionPolicy, len(policies))
	for idx, p := range policies {
		out[idx] = localizeRetentionPolicy(lang, p)
	}
	return out
}
