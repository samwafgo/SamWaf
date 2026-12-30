package wafowasp

import (
	"strings"
	"unicode"
)

// uiLangBase 将请求语言归一化为 zh / en / ru；空或未知语言按 zh 处理。
func uiLangBase(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.IndexAny(s, ",;"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	s = strings.ReplaceAll(s, "-", "_")
	switch {
	case s == "en" || strings.HasPrefix(s, "en_"):
		return "en"
	case s == "ru" || strings.HasPrefix(s, "ru_"):
		return "ru"
	default:
		return "zh"
	}
}

func uiHasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

var auditActionLabels = map[AuditAction]map[string]string{
	AuditDisabled: {
		"zh": "禁用规则",
		"en": "Disable rule",
		"ru": "Отключение правила",
	},
	AuditEnabled: {
		"zh": "启用规则",
		"en": "Enable rule",
		"ru": "Включение правила",
	},
	AuditModified: {
		"zh": "改写规则",
		"en": "Override rule",
		"ru": "Изменение правила",
	},
	AuditReset: {
		"zh": "还原规则",
		"en": "Restore rule",
		"ru": "Восстановление правила",
	},
	AuditTuning: {
		"zh": "调整全局参数",
		"en": "Adjust global tuning",
		"ru": "Настройка глобальных параметров",
	},
	AuditCustomSaved: {
		"zh": "保存自定义扩展文件",
		"en": "Save custom extension file",
		"ru": "Сохранение файла пользовательского расширения",
	},
	AuditCustomToggled: {
		"zh": "启停自定义扩展文件",
		"en": "Toggle custom extension file",
		"ru": "Включение или отключение файла пользовательского расширения",
	},
	AuditCustomDeleted: {
		"zh": "删除自定义扩展文件",
		"en": "Delete custom extension file",
		"ru": "Удаление файла пользовательского расширения",
	},
}

// AuditActionLabelForLang 返回审计动作的展示标签；未知动作原样返回稳定动作码。
func AuditActionLabelForLang(lang string, action AuditAction) string {
	base := uiLangBase(lang)
	labels, ok := auditActionLabels[action]
	if !ok {
		return string(action)
	}
	if v := labels[base]; v != "" {
		return v
	}
	return string(action)
}

var auditNoteTranslations = map[string]map[string]string{
	"保存用户自定义扩展规则并热重载": {
		"en": "Saved custom extension rules and hot-reloaded",
		"ru": "Пользовательские правила расширения сохранены и перезагружены без перезапуска",
	},
	"启用用户自定义扩展文件并热重载": {
		"en": "Enabled custom extension file and hot-reloaded",
		"ru": "Файл пользовательского расширения включён и перезагружен без перезапуска",
	},
	"停用用户自定义扩展文件并热重载": {
		"en": "Disabled custom extension file and hot-reloaded",
		"ru": "Файл пользовательского расширения отключён и перезагружен без перезапуска",
	},
	"删除用户自定义扩展文件并热重载": {
		"en": "Deleted custom extension file and hot-reloaded",
		"ru": "Файл пользовательского расширения удалён и перезагружен без перезапуска",
	},
	"SecRuleRemoveById 写入 10-disabled-rules.conf": {
		"en": "Added SecRuleRemoveById to 10-disabled-rules.conf",
		"ru": "SecRuleRemoveById добавлен в 10-disabled-rules.conf",
	},
	"从 10-disabled-rules.conf 移除 SecRuleRemoveById": {
		"en": "Removed SecRuleRemoveById from 10-disabled-rules.conf",
		"ru": "SecRuleRemoveById удалён из 10-disabled-rules.conf",
	},
	"用户改写内容写入 20-custom-rules.conf": {
		"en": "User override content written to 20-custom-rules.conf",
		"ru": "Пользовательское содержимое правила записано в 20-custom-rules.conf",
	},
	"还原为上游版本，移除所有 override 记录": {
		"en": "Restored upstream version and removed all override records",
		"ru": "Восстановлена исходная версия, все записи override удалены",
	},
}

var auditNoteFallback = map[string]string{
	"en": "System operation",
	"ru": "Системная операция",
}

// LocalizeAuditNote 返回审计日志 note 的展示副本：zh 原样返回；en/ru 翻译已知系统备注，
// 未知中文备注回退为通用系统操作说明（避免非中文界面泄露 Han），纯 ASCII/技术备注保持原样。
func LocalizeAuditNote(lang, note string) string {
	base := uiLangBase(lang)
	if base == "zh" || note == "" {
		return note
	}
	if tr, ok := auditNoteTranslations[note]; ok {
		if v := tr[base]; v != "" {
			return v
		}
	}
	if uiHasHan(note) {
		// 技术型备注中的用户值可能含中文（如自定义 CRS 变量），只翻译系统中文备注，不改写这些数据。
		for _, prefix := range []string{"set crs_var ", "delete crs_var ", "base_config:", "blocking_pl="} {
			if strings.HasPrefix(note, prefix) {
				return note
			}
		}
		return auditNoteFallback[base]
	}
	return note
}
