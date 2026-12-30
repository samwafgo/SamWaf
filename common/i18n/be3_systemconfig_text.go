package i18n

// Remarks системных config-элементов, появившихся позже базового каталога
// systemConfigRemarkEntries (вне task_config.go). Сопоставляем по точному
// исходному тексту: пользовательские/изменённые remarks не переводим.

var be3SystemConfigExtraRemarks = map[string]be3Translation{
	`存量正常IP标签一次性清理完成标记`: {
		En: "One-time cleanup completion marker for legacy normal IP tags",
		Ru: "Метка завершения разовой очистки устаревших тегов обычных IP",
	},
	`上次成功启动的程序版本，用于计算升级须知的版本区间，请勿手工修改`: {
		En: "Program version of the last successful startup, used to compute the version range for upgrade notices; do not edit manually",
		Ru: "Версия программы при последнем успешном запуске; используется для расчёта диапазона версий в уведомлениях об обновлении, не изменяйте вручную",
	},
	`曾经成功启动过的最高程序版本（只升不降），用于识别"程序被降级、数据库却已按新版本迁移"的不一致状态，请勿手工修改`: {
		En: "Highest program version ever started successfully (only increases), used to detect the inconsistent state where the program was downgraded but the database was already migrated to a newer version; do not edit manually",
		Ru: "Наивысшая версия программы, успешно запускавшаяся ранее (только увеличивается); используется для выявления несогласованного состояния, когда программа откатана, а база уже мигрирована под более новую версию, не изменяйте вручную",
	},
	`已确认过的降级告警对应的历史最高版本；曾经运行过的最高版本再次变高时告警会重新出现，请勿手工修改`: {
		En: "Historical highest version acknowledged for the downgrade warning; the warning reappears if the highest version ever run increases again; do not edit manually",
		Ru: "Историческая наивысшая версия, для которой подтверждено предупреждение об откате; предупреждение появится снова, если наивысшая когда-либо запущенная версия снова вырастет, не изменяйте вручную",
	},
}

// SystemConfigRemarkText — SystemConfigRemark плюс remarks вне каталога
// task_config.go. Для zh_CN возвращает raw байт-в-байт.
func SystemConfigRemarkText(lang, item, raw string) string {
	lang = NormalizeLang(lang)
	if lang == langZH {
		return raw
	}
	if tr, ok := be3SystemConfigExtraRemarks[raw]; ok {
		if out := be3Pick(lang, tr); out != "" {
			return out
		}
	}
	return SystemConfigRemark(lang, item, raw)
}
