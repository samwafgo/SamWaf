package i18n

import "testing"

func TestSystemConfigRemarkTextExtra(t *testing.T) {
	cases := []struct {
		item string
		raw  string
		en   string
		ru   string
	}{
		{
			"ip_tag_benign_cleaned",
			"存量正常IP标签一次性清理完成标记",
			"One-time cleanup completion marker for legacy normal IP tags",
			"Метка завершения разовой очистки устаревших тегов обычных IP",
		},
		{
			"last_run_version",
			"上次成功启动的程序版本，用于计算升级须知的版本区间，请勿手工修改",
			"Program version of the last successful startup, used to compute the version range for upgrade notices; do not edit manually",
			"Версия программы при последнем успешном запуске; используется для расчёта диапазона версий в уведомлениях об обновлении, не изменяйте вручную",
		},
		{
			"max_run_version",
			`曾经成功启动过的最高程序版本（只升不降），用于识别"程序被降级、数据库却已按新版本迁移"的不一致状态，请勿手工修改`,
			"Highest program version ever started successfully (only increases), used to detect the inconsistent state where the program was downgraded but the database was already migrated to a newer version; do not edit manually",
			"Наивысшая версия программы, успешно запускавшаяся ранее (только увеличивается); используется для выявления несогласованного состояния, когда программа откатана, а база уже мигрирована под более новую версию, не изменяйте вручную",
		},
		{
			"downgrade_notice_ack",
			"已确认过的降级告警对应的历史最高版本；曾经运行过的最高版本再次变高时告警会重新出现，请勿手工修改",
			"Historical highest version acknowledged for the downgrade warning; the warning reappears if the highest version ever run increases again; do not edit manually",
			"Историческая наивысшая версия, для которой подтверждено предупреждение об откате; предупреждение появится снова, если наивысшая когда-либо запущенная версия снова вырастет, не изменяйте вручную",
		},
	}
	for _, tc := range cases {
		if got := SystemConfigRemarkText(langZH, tc.item, tc.raw); got != tc.raw {
			t.Errorf("zh %s = %q, want raw %q", tc.item, got, tc.raw)
		}
		if got := SystemConfigRemarkText(langEN, tc.item, tc.raw); got != tc.en || hasHanLabel(got) {
			t.Errorf("en %s = %q, want %q", tc.item, got, tc.en)
		}
		if got := SystemConfigRemarkText(langRU, tc.item, tc.raw); got != tc.ru || hasHanLabel(got) {
			t.Errorf("ru %s = %q, want %q", tc.item, got, tc.ru)
		}
		// Пользовательская/изменённая remark не подменяется переводом.
		custom := "my custom remark"
		if got := SystemConfigRemarkText(langEN, tc.item, custom); got != custom {
			t.Errorf("en custom %s = %q, want %q", tc.item, got, custom)
		}
	}
	// Базовый Remark из task_config.go продолжает переводиться через Text-обёртку.
	if got := SystemConfigRemarkText(langEN, "record_max_req_body_length", "记录请求最大报文"); got == "记录请求最大报文" || hasHanLabel(got) {
		t.Errorf("base remark not translated: %q", got)
	}
}
