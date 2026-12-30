package i18n

// Системные сообщения middleware приложения (вне response.*). Держим
// отдельным словарём, а не в msgCatalog: msgCatalog зафиксирован гейтом
// TestMsgCatalogMatchesTestdataAndQuality на 590 строках аудита.

const (
	appManageDisabledZH    = "应用管理功能未开启，请在 conf/config.yml 中设置 application_manage: true 后重启"
	appOperationPasswordZH = "应用操作密码错误或未设置"
)

// AppManageDisabledMessage — HTTP 403 middleware AppManageEnabled.
func AppManageDisabledMessage(lang string) string {
	switch NormalizeLang(lang) {
	case langEN:
		return "Application management is not enabled. Set application_manage: true in conf/config.yml and restart."
	case langRU:
		return "Управление приложениями не включено. Установите application_manage: true в conf/config.yml и перезапустите сервис."
	default:
		return appManageDisabledZH
	}
}

// AppOperationPasswordMessage — HTTP 401 middleware AppOpPasswordRequired.
func AppOperationPasswordMessage(lang string) string {
	switch NormalizeLang(lang) {
	case langEN:
		return "Application operation password is incorrect or not set"
	case langRU:
		return "Пароль операции с приложением неверен или не задан"
	default:
		return appOperationPasswordZH
	}
}
