package i18n

// Дополнительные сообщения, найденные аудитом переводов: динамические фразы
// синхронизации/исключений threat-intel и удаления архивных шардов.
// Вынесены отдельно от замороженного каталога msg_data_*.go (590 ключей в testdata).
var auditExtraMessages = map[string]msgTranslation{
	"同步完成，成功 %d 个":         {En: "Sync completed: %d succeeded", Ru: "Синхронизация завершена, успешно: %d"},
	"同步完成，成功 %d 个，失败 %d 个": {En: "Sync completed: %d succeeded, %d failed", Ru: "Синхронизация завершена: успешно %d, ошибок %d"},
	"添加成功：已从 %d 个渠道剔除 %d 条，WAF 层已即时生效，系统防火墙正在后台重建":            {En: "Added successfully: from %d channels, %d entries removed; the WAF layer is in effect immediately, and the system firewall is being rebuilt in the background", Ru: "Добавлено успешно: из %d каналов исключено %d записей; на уровне WAF изменения действуют сразу, системный брандмауэр перестраивается в фоне"},
	"添加成功，但**未匹配到任何威胁情报条目**：该地址属于网段 %s，需要排除整段才会生效":            {En: "Added successfully, but **no threat intelligence entry matched**: the address belongs to subnet %s; exclude the whole subnet for it to take effect", Ru: "Добавлено успешно, но **не найдено ни одной записи разведданных об угрозах**: адрес входит в подсеть %s; чтобы изменение вступило в силу, исключите всю подсеть"},
	"添加成功，但未匹配到任何威胁情报条目（该地址当前不在任何启用渠道的情报里，排除条目会一直保留并对后续同步生效）": {En: "Added successfully, but no threat intelligence entry matched (the address is not currently in any enabled channel's intelligence; the exclusion is retained and applied to future syncs)", Ru: "Добавлено успешно, но ни одна запись разведданных об угрозах не совпала (адрес сейчас отсутствует в данных ни одного включённого канала; исключение сохраняется и применяется при последующих синхронизациях)"},
	"已删除归档文件 %s（含 %d 个关联文件）":                                  {En: "Deleted archive file %s (including %d related files)", Ru: "Удалён архивный файл %s (включая %d связанных файлов)"},
	"已丢分区表 %s":      {En: "Dropped: %s", Ru: "Удалено: %s"},
	"分区表已不存在，仅清理记录": {En: "The partition table no longer exists; only the records were cleaned up", Ru: "Таблица раздела уже не существует; очищены только записи"},
}

func init() {
	registerMessages(auditExtraMessages)
}
