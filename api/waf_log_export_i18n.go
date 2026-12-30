package api

import "SamWaf/common/i18n"

// logExportMessageENRU: строки, уходящие в c.JSON через gin.H{"message"/"error"} мимо response.Result.
var logExportMessageENRU = map[string][2]string{
	"下载参数不正确":                                          {"Incorrect download parameters", "Некорректные параметры скачивания"},
	"下载请求过多，请稍后重试":                                     {"Too many download requests; please try again later", "Слишком много запросов на скачивание; попробуйте позже"},
	"下载链接无效或已过期":                                       {"Download link is invalid or expired", "Ссылка на скачивание недействительна или истекла"},
	"仅超级管理员可操作日志导出":                                    {"Only super administrators can operate log export", "Экспортом журналов могут управлять только суперпользователи"},
	"任务不可访问":                                           {"Task is not accessible", "Задача недоступна"},
	"任务不存在":                                            {"Task does not exist", "Задача не существует"},
	"任务不存在或不可访问":                                       {"Task does not exist or is not accessible", "Задача не существует или недоступна"},
	"任务创建失败":                                           {"Failed to create task", "Не удалось создать задачу"},
	"任务正在取消，结束后可删除":                                    {"Task is being cancelled and can be deleted once it finishes", "Задача отменяется; её можно будет удалить после завершения"},
	"任务读取失败":                                           {"Failed to read task", "Не удалось прочитать задачу"},
	"分页参数格式不正确":                                        {"Incorrect pagination parameters", "Некорректные параметры пагинации"},
	"分页参数超出范围":                                         {"Pagination parameters out of range", "Параметры пагинации вне допустимого диапазона"},
	"导出任务编号格式不正确":                                      {"Invalid export task ID format", "Неверный формат ID задачи экспорта"},
	"导出执行器尚未就绪，请稍后重试":                                  {"Export executor is not ready yet; please try again later", "Исполнитель экспорта ещё не готов; повторите попытку позже"},
	"导出格式不正确":                                          {"Incorrect export format", "Неверный формат экспорта"},
	"导出队列已满，请稍后重试":                                     {"Export queue is full; please try again later", "Очередь экспорта заполнена; попробуйте позже"},
	"开始时间必须早于结束时间":                                     {"Start time must be earlier than end time", "Время начала должно быть раньше времени окончания"},
	"当前账号无日志导出权限":                                      {"Current account does not have log export permission", "У текущей учётной записи нет прав на экспорт журналов"},
	"排序参数不正确":                                          {"Incorrect sort parameters", "Некорректные параметры сортировки"},
	"数据库暂不可用":                                          {"Database is temporarily unavailable", "База данных временно недоступна"},
	"文件不可访问":                                           {"File is not accessible", "Файл недоступен"},
	"文件不存在或已回收":                                        {"File does not exist or has been reclaimed", "Файл не существует или уже удалён по сроку хранения"},
	"文件回收失败":                                           {"Failed to reclaim file", "Не удалось удалить файл"},
	"文件尚未就绪或已过期":                                       {"File is not ready yet or has expired", "Файл ещё не готов или истёк срок его хранения"},
	"文件正在下载，请稍后删除":                                     {"File is being downloaded; please delete it later", "Файл сейчас скачивается; удалите его позже"},
	"文件读取失败":                                           {"Failed to read file", "Не удалось прочитать файл"},
	"日志包须整包下载，请重新申请下载票据":                               {"Log archives must be downloaded in full; please request a new download ticket", "Пакет журналов необходимо скачивать целиком; запросите новый билет скачивания"},
	"日志导出下载尚未开启":                                       {"Log export download is not enabled", "Скачивание экспорта журналов не включено"},
	"日志导出操作未完成，请稍后重试":                                  {"Log export operation did not complete; please try again later", "Операция экспорта журналов не завершилась; попробуйте позже"},
	"日志表选择不正确":                                         {"Incorrect log table selection", "Неверно выбрана таблица журналов"},
	"时间范围模式不正确":                                        {"Incorrect time range mode", "Неверный режим временного диапазона"},
	"结束时间格式不正确":                                        {"Invalid end time format", "Неверный формат времени окончания"},
	"请在 conf/config.yml 中设置 export_download: true 并重启": {"Set export_download: true in conf/config.yml and restart", "Установите export_download: true в conf/config.yml и перезапустите"},
	"请求标识不正确":                                          {"Invalid request identifier", "Неверный идентификатор запроса"},
	"请选择日志表":                                           {"Please select a log table", "Выберите таблицу журналов"},
	"导出请求过大":                                           {"Export request body is too large", "Тело запроса экспорта слишком велико"},
	"import_table 仅支持 hosts":                           {"import_table only supports hosts", "import_table поддерживает только hosts"},
	"import_code_strategy 仅支持 0 或 1":                   {"import_code_strategy only supports 0 or 1", "import_code_strategy поддерживает только 0 или 1"},
	"读取上传文件失败":                                         {"Failed to read uploaded file", "Не удалось прочитать загруженный файл"},
	"打开上传文件失败":                                         {"Failed to open uploaded file", "Не удалось открыть загруженный файл"},
	"解析 Excel 文件失败":                                    {"Failed to parse Excel file", "Не удалось разобрать файл Excel"},
	"读取 Sheet1 失败":                                     {"Failed to read Sheet1", "Не удалось прочитать Sheet1"},
}

func LocalizeLogExportMessage(lang, raw string) string {
	lang = i18n.NormalizeLang(lang)
	if lang == "zh_CN" {
		return raw
	}
	pair, ok := logExportMessageENRU[raw]
	if !ok {
		return i18n.Message(lang, raw)
	}
	if lang == "ru_RU" {
		return pair[1]
	}
	return pair[0]
}
