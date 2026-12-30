package api

import (
	"SamWaf/common/i18n"
	"SamWaf/waftask"
	"regexp"
)

// Точные системные тексты статусов retention (waftask/task_stats_cleanup.go,
// task_log_cleanup_status.go, task_clean_archive.go). Возвращаются на выдаче
// API для языка запроса; zh_CN/пустой язык — исходные строки байт-в-байт.
var retentionStatusText = map[string][2]string{
	"SQLite 删除数据不会自动缩小文件体积，需执行压缩回收空间（VACUUM）；压缩期间需要约 1.2 倍当前库体积的可用磁盘空间": {
		"SQLite does not shrink the file automatically after deleting data; run compaction (VACUUM) to reclaim space. During compaction about 1.2x the current database size of free disk space is required",
		"SQLite не уменьшает размер файла автоматически после удаления данных; выполните сжатие (VACUUM) для освобождения места. Во время сжатия требуется около 1,2 от текущего размера базы свободного места на диске",
	},
	"PostgreSQL 将执行在线 VACUUM（不阻塞业务读写），标记已删除空间供后续写入复用": {
		"PostgreSQL runs online VACUUM (without blocking reads/writes) and marks deleted space for reuse by later writes",
		"PostgreSQL выполнит онлайн VACUUM (без блокировки чтения и записи) и отметит удалённое пространство для повторного использования при последующих записях",
	},
	"MySQL 在线压缩(OPTIMIZE TABLE)可能锁表，建议在维护窗口由 DBA 手动执行": {
		"MySQL online compaction (OPTIMIZE TABLE) may lock tables; have a DBA run it manually during a maintenance window",
		"Онлайн-сжатие MySQL (OPTIMIZE TABLE) может блокировать таблицы; рекомендуется выполнить его вручную во время окна обслуживания силами DBA",
	},
	"当前数据库引擎采用整表 DROP 回收归档空间，无需在线文件压缩（仅 SQLite 支持）": {
		"The current database engine reclaims archive space by dropping whole tables; online file compaction is not needed (SQLite only)",
		"Текущий движок базы данных освобождает пространство архива удалением целых таблиц; онлайн-сжатие файлов не требуется (только SQLite)",
	},
	"SQLite 实时库删除历史行后不会自动缩小文件体积，可执行压缩回收空间（checkpoint + VACUUM）": {
		"After deleting historical rows the SQLite live database does not shrink automatically; run compaction (checkpoint + VACUUM) to reclaim space",
		"После удаления исторических строк живая база SQLite не уменьшается автоматически; выполните сжатие (checkpoint + VACUUM) для освобождения места",
	},
	"日志库写锁繁忙，压缩已延后，请稍后重试": {
		"Log database write lock is busy; compaction has been deferred. Please try again later",
		"Блокировка записи базы данных журналов занята; сжатие отложено. Повторите попытку позже",
	},
	"日志库写锁被其他任务占用超过 30 秒，本轮已延后清理": {
		"The log database write lock was held by another task for over 30 seconds; cleanup has been deferred this round",
		"Блокировка записи базы данных журналов удерживалась другой задачей более 30 секунд; очистка в этом раунде отложена",
	},
}

// Шаблоны статистических предупреждений: на входе уже подставленные числа
// (fmt.Sprintf), поэтому разбираем строку регуляркой и сохраняем все значения.
var retentionStatusTemplates = []struct {
	re *regexp.Regexp
	en string
	ru string
}{
	{
		regexp.MustCompile(`^统计库当前占用 ([0-9]+(?:\.[0-9]+)?) MB（已超过 ([0-9]+(?:\.[0-9]+)?) MB 告警阈值），建议启用数据保留策略并执行清理与空间压缩$`),
		"Statistics database uses %s MB (exceeds the %s MB warning threshold); enable a data retention policy and run cleanup plus space compaction",
		"Статистическая база занимает %s MB (превышен порог предупреждения %s MB); включите политику хранения данных и выполните очистку со сжатием",
	},
	{
		regexp.MustCompile(`^统计库当前占用 ([0-9]+(?:\.[0-9]+)?) MB（已超过 ([0-9]+(?:\.[0-9]+)?) MB 告警阈值），建议启用数据保留策略并执行清理$`),
		"Statistics database uses %s MB (exceeds the %s MB warning threshold); enable a data retention policy and run cleanup",
		"Статистическая база занимает %s MB (превышен порог предупреждения %s MB); включите политику хранения данных и выполните очистку",
	},
	{
		regexp.MustCompile(`^统计库存在约 ([0-9]+(?:\.[0-9]+)?) MB 空闲页可回收（占比 ([0-9]+(?:\.[0-9]+)?)%），建议执行空间压缩释放磁盘$`),
		"About %s MB of free pages in the statistics database can be reclaimed (%s%%); run space compaction to free disk space",
		"В статистической базе можно освободить около %s MB свободных страниц (%s%%); выполните сжатие пространства, чтобы освободить место на диске",
	},
}

func localizeRetentionStatusText(lang, raw string) string {
	if raw == "" || i18n.NormalizeLang(lang) == "zh_CN" {
		return raw
	}
	if tr, ok := retentionStatusText[raw]; ok {
		if i18n.NormalizeLang(lang) == "ru_RU" {
			return tr[1]
		}
		return tr[0]
	}
	for _, tpl := range retentionStatusTemplates {
		if m := tpl.re.FindStringSubmatch(raw); m != nil {
			out := tpl.en
			if i18n.NormalizeLang(lang) == "ru_RU" {
				out = tpl.ru
			}
			return formatRetentionPercent(out, m)
		}
	}
	return localizeRetentionKnownError(lang, raw)
}

func formatRetentionPercent(tpl string, args []string) string {
	// args[0] — весь матч; значения подставляем по порядку через %
	out := make([]byte, 0, len(tpl)+16)
	ai := 1
	for i := 0; i < len(tpl); i++ {
		if tpl[i] == '%' && i+1 < len(tpl) && tpl[i+1] == '%' {
			out = append(out, '%')
			i++
			continue
		}
		if tpl[i] == '%' && i+1 < len(tpl) && tpl[i+1] == 's' && ai < len(args) {
			out = append(out, args[ai]...)
			ai++
			i++
			continue
		}
		out = append(out, tpl[i])
	}
	return string(out)
}

// localizeRetentionKnownError переводит известные системные сообщения через
// каталог i18n, но никогда не подставляет generic "Operation failed" для
// незнакомого текста (ошибки СУБД/неизвестные строки остаются как есть).
func localizeRetentionKnownError(lang, raw string) string {
	if raw == "" || i18n.NormalizeLang(lang) == "zh_CN" {
		return raw
	}
	tr := i18n.Message(lang, raw)
	if tr == "Operation failed" || tr == "Не удалось выполнить операцию" {
		return raw
	}
	return tr
}

func localizeStatsDBStatus(lang string, st waftask.StatsDBStatus) waftask.StatsDBStatus {
	cp := st
	cp.VacuumNote = localizeRetentionStatusText(lang, st.VacuumNote)
	cp.WarningReason = localizeRetentionStatusText(lang, st.WarningReason)
	cp.LastOpError = localizeRetentionKnownError(lang, st.LastOpError)
	return cp
}

func localizeLogDBStatus(lang string, st waftask.LogDBStatus) waftask.LogDBStatus {
	cp := st
	cp.VacuumNote = localizeRetentionStatusText(lang, st.VacuumNote)
	cp.LastSkippedReason = localizeRetentionStatusText(lang, st.LastSkippedReason)
	cp.LastOpError = localizeRetentionKnownError(lang, st.LastOpError)
	return cp
}
