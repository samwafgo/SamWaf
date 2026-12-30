package api

import (
	"SamWaf/global"
	"SamWaf/waftask"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func hanInRetentionTest(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestRetentionStatusTextLocalization(t *testing.T) {
	exactLiteral := []string{
		"SQLite 删除数据不会自动缩小文件体积，需执行压缩回收空间（VACUUM）；压缩期间需要约 1.2 倍当前库体积的可用磁盘空间",
		"PostgreSQL 将执行在线 VACUUM（不阻塞业务读写），标记已删除空间供后续写入复用",
		"MySQL 在线压缩(OPTIMIZE TABLE)可能锁表，建议在维护窗口由 DBA 手动执行",
		"当前数据库引擎采用整表 DROP 回收归档空间，无需在线文件压缩（仅 SQLite 支持）",
		"SQLite 实时库删除历史行后不会自动缩小文件体积，可执行压缩回收空间（checkpoint + VACUUM）",
		"日志库写锁繁忙，压缩已延后，请稍后重试",
		"日志库写锁被其他任务占用超过 30 秒，本轮已延后清理",
	}
	for _, raw := range exactLiteral {
		if got := localizeRetentionStatusText("zh_CN", raw); got != raw {
			t.Errorf("zh changed for %q: %q", raw, got)
		}
		if got := localizeRetentionStatusText("", raw); got != raw {
			t.Errorf("empty lang changed for %q: %q", raw, got)
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeRetentionStatusText(lang, raw)
			if got == raw || got == "" || hanInRetentionTest(got) {
				t.Errorf("%s %q bad: %q", lang, raw, got)
			}
			if strings.Contains(got, "Operation failed") || strings.Contains(got, "Не удалось выполнить операцию") {
				t.Errorf("%s fell to generic: %q", lang, got)
			}
		}
	}

	// Реальные fmt.Sprintf-строки из waftask/task_stats_cleanup.go с числами и %.
	formatted := []struct {
		raw    string
		wanted []string
	}{
		{
			fmt.Sprintf("统计库当前占用 %.2f MB（已超过 %.0f MB 告警阈值），建议启用数据保留策略并执行清理与空间压缩", 12.34, 256.0),
			[]string{"12.34", "256"},
		},
		{
			fmt.Sprintf("统计库存在约 %.2f MB 空闲页可回收（占比 %.0f%%），建议执行空间压缩释放磁盘", 12.34, 75.0),
			[]string{"12.34", "75", "%"},
		},
		{
			fmt.Sprintf("统计库当前占用 %.2f MB（已超过 %.0f MB 告警阈值），建议启用数据保留策略并执行清理", 12.34, 256.0),
			[]string{"12.34", "256"},
		},
	}
	for _, tc := range formatted {
		if got := localizeRetentionStatusText("zh_CN", tc.raw); got != tc.raw {
			t.Errorf("zh template changed: %q", got)
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := localizeRetentionStatusText(lang, tc.raw)
			if got == tc.raw || hanInRetentionTest(got) {
				t.Errorf("%s template raw=%q got=%q", lang, tc.raw, got)
			}
			for _, want := range tc.wanted {
				if !strings.Contains(got, want) {
					t.Errorf("%s template lost %q: %q", lang, want, got)
				}
			}
		}
	}
	// Точная проверка сохранения VACUUM/PostgreSQL/checkpoint.
	if en := localizeRetentionStatusText("en_US", exactLiteral[0]); !strings.Contains(en, "VACUUM") || !strings.Contains(en, "1.2") {
		t.Fatalf("sqlite note lost VACUUM/1.2: %q", en)
	}
	if ru := localizeRetentionStatusText("ru_RU", exactLiteral[1]); !strings.Contains(ru, "PostgreSQL") || !strings.Contains(ru, "VACUUM") {
		t.Fatalf("postgres note lost keywords: %q", ru)
	}

	// Точные строки всех 3 шаблонов: числа/единицы сохранены, %% свёрнут в %.
	exactTemplates := []struct {
		raw string
		en  string
		ru  string
	}{
		{
			fmt.Sprintf("统计库当前占用 %.2f MB（已超过 %.0f MB 告警阈值），建议启用数据保留策略并执行清理与空间压缩", 12.34, 256.0),
			"Statistics database uses 12.34 MB (exceeds the 256 MB warning threshold); enable a data retention policy and run cleanup plus space compaction",
			"Статистическая база занимает 12.34 MB (превышен порог предупреждения 256 MB); включите политику хранения данных и выполните очистку со сжатием",
		},
		{
			fmt.Sprintf("统计库当前占用 %.2f MB（已超过 %.0f MB 告警阈值），建议启用数据保留策略并执行清理", 12.34, 256.0),
			"Statistics database uses 12.34 MB (exceeds the 256 MB warning threshold); enable a data retention policy and run cleanup",
			"Статистическая база занимает 12.34 MB (превышен порог предупреждения 256 MB); включите политику хранения данных и выполните очистку",
		},
		{
			fmt.Sprintf("统计库存在约 %.2f MB 空闲页可回收（占比 %.0f%%），建议执行空间压缩释放磁盘", 12.34, 75.0),
			"About 12.34 MB of free pages in the statistics database can be reclaimed (75%); run space compaction to free disk space",
			"В статистической базе можно освободить около 12.34 MB свободных страниц (75%); выполните сжатие пространства, чтобы освободить место на диске",
		},
	}
	for _, tc := range exactTemplates {
		gotEn := localizeRetentionStatusText("en_US", tc.raw)
		if gotEn != tc.en {
			t.Errorf("en exact mismatch:\n got: %q\nwant: %q", gotEn, tc.en)
		}
		if strings.Contains(gotEn, "%%") {
			t.Errorf("en still has %%%%: %q", gotEn)
		}
		gotRu := localizeRetentionStatusText("ru_RU", tc.raw)
		if gotRu != tc.ru {
			t.Errorf("ru exact mismatch:\n got: %q\nwant: %q", gotRu, tc.ru)
		}
		if strings.Contains(gotRu, "%%") {
			t.Errorf("ru still has %%%%: %q", gotRu)
		}
	}
	thirdEn := localizeRetentionStatusText("en_US", fmt.Sprintf("统计库存在约 %.2f MB 空闲页可回收（占比 %.0f%%），建议执行空间压缩释放磁盘", 12.34, 75.0))
	if !strings.Contains(thirdEn, "(75%)") || strings.Contains(thirdEn, "75%%") {
		t.Errorf("en percent formatting wrong: %q", thirdEn)
	}
	thirdRu := localizeRetentionStatusText("ru_RU", fmt.Sprintf("统计库存在约 %.2f MB 空闲页可回收（占比 %.0f%%），建议执行空间压缩释放磁盘", 12.34, 75.0))
	if !strings.Contains(thirdRu, "(75%)") || strings.Contains(thirdRu, "75%%") {
		t.Errorf("ru percent formatting wrong: %q", thirdRu)
	}
}

func TestRetentionStatusStructLocalizationDoesNotMutateSource(t *testing.T) {
	st := waftask.StatsDBStatus{
		VacuumNote:    "SQLite 删除数据不会自动缩小文件体积，需执行压缩回收空间（VACUUM）；压缩期间需要约 1.2 倍当前库体积的可用磁盘空间",
		WarningReason: fmt.Sprintf("统计库当前占用 %.2f MB（已超过 %.0f MB 告警阈值），建议启用数据保留策略并执行清理与空间压缩", 12.34, 256.0),
		MaintMode:     "vacuum",
		LastOp:        "cleanup",
		LastOpError:   "database is locked",
	}
	origVacuum, origWarning := st.VacuumNote, st.WarningReason

	got := localizeStatsDBStatus("ru_RU", st)
	if hanInRetentionTest(got.VacuumNote) || hanInRetentionTest(got.WarningReason) {
		t.Fatalf("stats status ru still has Han: %+v", got)
	}
	if got.MaintMode != "vacuum" || got.LastOp != "cleanup" || got.LastOpError != "database is locked" {
		t.Fatalf("code/ASCII fields were altered: %+v", got)
	}
	if !strings.Contains(got.WarningReason, "12.34") || !strings.Contains(got.WarningReason, "256") {
		t.Fatalf("stats warning lost numbers: %q", got.WarningReason)
	}
	if st.VacuumNote != origVacuum || st.WarningReason != origWarning {
		t.Fatalf("source struct mutated")
	}
	if zh := localizeStatsDBStatus("zh_CN", st); zh.VacuumNote != origVacuum || zh.WarningReason != origWarning {
		t.Fatalf("zh stats status changed")
	}

	logSt := waftask.LogDBStatus{
		VacuumNote:        "SQLite 实时库删除历史行后不会自动缩小文件体积，可执行压缩回收空间（checkpoint + VACUUM）",
		LastSkippedReason: "日志库写锁繁忙，压缩已延后，请稍后重试",
		LastOpError:       "获取分库列表失败: disk I/O error",
		MaintMode:         "cleanup",
		LastOp:            "vacuum",
	}
	logRu := localizeLogDBStatus("ru_RU", logSt)
	if hanInRetentionTest(logRu.VacuumNote) || hanInRetentionTest(logRu.LastSkippedReason) || hanInRetentionTest(logRu.LastOpError) {
		t.Fatalf("log status ru has Han: %+v", logRu)
	}
	if !strings.Contains(logRu.LastOpError, "disk I/O error") {
		t.Fatalf("log last_op_error lost English detail: %q", logRu.LastOpError)
	}
	if logSt.LastSkippedReason != "日志库写锁繁忙，压缩已延后，请稍后重试" {
		t.Fatalf("log source mutated")
	}

	// Неизвестная китайская ошибка СУБД не должна превращаться в generic.
	unknown := "某未知数据库错误"
	if got := localizeRetentionKnownError("en_US", unknown); got != unknown {
		t.Fatalf("unknown Chinese error must stay source, got %q", got)
	}
	if got := localizeRetentionKnownError("en_US", "统计数据库未初始化"); got != "Statistics database is not initialized" {
		t.Fatalf("known error translation failed: %q", got)
	}
}

func TestRetentionStatusHandlersNilDBLocalized(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oldStats, oldLog := global.GWAF_LOCAL_STATS_DB, global.GWAF_LOCAL_LOG_DB
	global.GWAF_LOCAL_STATS_DB = (*gorm.DB)(nil)
	global.GWAF_LOCAL_LOG_DB = (*gorm.DB)(nil)
	t.Cleanup(func() {
		global.GWAF_LOCAL_STATS_DB = oldStats
		global.GWAF_LOCAL_LOG_DB = oldLog
	})

	call := func(handler func(*gin.Context), lang, path string) map[string]interface{} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if lang != "" {
			req.Header.Set("X-Lang", lang)
		}
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = req
		c.Set("is_openapi", true)
		handler(c)
		var out map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s response %q: %v", lang, rec.Body.String(), err)
		}
		return out
	}

	api := &WafDataRetentionApi{}
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		out := call(api.GetStatsStatusApi, lang, "/api/v1/wafhost/dataretention/stats_status")
		msg, _ := out["msg"].(string)
		if msg == "" {
			t.Fatalf("%s empty msg: %v", lang, out)
		}
		if lang == "zh_CN" {
			if msg != "获取统计库状态失败:统计数据库未初始化" {
				t.Fatalf("zh msg changed: %q", msg)
			}
		} else if hanInRetentionTest(msg) || msg == "Operation failed" || msg == "Не удалось выполнить операцию" {
			t.Fatalf("%s stats error msg bad: %q", lang, msg)
		}

		outLog := call(api.GetLogStatusApi, lang, "/api/v1/wafhost/dataretention/log_status")
		msgLog, _ := outLog["msg"].(string)
		if lang == "zh_CN" {
			if msgLog != "获取日志库状态失败:日志数据库未初始化" {
				t.Fatalf("zh log msg changed: %q", msgLog)
			}
		} else if hanInRetentionTest(msgLog) || msgLog == "Operation failed" || msgLog == "Не удалось выполнить операцию" {
			t.Fatalf("%s log error msg bad: %q", lang, msgLog)
		}
	}
}
