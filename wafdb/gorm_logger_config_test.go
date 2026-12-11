package wafdb

import (
	"context"
	"errors"
	"testing"
	"time"

	"SamWaf/global"
	sqlite "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// 护栏：db_debug_enable 关闭时主库挂载的必须是 Error 级且忽略 record not found 的 GormZLogger。
// 若退回 gorm.Config{} 的内置默认 logger（Warn 级、不忽略），First()/Take() 未命中会把
// "record not found" 连同完整 SQL 直写 stdout（gorm 级别数值越大越啰嗦，Warn>=Error 即触发）。
func TestGormZLoggerForConfigLevels(t *testing.T) {
	old := global.GWAF_LOG_DEBUG_DB_ENABLE
	defer func() { global.GWAF_LOG_DEBUG_DB_ENABLE = old }()

	global.GWAF_LOG_DEBUG_DB_ENABLE = false
	l := NewGormZLoggerForConfig()
	if l.LogLevel != logger.Error {
		t.Fatalf("debug 关闭时应为 Error 级， got %v", l.LogLevel)
	}
	if !l.IgnoreRecordNotFound {
		t.Fatal("debug 关闭时必须忽略 record not found")
	}

	global.GWAF_LOG_DEBUG_DB_ENABLE = true
	l = NewGormZLoggerForConfig()
	if l.LogLevel != logger.Info {
		t.Fatalf("debug 开启时应为 Info 级， got %v", l.LogLevel)
	}
}

// 挂了 Error 级 logger 后，record not found 照常返回给调用方，只是不再落地。
func TestGormZLoggerRecordNotFoundStillReturned(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	type task struct {
		Id     int
		Status string
	}
	if err := db.AutoMigrate(&task{}); err != nil {
		t.Fatal(err)
	}
	db = db.Session(&gorm.Session{Logger: NewGormZLoggerForConfig()})
	var v task
	if err := db.Where("status = ?", "queued").First(&v).Error; err == nil {
		t.Fatal("应返回 record not found")
	}
}

// 护栏：GormZLogger.Trace 在无需输出日志时不得调用 fc()，防止生产环境每条正常 SQL 触发 ExplainSQL 空跑分配。
func TestGormZLoggerTraceLazyFC(t *testing.T) {
	ctx := context.Background()
	now := time.Now()

	cases := []struct {
		name      string
		level     logger.LogLevel
		ignoreRNF bool
		elapsed   time.Duration
		err       error
		wantCalls int
	}{
		{name: "silent_skips_fc", level: logger.Silent, ignoreRNF: true, err: errors.New("boom"), wantCalls: 0},
		{name: "error_level_normal_sql_skips_fc", level: logger.Error, ignoreRNF: true, err: nil, wantCalls: 0},
		{name: "error_level_record_not_found_ignored_skips_fc", level: logger.Error, ignoreRNF: true, err: gorm.ErrRecordNotFound, wantCalls: 0},
		{name: "error_level_slow_sql_without_err_skips_fc", level: logger.Error, ignoreRNF: true, elapsed: 2 * time.Second, err: nil, wantCalls: 0},
		{name: "error_level_real_err_calls_fc", level: logger.Error, ignoreRNF: true, err: errors.New("boom"), wantCalls: 1},
		{name: "error_level_record_not_found_not_ignored_calls_fc", level: logger.Error, ignoreRNF: false, err: gorm.ErrRecordNotFound, wantCalls: 1},
		{name: "warn_level_fast_sql_skips_fc", level: logger.Warn, ignoreRNF: true, elapsed: 10 * time.Millisecond, err: nil, wantCalls: 0},
		{name: "warn_level_slow_sql_calls_fc", level: logger.Warn, ignoreRNF: true, elapsed: 2 * time.Second, err: nil, wantCalls: 1},
		{name: "info_level_normal_sql_calls_fc", level: logger.Info, ignoreRNF: true, elapsed: 1 * time.Millisecond, err: nil, wantCalls: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := &GormZLogger{
				SlowThreshold:        time.Second,
				IgnoreRecordNotFound: tc.ignoreRNF,
				LogLevel:             tc.level,
			}
			calls := 0
			fc := func() (string, int64) {
				calls++
				return "SELECT 1", 1
			}
			l.Trace(ctx, now.Add(-tc.elapsed), fc, tc.err)
			if calls != tc.wantCalls {
				t.Fatalf("fc 调用次数 = %d, want %d", calls, tc.wantCalls)
			}
		})
	}
}
