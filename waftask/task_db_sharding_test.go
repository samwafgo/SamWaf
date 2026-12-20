package waftask

import (
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/wafdb/dialect"
	"path/filepath"
	"testing"
	"time"

	sqlitedriver "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestParsePeriodSeq(t *testing.T) {
	cases := []struct {
		name      string
		periodKey string
		want      int
	}{
		{"access_log_202612", "202612", 1},
		{"access_log_202612_02", "202612", 2},
		{"access_log_202612_11", "202612", 11},
		{"local_log_202612.db", "202612", 1},
		{"local_log_202612_05.db", "202612", 5},
		{"event_payload_202612_09", "202612", 9},
		{"access_log_202611_02", "202612", 0},
		{"access_log_20261218150000", "202612", 0},
		{"access_log", "202612", 0},
		{"", "202612", 0},
		{"access_log_202612_02", "", 0},
	}
	for _, tc := range cases {
		if got := parsePeriodSeq(tc.name, tc.periodKey); got != tc.want {
			t.Errorf("parsePeriodSeq(%q, %q) = %d, want %d", tc.name, tc.periodKey, got, tc.want)
		}
	}
}

func TestNextPeriodSeqMonotonicAfterDeletion(t *testing.T) {
	db, err := gorm.Open(sqlitedriver.Open(filepath.Join(t.TempDir(), "core.db")), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open sqlite memory failed: %v", err)
	}
	if sqlDB, err := db.DB(); err == nil {
		defer sqlDB.Close()
	}
	if err := db.AutoMigrate(&model.ShareDb{}); err != nil {
		t.Fatalf("migrate share_dbs failed: %v", err)
	}

	prevCore, prevLog := global.GWAF_LOCAL_DB, global.GWAF_LOCAL_LOG_DB
	global.GWAF_LOCAL_DB = db
	global.GWAF_LOCAL_LOG_DB = nil
	dialect.Register(&dialect.SQLiteDialect{})
	defer func() {
		global.GWAF_LOCAL_DB = prevCore
		global.GWAF_LOCAL_LOG_DB = prevLog
	}()

	// 模拟同月早期分片 _01、_02 已被 7 天保留期回收，库里只剩 _03 ~ _08（共 6 条）
	names := []string{
		"access_log_202612_03",
		"access_log_202612_04",
		"access_log_202612_05",
		"access_log_202612_06",
		"access_log_202612_07",
		"access_log_202612_08",
	}
	now := customtype.JsonTime(time.Now())
	for _, name := range names {
		row := model.ShareDb{
			BaseOrm: baseorm.BaseOrm{
				Id:          "id_" + name,
				USER_CODE:   "u1",
				Tenant_ID:   "t1",
				CREATE_TIME: now,
				UPDATE_TIME: now,
			},
			DbLogicType: "log",
			FileName:    name,
			PeriodKey:   "202612",
		}
		if err := db.Create(&row).Error; err != nil {
			t.Fatalf("insert share_db %s failed: %v", name, err)
		}
	}

	// 旧 COUNT(*)+1 会算出 7 撞上 _07；修复后必须取 MAX(seq)+1 = 9
	if got := nextPeriodSeq("202612"); got != 9 {
		t.Fatalf("nextPeriodSeq(202612) = %d, want 9", got)
	}
	// 全新月份应返回 1
	if got := nextPeriodSeq("202701"); got != 1 {
		t.Fatalf("nextPeriodSeq(202701) = %d, want 1", got)
	}
}

func TestLogCleanupBusyGuardAndStatus(t *testing.T) {
	if !logMaintRunning.CompareAndSwap(0, 1) {
		t.Fatal("expected idle logMaintRunning")
	}
	if _, err := RunLogCleanup("manual"); err != ErrLogMaintBusy {
		logMaintRunning.Store(0)
		t.Fatalf("expected ErrLogMaintBusy, got %v", err)
	}
	logMaintRunning.Store(0)

	recordLogMaintResult("cleanup", "manual", ArchiveCleanupSummary{
		DroppedShards: 2,
		DroppedTables: 6,
		OrphanDropped: 1,
	}, 0, nil)

	db, err := gorm.Open(sqlitedriver.Open(filepath.Join(t.TempDir(), "core.db")), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open sqlite memory failed: %v", err)
	}
	if sqlDB, err := db.DB(); err == nil {
		defer sqlDB.Close()
	}
	prevLog := global.GWAF_LOCAL_LOG_DB
	global.GWAF_LOCAL_LOG_DB = db
	dialect.Register(&dialect.SQLiteDialect{})
	defer func() {
		global.GWAF_LOCAL_LOG_DB = prevLog
	}()

	st, err := GetLogDBStatus("")
	if err != nil {
		t.Fatalf("GetLogDBStatus failed: %v", err)
	}
	if st.LastOp != "cleanup" || st.LastTrigger != "manual" || st.LastDroppedShards != 2 || st.LastDroppedTables != 6 || st.LastOrphanDropped != 1 {
		t.Fatalf("unexpected LogDBStatus: %+v", st)
	}
	if !st.SupportsVacuum {
		t.Fatalf("expected sqlite to support vacuum")
	}
}
