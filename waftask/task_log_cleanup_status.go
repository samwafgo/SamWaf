package waftask

import (
	"SamWaf/common/zlog"
	"SamWaf/global"
	"SamWaf/service/waf_service"
	"SamWaf/utils"
	"SamWaf/wafdb"
	"SamWaf/wafdb/dialect"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrLogMaintBusy 已有日志清理或压缩任务在运行
	ErrLogMaintBusy = errors.New("日志清理或压缩任务正在执行中，请稍候")
	// ErrLogVacuumUnsupported 非文件型数据库不需要文件 VACUUM
	ErrLogVacuumUnsupported = errors.New("当前数据库引擎采用整表 DROP 回收归档空间，无需在线文件压缩（仅 SQLite 支持）")
)

// logMaintRunning 维护任务互斥状态：0=空闲 1=cleanup 2=vacuum
var logMaintRunning atomic.Int32

var (
	logMaintMu    sync.RWMutex
	logMaintState struct {
		lastOp            string
		lastTrigger       string
		lastOpTime        string
		lastDroppedShards int
		lastDroppedTables int
		lastOrphanDropped int
		lastReclaimedMB   float64
		lastSkippedReason string
		lastOpError       string
	}
)

// LogDBStatus 日志库容量、保留配置、维护任务状态与孤儿表概览，供管理端「数据保留策略 → 日志库」展示。
type LogDBStatus struct {
	DbEngine               string               `json:"db_engine"`
	IsFileBased            bool                 `json:"is_file_based"`
	DbPath                 string               `json:"db_path"`
	FileSizeMB             float64              `json:"file_size_mb"`
	WalSizeMB              float64              `json:"wal_size_mb"`
	FreeDiskMB             float64              `json:"free_disk_mb"`
	SupportsVacuum         bool                 `json:"supports_vacuum"`
	VacuumNote             string               `json:"vacuum_note"`
	DeleteHistoryLogDay    int64                `json:"delete_history_log_day"`
	AccessLogRetentionDays int64                `json:"access_log_retention_days"`
	ShareDbSize            int64                `json:"share_db_size"`
	ShareDbFileSize        int64                `json:"share_db_file_size"`
	MaintRunning           bool                 `json:"maint_running"`
	MaintMode              string               `json:"maint_mode"`
	LastOp                 string               `json:"last_op"`
	LastTrigger            string               `json:"last_trigger"`
	LastOpTime             string               `json:"last_op_time"`
	LastDroppedShards      int                  `json:"last_dropped_shards"`
	LastDroppedTables      int                  `json:"last_dropped_tables"`
	LastOrphanDropped      int                  `json:"last_orphan_dropped"`
	LastReclaimedMB        float64              `json:"last_reclaimed_mb"`
	LastSkippedReason      string               `json:"last_skipped_reason"`
	LastOpError            string               `json:"last_op_error"`
	OrphanTables           []OrphanLogPartition `json:"orphan_tables"`
}

func defaultLogDBPath() string {
	return filepath.Join(utils.GetCurrentDir(), "data", "local_log.db")
}

func recordLogMaintResult(op, trigger string, sum ArchiveCleanupSummary, reclaimedMB float64, err error) {
	logMaintMu.Lock()
	defer logMaintMu.Unlock()
	logMaintState.lastOp = op
	logMaintState.lastTrigger = trigger
	logMaintState.lastOpTime = time.Now().Format("2006-01-02 15:04:05")
	logMaintState.lastDroppedShards = sum.DroppedShards
	logMaintState.lastDroppedTables = sum.DroppedTables
	logMaintState.lastOrphanDropped = sum.OrphanDropped
	logMaintState.lastReclaimedMB = reclaimedMB
	logMaintState.lastSkippedReason = sum.SkippedReason
	if err != nil {
		logMaintState.lastOpError = err.Error()
	} else {
		logMaintState.lastOpError = sum.LastError
	}
}

// GetLogDBStatus 获取日志库运行状态、保留期配置与最近一次清理摘要。
func GetLogDBStatus(logDBPath string) (*LogDBStatus, error) {
	if global.GWAF_LOCAL_LOG_DB == nil {
		return nil, errors.New("日志数据库未初始化")
	}
	if logDBPath == "" {
		logDBPath = defaultLogDBPath()
	}
	d := dialect.Get()
	engine := d.Name()

	st := &LogDBStatus{
		DbEngine:               engine,
		IsFileBased:            d.IsFileBased(),
		DeleteHistoryLogDay:    global.GDATA_DELETE_INTERVAL,
		AccessLogRetentionDays: global.GDATA_ACCESS_LOG_RETENTION_DAYS,
		ShareDbSize:            global.GDATA_SHARE_DB_SIZE,
		ShareDbFileSize:        global.GDATA_SHARE_DB_FILE_SIZE,
	}

	if dm, err := d.CollectMetrics(global.GWAF_LOCAL_LOG_DB, "log", logDBPath); err == nil && dm != nil {
		st.DbPath = dm.DatabasePath
		if engine == "sqlite" {
			dbBytes, walBytes := sqliteTotalSizeBytes(logDBPath)
			if dbBytes == 0 && dm.FileSize > 0 {
				dbBytes = dm.FileSize
			}
			st.FileSizeMB = round2(float64(dbBytes+walBytes) / (1024 * 1024))
			st.WalSizeMB = round2(float64(walBytes) / (1024 * 1024))
			if freeBytes, ferr := statsDiskFreeBytesFn(filepath.Dir(logDBPath)); ferr == nil {
				st.FreeDiskMB = round2(float64(freeBytes) / (1024 * 1024))
			}
		} else {
			totalMB := dm.DataSizeMB + dm.IndexSizeMB
			if totalMB == 0 {
				totalMB = dm.FileSizeMB
			}
			st.FileSizeMB = round2(totalMB)
		}
	}

	if d.IsFileBased() {
		st.SupportsVacuum = true
		st.VacuumNote = "SQLite 实时库删除历史行后不会自动缩小文件体积，可执行压缩回收空间（checkpoint + VACUUM）"
	} else {
		st.SupportsVacuum = false
		st.VacuumNote = ErrLogVacuumUnsupported.Error()
	}

	mode := logMaintRunning.Load()
	st.MaintRunning = mode != 0
	if mode == 1 {
		st.MaintMode = "cleanup"
	} else if mode == 2 {
		st.MaintMode = "vacuum"
	}

	logMaintMu.RLock()
	st.LastOp = logMaintState.lastOp
	st.LastTrigger = logMaintState.lastTrigger
	st.LastOpTime = logMaintState.lastOpTime
	st.LastDroppedShards = logMaintState.lastDroppedShards
	st.LastDroppedTables = logMaintState.lastDroppedTables
	st.LastOrphanDropped = logMaintState.lastOrphanDropped
	st.LastReclaimedMB = logMaintState.lastReclaimedMB
	st.LastSkippedReason = logMaintState.lastSkippedReason
	st.LastOpError = logMaintState.lastOpError
	logMaintMu.RUnlock()

	if !d.IsFileBased() {
		st.OrphanTables = ListOrphanLogPartitions(time.Now())
	}
	return st, nil
}

// RunLogCleanup 同步执行一次完整的日志过期清理（实时表按行删 + 归档分区整表/整文件回收 + SQLite 压缩）。
func RunLogCleanup(trigger string) (ArchiveCleanupSummary, error) {
	if !logMaintRunning.CompareAndSwap(0, 1) {
		return ArchiveCleanupSummary{}, ErrLogMaintBusy
	}
	defer logMaintRunning.Store(0)
	return runLogCleanupLocked(trigger)
}

func runLogCleanupLocked(trigger string) (ArchiveCleanupSummary, error) {
	// 安全事件与存量 web_logs 走「日志保留天数」，access_log 走自己的（更短的）保留期
	deleteBeforeDay := time.Now().AddDate(0, 0, -int(global.GDATA_DELETE_INTERVAL)).Format("2006-01-02 15:04")
	accessBeforeDay := time.Now().AddDate(0, 0, -int(global.GDATA_ACCESS_LOG_RETENTION_DAYS)).Format("2006-01-02 15:04")
	waf_service.WafLogServiceApp.DeleteHistory(deleteBeforeDay, accessBeforeDay)

	// 回收过期的归档分区（SQLite 删文件，MySQL/PG 按层丢表）
	sum := cleanExpiredArchiveShardWithSummary()

	var reclaimedMB float64
	if dialect.Get().IsFileBased() && global.GWAF_LOCAL_LOG_DB != nil {
		logPath := defaultLogDBPath()
		beforeDB, beforeWal := sqliteTotalSizeBytes(logPath)
		if err := global.GWAF_LOCAL_LOG_DB.Exec("PRAGMA wal_checkpoint(TRUNCATE);").Error; err != nil {
			zlog.Warn("RunLogCleanup wal_checkpoint 失败", "error", err.Error())
		}
		if err := global.GWAF_LOCAL_LOG_DB.Exec("VACUUM;").Error; err != nil {
			zlog.Warn("RunLogCleanup VACUUM 失败", "error", err.Error())
		} else {
			afterDB, afterWal := sqliteTotalSizeBytes(logPath)
			if diff := (beforeDB + beforeWal) - (afterDB + afterWal); diff > 0 {
				reclaimedMB = round2(float64(diff) / (1024 * 1024))
			}
		}
	}

	recordLogMaintResult("cleanup", trigger, sum, reclaimedMB, nil)
	return sum, nil
}

// StartAsyncLogCleanup 在后台异步执行日志过期清理，供管理端「立即执行过期清理」按钮调用。
func StartAsyncLogCleanup() error {
	if global.GWAF_LOCAL_LOG_DB == nil {
		return errors.New("日志数据库未初始化")
	}
	if !logMaintRunning.CompareAndSwap(0, 1) {
		return ErrLogMaintBusy
	}
	go func() {
		defer logMaintRunning.Store(0)
		_, _ = runLogCleanupLocked("manual")
	}()
	return nil
}

// StartAsyncCompactLogDB 在后台异步压缩 SQLite 日志实时库（checkpoint + VACUUM）。
func StartAsyncCompactLogDB() error {
	if global.GWAF_LOCAL_LOG_DB == nil {
		return errors.New("日志数据库未初始化")
	}
	if !dialect.Get().IsFileBased() {
		return ErrLogVacuumUnsupported
	}
	if !logMaintRunning.CompareAndSwap(0, 2) {
		return ErrLogMaintBusy
	}
	go func() {
		defer logMaintRunning.Store(0)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		release, err := wafdb.AcquireLogWrite(ctx)
		if err != nil {
			recordLogMaintResult("vacuum", "manual", ArchiveCleanupSummary{
				SkippedReason: "日志库写锁繁忙，压缩已延后，请稍后重试",
			}, 0, nil)
			return
		}
		defer release()

		logPath := defaultLogDBPath()
		beforeDB, beforeWal := sqliteTotalSizeBytes(logPath)
		if err := global.GWAF_LOCAL_LOG_DB.Exec("PRAGMA wal_checkpoint(TRUNCATE);").Error; err != nil {
			recordLogMaintResult("vacuum", "manual", ArchiveCleanupSummary{}, 0, fmt.Errorf("wal_checkpoint 失败: %w", err))
			return
		}
		if err := global.GWAF_LOCAL_LOG_DB.Exec("VACUUM;").Error; err != nil {
			recordLogMaintResult("vacuum", "manual", ArchiveCleanupSummary{}, 0, fmt.Errorf("VACUUM 失败: %w", err))
			return
		}
		afterDB, afterWal := sqliteTotalSizeBytes(logPath)
		var reclaimed float64
		if diff := (beforeDB + beforeWal) - (afterDB + afterWal); diff > 0 {
			reclaimed = round2(float64(diff) / (1024 * 1024))
		}
		recordLogMaintResult("vacuum", "manual", ArchiveCleanupSummary{}, reclaimed, nil)
	}()
	return nil
}
