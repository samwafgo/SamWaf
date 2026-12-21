package waftask

import (
	"SamWaf/common/zlog"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/utils"
	"SamWaf/wafdb/dialect"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"gorm.io/gorm"
)

const cleanupBatchSize = 5000
const cleanupBatchSleep = 50 * time.Millisecond

// 统计库大库告警与空间回收阈值
const (
	StatsLargeDBWarningMB       = 1024.0 // 统计库体积 >= 1 GB 触发大库告警
	StatsReclaimWarningMB       = 256.0  // SQLite 空闲页可回收 >= 256 MB 且占比达标触发告警/自动回收
	StatsReclaimWarningRatio    = 0.30   // 空闲页占比阈值（30%）
	StatsVacuumDiskSafetyFactor = 1.2    // SQLite VACUUM 要求可用磁盘空间 >= 1.2× 库体积
)

var (
	// ErrStatsMaintBusy 清理或压缩任务正在执行中。
	ErrStatsMaintBusy = errors.New("统计库清理或压缩任务正在执行中，请稍候再试")
	// ErrNoEnabledRetentionPolicy 没有已启用的保留策略。
	ErrNoEnabledRetentionPolicy = errors.New("当前没有已启用的数据保留策略，请先启用至少一条策略或对单表执行立即清理")
	// ErrStatsVacuumUnsupported 当前数据库引擎不支持在线无锁空间压缩。
	ErrStatsVacuumUnsupported = errors.New("MySQL 在线压缩(OPTIMIZE TABLE)可能锁表，建议在维护窗口由 DBA 手动执行")

	statsMaintRunning atomic.Int32 // 0=空闲, 1=清理中, 2=压缩中
	statsMaintMu      sync.RWMutex
	statsMaintState   struct {
		lastOp          string
		lastOpTable     string
		lastOpTime      string
		lastDeletedRows int64
		lastReclaimedMB float64
		lastOpError     string
	}
	// statsDiskFreeBytesFn 供单测注入磁盘余量，生产默认走 gopsutil/disk.Usage。
	statsDiskFreeBytesFn = func(dir string) (uint64, error) {
		usage, err := disk.Usage(dir)
		if err != nil {
			return 0, err
		}
		return usage.Free, nil
	}
)

// StatsDBStatus 统计库容量、大库告警与维护任务运行态快照。
type StatsDBStatus struct {
	DbEngine           string  `json:"db_engine"`
	DbPath             string  `json:"db_path"`
	FileSizeBytes      int64   `json:"file_size_bytes"`
	FileSizeMB         float64 `json:"file_size_mb"`
	WalSizeMB          float64 `json:"wal_size_mb"`
	PageCount          int64   `json:"page_count"`
	PageSize           int64   `json:"page_size"`
	FreelistCount      int64   `json:"freelist_count"`
	ReclaimableMB      float64 `json:"reclaimable_mb"`
	ReclaimableRatio   float64 `json:"reclaimable_ratio"`
	FreeDiskMB         float64 `json:"free_disk_mb"`
	WarningThresholdMB float64 `json:"warning_threshold_mb"`
	LargeDBWarning     bool    `json:"large_db_warning"`
	WarningReason      string  `json:"warning_reason"`
	SupportsVacuum     bool    `json:"supports_vacuum"`
	VacuumNote         string  `json:"vacuum_note"`
	MaintRunning       bool    `json:"maint_running"`
	MaintMode          string  `json:"maint_mode"`
	LastOp             string  `json:"last_op"`
	LastOpTable        string  `json:"last_op_table"`
	LastOpTime         string  `json:"last_op_time"`
	LastDeletedRows    int64   `json:"last_deleted_rows"`
	LastReclaimedMB    float64 `json:"last_reclaimed_mb"`
	LastOpError        string  `json:"last_op_error"`
}

// StatsCleanupResult 单次统计清理执行结果。
type StatsCleanupResult struct {
	PoliciesRun  int     `json:"policies_run"`
	TotalDeleted int64   `json:"total_deleted"`
	AutoVacuumed bool    `json:"auto_vacuumed"`
	ReclaimedMB  float64 `json:"reclaimed_mb"`
}

// StatsVacuumResult 单次空间压缩执行结果。
type StatsVacuumResult struct {
	BeforeMB    float64 `json:"before_mb"`
	AfterMB     float64 `json:"after_mb"`
	ReclaimedMB float64 `json:"reclaimed_mb"`
}

// safeIdentPattern 合法 SQL 标识符（表名/列名）：字母或下划线开头，仅含字母、数字、下划线。
// 。执行前用此白名单严格校验。
var safeIdentPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// allowedCleanupTables 数据保留清理任务允许操作的表白名单。
// 只有登记在此的统计/标签表会被自动清理；任何不在此列的表一律拒绝（即便表名是合法标识符），
// 防止保留策略被篡改后误删/恶意删除业务表或核心表。新增可清理表时在此登记。
var allowedCleanupTables = map[string]struct{}{
	"stats_ip_days":      {},
	"stats_ip_city_days": {},
	"ip_tags":            {},
	// 分析层天级汇总：行数随「站点×天」的去重对数增长，必须跟着保留策略走
	"stats_actor_path_days": {},
	"stats_actor_ua_days":   {},
	"stats_path_rule_days":  {},
	// 实时安全动态与态势事件历史台账
	"live_incidents": {},
}

// validatePolicyIdentifiers 校验保留策略中所有会被拼接进 SQL 的标识符字段。
// 任一不合法即返回错误（调用方跳过该策略、不执行任何删除），防止二阶 SQL 注入。
func validatePolicyIdentifiers(policy *model.DataRetentionPolicy) error {
	// 表名必须在清理白名单内（最紧控制：只允许动这几张表，其余一律不碰）
	if _, ok := allowedCleanupTables[policy.TableName]; !ok {
		return fmt.Errorf("表不在清理白名单内: %q", policy.TableName)
	}
	if policy.RetainDays > 0 {
		if !safeIdentPattern.MatchString(policy.DayField) {
			return fmt.Errorf("非法天数字段: %q", policy.DayField)
		}
		if policy.DayFieldType != "int_day" && policy.DayFieldType != "datetime" {
			return fmt.Errorf("非法天数字段类型: %q", policy.DayFieldType)
		}
	}
	if policy.RetainRows > 0 {
		if !safeIdentPattern.MatchString(policy.RowOrderField) {
			return fmt.Errorf("非法排序字段: %q", policy.RowOrderField)
		}
		// 方向仅允许精确的 ASC/DESC（与下游 compareOp 的大小写敏感判定一致）；
		// 用精确等值而非 EqualFold，杜绝借排序方向注入，也排除 Unicode 大小写折叠等价字符(如 AſC)。
		if policy.RowOrderDir != "ASC" && policy.RowOrderDir != "DESC" {
			return fmt.Errorf("非法排序方向: %q", policy.RowOrderDir)
		}
	}
	return nil
}

func defaultStatsDBPath() string {
	return filepath.Join(utils.GetCurrentDir(), "data", "local_stats.db")
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func sqliteTotalSizeBytes(dbPath string) (dbBytes int64, walBytes int64) {
	if fi, err := os.Stat(dbPath); err == nil {
		dbBytes = fi.Size()
	}
	if fi, err := os.Stat(dbPath + "-wal"); err == nil {
		walBytes = fi.Size()
	}
	return dbBytes, walBytes
}

func recordStatsMaintState(op, table string, deleted int64, reclaimedMB float64, err error) {
	statsMaintMu.Lock()
	defer statsMaintMu.Unlock()
	statsMaintState.lastOp = op
	statsMaintState.lastOpTable = table
	statsMaintState.lastOpTime = time.Now().Format("2006-01-02 15:04:05")
	statsMaintState.lastDeletedRows = deleted
	statsMaintState.lastReclaimedMB = round2(reclaimedMB)
	if err != nil {
		statsMaintState.lastOpError = err.Error()
	} else {
		statsMaintState.lastOpError = ""
	}
}

// GetStatsDBStatus 获取统计库体积、空闲页可回收估算、大库告警及清理/压缩任务状态。
func GetStatsDBStatus(statsDBPath string) (*StatsDBStatus, error) {
	if global.GWAF_LOCAL_STATS_DB == nil {
		return nil, errors.New("统计数据库未初始化")
	}
	if statsDBPath == "" {
		statsDBPath = defaultStatsDBPath()
	}
	d := dialect.Get()
	engine := d.Name()
	dm, err := d.CollectMetrics(global.GWAF_LOCAL_STATS_DB, "stats", statsDBPath)
	if err != nil {
		return nil, err
	}

	st := &StatsDBStatus{
		DbEngine:           engine,
		DbPath:             dm.DatabasePath,
		WarningThresholdMB: StatsLargeDBWarningMB,
	}

	switch engine {
	case "sqlite":
		dbBytes, walBytes := sqliteTotalSizeBytes(statsDBPath)
		if dbBytes == 0 && dm.FileSize > 0 {
			dbBytes = dm.FileSize
		}
		st.FileSizeBytes = dbBytes + walBytes
		st.FileSizeMB = round2(float64(st.FileSizeBytes) / (1024 * 1024))
		st.WalSizeMB = round2(float64(walBytes) / (1024 * 1024))
		st.PageCount = dm.PageCount
		st.PageSize = dm.PageSize
		st.FreelistCount = dm.FreelistCount
		if dm.PageCount > 0 && dm.PageSize > 0 && dm.FreelistCount > 0 {
			st.ReclaimableMB = round2(float64(dm.FreelistCount*dm.PageSize) / (1024 * 1024))
			st.ReclaimableRatio = round2(float64(dm.FreelistCount) / float64(dm.PageCount))
		}
		if freeBytes, ferr := statsDiskFreeBytesFn(filepath.Dir(statsDBPath)); ferr == nil {
			st.FreeDiskMB = round2(float64(freeBytes) / (1024 * 1024))
		}
		st.SupportsVacuum = true
		st.VacuumNote = "SQLite 删除数据不会自动缩小文件体积，需执行压缩回收空间（VACUUM）；压缩期间需要约 1.2 倍当前库体积的可用磁盘空间"
		if st.FileSizeMB >= StatsLargeDBWarningMB {
			st.LargeDBWarning = true
			st.WarningReason = fmt.Sprintf("统计库当前占用 %.2f MB（已超过 %.0f MB 告警阈值），建议启用数据保留策略并执行清理与空间压缩", st.FileSizeMB, StatsLargeDBWarningMB)
		} else if st.ReclaimableMB >= StatsReclaimWarningMB && st.ReclaimableRatio >= StatsReclaimWarningRatio {
			st.LargeDBWarning = true
			st.WarningReason = fmt.Sprintf("统计库存在约 %.2f MB 空闲页可回收（占比 %.0f%%），建议执行空间压缩释放磁盘", st.ReclaimableMB, st.ReclaimableRatio*100)
		}
	case "postgres":
		totalMB := dm.DataSizeMB + dm.IndexSizeMB
		if totalMB == 0 {
			totalMB = dm.FileSizeMB
		}
		st.FileSizeMB = round2(totalMB)
		st.FileSizeBytes = int64(totalMB * 1024 * 1024)
		st.SupportsVacuum = true
		st.VacuumNote = "PostgreSQL 将执行在线 VACUUM（不阻塞业务读写），标记已删除空间供后续写入复用"
		if st.FileSizeMB >= StatsLargeDBWarningMB {
			st.LargeDBWarning = true
			st.WarningReason = fmt.Sprintf("统计库当前占用 %.2f MB（已超过 %.0f MB 告警阈值），建议启用数据保留策略并执行清理", st.FileSizeMB, StatsLargeDBWarningMB)
		}
	case "mysql":
		totalMB := dm.DataSizeMB + dm.IndexSizeMB
		if totalMB == 0 {
			totalMB = dm.FileSizeMB
		}
		st.FileSizeMB = round2(totalMB)
		st.FileSizeBytes = int64(totalMB * 1024 * 1024)
		st.SupportsVacuum = false
		st.VacuumNote = ErrStatsVacuumUnsupported.Error()
		if st.FileSizeMB >= StatsLargeDBWarningMB {
			st.LargeDBWarning = true
			st.WarningReason = fmt.Sprintf("统计库当前占用 %.2f MB（已超过 %.0f MB 告警阈值），建议启用数据保留策略并执行清理", st.FileSizeMB, StatsLargeDBWarningMB)
		}
	default:
		st.FileSizeBytes = dm.FileSize
		st.FileSizeMB = round2(dm.FileSizeMB)
	}

	mode := statsMaintRunning.Load()
	st.MaintRunning = mode != 0
	if mode == 1 {
		st.MaintMode = "cleanup"
	} else if mode == 2 {
		st.MaintMode = "vacuum"
	}

	statsMaintMu.RLock()
	st.LastOp = statsMaintState.lastOp
	st.LastOpTable = statsMaintState.lastOpTable
	st.LastOpTime = statsMaintState.lastOpTime
	st.LastDeletedRows = statsMaintState.lastDeletedRows
	st.LastReclaimedMB = statsMaintState.lastReclaimedMB
	st.LastOpError = statsMaintState.lastOpError
	statsMaintMu.RUnlock()

	return st, nil
}

// TaskStatsDataCleanup 定时任务入口：按已启用的保留策略清理统计数据，SQLite 达标时自动压缩回收。
func TaskStatsDataCleanup() {
	if _, err := RunStatsDataCleanup("", true); err != nil {
		if errors.Is(err, ErrStatsMaintBusy) {
			zlog.Warn("TaskStatsDataCleanup: 已有清理或压缩任务运行中，跳过本次定时调度")
		} else if !errors.Is(err, ErrNoEnabledRetentionPolicy) {
			zlog.Error("TaskStatsDataCleanup: 执行失败", "error", err.Error())
		}
	}
}

// RunStatsDataCleanup 执行统计数据清理。
// tableName 为空时执行所有 clean_enabled=1 的策略；非空时仅执行该白名单表（即便定时开关未启用也允许管理员手动触发）。
func RunStatsDataCleanup(tableName string, autoVacuum bool) (StatsCleanupResult, error) {
	if !statsMaintRunning.CompareAndSwap(0, 1) {
		return StatsCleanupResult{}, ErrStatsMaintBusy
	}
	defer statsMaintRunning.Store(0)

	return runStatsDataCleanupLocked(tableName, autoVacuum, "")
}

// StartAsyncStatsCleanup 预检后在后台异步执行统计数据清理，供管理端一键清理接口调用。
func StartAsyncStatsCleanup(tableName string) error {
	if global.GWAF_LOCAL_DB == nil {
		return errors.New("核心数据库未初始化")
	}
	if tableName != "" {
		if _, ok := allowedCleanupTables[tableName]; !ok {
			return fmt.Errorf("表不在清理白名单内: %q", tableName)
		}
		var cnt int64
		if err := global.GWAF_LOCAL_DB.Model(&model.DataRetentionPolicy{}).Where("table_name = ?", tableName).Count(&cnt).Error; err != nil {
			return err
		}
		if cnt == 0 {
			return fmt.Errorf("未找到表 %s 对应的保留策略", tableName)
		}
	} else {
		var cnt int64
		if err := global.GWAF_LOCAL_DB.Model(&model.DataRetentionPolicy{}).Where("clean_enabled = 1").Count(&cnt).Error; err != nil {
			return err
		}
		if cnt == 0 {
			return ErrNoEnabledRetentionPolicy
		}
	}

	if !statsMaintRunning.CompareAndSwap(0, 1) {
		return ErrStatsMaintBusy
	}
	go func() {
		defer statsMaintRunning.Store(0)
		_, _ = runStatsDataCleanupLocked(tableName, false, "")
	}()
	return nil
}

func runStatsDataCleanupLocked(tableName string, autoVacuum bool, statsDBPath string) (StatsCleanupResult, error) {
	zlog.Info("TaskStatsDataCleanup: 开始执行统计数据清理", "table", tableName)

	var policies []model.DataRetentionPolicy
	q := global.GWAF_LOCAL_DB.Model(&model.DataRetentionPolicy{})
	if tableName != "" {
		if _, ok := allowedCleanupTables[tableName]; !ok {
			err := fmt.Errorf("表不在清理白名单内: %q", tableName)
			recordStatsMaintState("cleanup", tableName, 0, 0, err)
			return StatsCleanupResult{}, err
		}
		q = q.Where("table_name = ?", tableName)
	} else {
		q = q.Where("clean_enabled = 1")
	}
	if err := q.Find(&policies).Error; err != nil {
		zlog.Error("TaskStatsDataCleanup: 读取保留策略失败", "error", err.Error())
		recordStatsMaintState("cleanup", tableName, 0, 0, err)
		return StatsCleanupResult{}, err
	}

	if len(policies) == 0 {
		zlog.Info("TaskStatsDataCleanup: 无可执行清理策略，跳过", "table", tableName)
		return StatsCleanupResult{}, ErrNoEnabledRetentionPolicy
	}

	var res StatsCleanupResult
	var firstErr error
	for i := range policies {
		policy := &policies[i]

		// 防二阶 SQL 注入：执行任何删除前，先校验所有将被拼接进 SQL 的标识符字段；
		// 不合法则跳过该策略（不删任何数据），并记日志告警。
		if err := validatePolicyIdentifiers(policy); err != nil {
			zlog.Error("TaskStatsDataCleanup: 保留策略标识符非法，已跳过该策略",
				"table", policy.TableName, "error", err.Error())
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		db := getDBForPolicy(policy.DbType, policy.TableName)
		if db == nil {
			zlog.Warn("TaskStatsDataCleanup: 无法获取目标数据库连接",
				"table", policy.TableName, "db_type", policy.DbType)
			continue
		}

		totalDeleted := int64(0)

		// 先执行天数清理，再执行行数清理
		if policy.RetainDays > 0 {
			n, err := cleanByDays(db, policy)
			if err != nil {
				zlog.Error("TaskStatsDataCleanup: 天数清理失败", "table", policy.TableName, "error", err.Error())
				if firstErr == nil {
					firstErr = err
				}
			} else {
				totalDeleted += n
				zlog.Info("TaskStatsDataCleanup: 天数清理完成", "table", policy.TableName, "deleted", n)
			}
		}

		if policy.RetainRows > 0 {
			n, err := cleanByRows(db, policy)
			if err != nil {
				zlog.Error("TaskStatsDataCleanup: 行数清理失败", "table", policy.TableName, "error", err.Error())
				if firstErr == nil {
					firstErr = err
				}
			} else {
				totalDeleted += n
				zlog.Info("TaskStatsDataCleanup: 行数清理完成", "table", policy.TableName, "deleted", n)
			}
		}

		res.PoliciesRun++
		res.TotalDeleted += totalDeleted

		// 更新策略记录（显式带租户与用户过滤）
		now := customtype.JsonTime(time.Now())
		if err := global.GWAF_LOCAL_DB.Model(&model.DataRetentionPolicy{}).
			Where("id = ? AND tenant_id = ? AND user_code = ?", policy.Id, policy.Tenant_ID, policy.USER_CODE).
			Updates(map[string]interface{}{
				"last_clean_time": now,
				"last_clean_rows": totalDeleted,
				"update_time":     now,
			}).Error; err != nil {
			zlog.Warn("TaskStatsDataCleanup: 更新策略记录失败", "table", policy.TableName, "error", err.Error())
		}

		zlog.Info("TaskStatsDataCleanup: 策略执行完毕", "table", policy.TableName, "total_deleted", totalDeleted)
	}

	// SQLite 删除后先截断 WAL；定时清理模式下若空闲页显著且磁盘余量充足则自动 VACUUM 回收空间
	if res.TotalDeleted > 0 && global.GWAF_LOCAL_STATS_DB != nil && dialect.Get().Name() == "sqlite" {
		_ = global.GWAF_LOCAL_STATS_DB.Exec("PRAGMA wal_checkpoint(TRUNCATE);").Error
		if autoVacuum {
			if statsDBPath == "" {
				statsDBPath = defaultStatsDBPath()
			}
			if st, serr := GetStatsDBStatus(statsDBPath); serr == nil &&
				st.ReclaimableMB >= StatsReclaimWarningMB && st.ReclaimableRatio >= StatsReclaimWarningRatio {
				if vres, verr := compactStatsDBLocked(statsDBPath); verr != nil {
					zlog.Warn("TaskStatsDataCleanup: 自动压缩统计库跳过或失败", "error", verr.Error())
				} else {
					res.AutoVacuumed = true
					res.ReclaimedMB = vres.ReclaimedMB
				}
			}
		}
	}

	recordStatsMaintState("cleanup", tableName, res.TotalDeleted, res.ReclaimedMB, firstErr)
	zlog.Info("TaskStatsDataCleanup: 所有清理任务完成", "total_deleted", res.TotalDeleted, "auto_vacuumed", res.AutoVacuumed)
	return res, firstErr
}

// CompactStatsDB 同步执行统计库空间压缩回收（三引擎适配）。
func CompactStatsDB(statsDBPath string) (StatsVacuumResult, error) {
	if !statsMaintRunning.CompareAndSwap(0, 2) {
		return StatsVacuumResult{}, ErrStatsMaintBusy
	}
	defer statsMaintRunning.Store(0)

	res, err := compactStatsDBLocked(statsDBPath)
	recordStatsMaintState("vacuum", "", 0, res.ReclaimedMB, err)
	return res, err
}

// StartAsyncCompactStatsDB 预检后在后台异步执行统计库空间压缩回收，供管理端一键压缩接口调用。
func StartAsyncCompactStatsDB() error {
	if global.GWAF_LOCAL_STATS_DB == nil {
		return errors.New("统计数据库未初始化")
	}
	engine := dialect.Get().Name()
	if engine == "mysql" {
		return ErrStatsVacuumUnsupported
	}
	statsDBPath := defaultStatsDBPath()
	if engine == "sqlite" {
		if err := checkSQLiteVacuumDiskSpace(statsDBPath); err != nil {
			return err
		}
	}
	if !statsMaintRunning.CompareAndSwap(0, 2) {
		return ErrStatsMaintBusy
	}
	go func() {
		defer statsMaintRunning.Store(0)
		res, err := compactStatsDBLocked(statsDBPath)
		recordStatsMaintState("vacuum", "", 0, res.ReclaimedMB, err)
	}()
	return nil
}

func checkSQLiteVacuumDiskSpace(statsDBPath string) error {
	dbBytes, walBytes := sqliteTotalSizeBytes(statsDBPath)
	totalBytes := dbBytes + walBytes
	if totalBytes == 0 {
		return nil
	}
	freeBytes, err := statsDiskFreeBytesFn(filepath.Dir(statsDBPath))
	if err != nil {
		return nil // 获取磁盘余量失败时不误拦
	}
	needBytes := uint64(float64(totalBytes) * StatsVacuumDiskSafetyFactor)
	if freeBytes < needBytes {
		return fmt.Errorf("可用磁盘空间不足，无法安全执行 VACUUM：需要至少 %.1f MB，当前仅剩 %.1f MB",
			float64(needBytes)/(1024*1024), float64(freeBytes)/(1024*1024))
	}
	return nil
}

func compactStatsDBLocked(statsDBPath string) (StatsVacuumResult, error) {
	if global.GWAF_LOCAL_STATS_DB == nil {
		return StatsVacuumResult{}, errors.New("统计数据库未初始化")
	}
	engine := dialect.Get().Name()
	switch engine {
	case "sqlite":
		if statsDBPath == "" {
			statsDBPath = defaultStatsDBPath()
		}
		if err := checkSQLiteVacuumDiskSpace(statsDBPath); err != nil {
			return StatsVacuumResult{}, err
		}
		beforeDB, beforeWal := sqliteTotalSizeBytes(statsDBPath)
		beforeMB := float64(beforeDB+beforeWal) / (1024 * 1024)

		zlog.Info("CompactStatsDB: 开始压缩统计库", "path", statsDBPath, "before_mb", round2(beforeMB))
		_ = global.GWAF_LOCAL_STATS_DB.Exec("PRAGMA wal_checkpoint(TRUNCATE);").Error
		if err := global.GWAF_LOCAL_STATS_DB.Exec("VACUUM;").Error; err != nil {
			zlog.Error("CompactStatsDB: SQLite VACUUM 失败", "error", err.Error())
			return StatsVacuumResult{}, fmt.Errorf("统计库 VACUUM 失败: %w", err)
		}
		_ = global.GWAF_LOCAL_STATS_DB.Exec("PRAGMA wal_checkpoint(TRUNCATE);").Error

		afterDB, afterWal := sqliteTotalSizeBytes(statsDBPath)
		afterMB := float64(afterDB+afterWal) / (1024 * 1024)
		reclaimed := beforeMB - afterMB
		if reclaimed < 0 {
			reclaimed = 0
		}
		res := StatsVacuumResult{
			BeforeMB:    round2(beforeMB),
			AfterMB:     round2(afterMB),
			ReclaimedMB: round2(reclaimed),
		}
		zlog.Info("CompactStatsDB: 统计库压缩完成", "before_mb", res.BeforeMB, "after_mb", res.AfterMB, "reclaimed_mb", res.ReclaimedMB)
		return res, nil

	case "postgres":
		zlog.Info("CompactStatsDB: 开始对 PostgreSQL 统计库执行在线 VACUUM")
		if err := global.GWAF_LOCAL_STATS_DB.Exec("VACUUM;").Error; err != nil {
			return StatsVacuumResult{}, fmt.Errorf("PostgreSQL VACUUM 失败: %w", err)
		}
		zlog.Info("CompactStatsDB: PostgreSQL 在线 VACUUM 完成")
		return StatsVacuumResult{}, nil

	case "mysql":
		return StatsVacuumResult{}, ErrStatsVacuumUnsupported

	default:
		return StatsVacuumResult{}, fmt.Errorf("当前数据库驱动 %s 不支持在线空间压缩", engine)
	}
}

// getDBForPolicy 根据策略的 DbType 和 TableName 返回正确的数据库连接。
//
// DbType 支持的值：
//   - "stats" → GWAF_LOCAL_STATS_DB（统计库，默认）
//   - "log"   → GWAF_LOCAL_LOG_DB（日志库）
//   - "core"  → GWAF_LOCAL_DB（核心库，预留）
//
// 特殊表处理：
//   - "ip_tags"：由全局变量 GDATA_IP_TAG_DB 动态决定归属库（stats 或 core），
//     始终调用 global.GetIPTagDB() 获取正确连接，忽略 DbType 字段。
//
// 未知值或对应连接为 nil 时返回 nil，调用方负责处理。
func getDBForPolicy(dbType, tableName string) *gorm.DB {
	// ip_tags 特殊处理：归属库由运行时全局配置决定，不依赖策略字段
	if tableName == "ip_tags" {
		return global.GetIPTagDB()
	}

	switch dbType {
	case "log":
		return global.GWAF_LOCAL_LOG_DB
	case "core":
		return global.GWAF_LOCAL_DB
	case "stats":
		return global.GWAF_LOCAL_STATS_DB
	default:
		// 兜底：空值或历史遗留数据默认走 stats 库
		if dbType == "" {
			return global.GWAF_LOCAL_STATS_DB
		}
		return nil
	}
}

// cleanByDays 按天数清理旧数据，返回已删除行数
func cleanByDays(db *gorm.DB, policy *model.DataRetentionPolicy) (int64, error) {
	table := policy.TableName
	totalDeleted := int64(0)

	switch policy.DayFieldType {
	case "int_day":
		// 计算阈值：YYYYMMDD 格式的整数
		threshold := calcIntDayThreshold(policy.RetainDays)
		zlog.Info("cleanByDays(int_day)", "table", table, "threshold", threshold, "field", policy.DayField)

		for {
			sql := dialect.Get().BatchDeleteSQL(
				table, fmt.Sprintf("%s < ?", policy.DayField), cleanupBatchSize,
			)
			result := db.Exec(sql, threshold)
			if result.Error != nil {
				return totalDeleted, result.Error
			}
			totalDeleted += result.RowsAffected
			if result.RowsAffected == 0 {
				break
			}
			time.Sleep(cleanupBatchSleep)
		}

	case "datetime":
		// 计算阈值：时间类型
		threshold := time.Now().AddDate(0, 0, -int(policy.RetainDays))
		zlog.Info("cleanByDays(datetime)", "table", table, "threshold", threshold.Format("2006-01-02"), "field", policy.DayField)

		for {
			sql := dialect.Get().BatchDeleteSQL(
				table, fmt.Sprintf("%s < ?", policy.DayField), cleanupBatchSize,
			)
			result := db.Exec(sql, threshold)
			if result.Error != nil {
				return totalDeleted, result.Error
			}
			totalDeleted += result.RowsAffected
			if result.RowsAffected == 0 {
				break
			}
			time.Sleep(cleanupBatchSleep)
		}

	default:
		return 0, fmt.Errorf("未知的 day_field_type: %s", policy.DayFieldType)
	}

	return totalDeleted, nil
}

// cleanByRows 按行数清理超出保留上限的旧数据，返回已删除行数
func cleanByRows(db *gorm.DB, policy *model.DataRetentionPolicy) (int64, error) {
	table := policy.TableName
	totalDeleted := int64(0)

	// 查询当前总行数
	var currentCount int64
	if err := db.Table(table).Count(&currentCount).Error; err != nil {
		return 0, fmt.Errorf("查询 %s 总行数失败: %w", table, err)
	}

	excess := currentCount - policy.RetainRows
	if excess <= 0 {
		zlog.Info("cleanByRows: 行数未超限，跳过", "table", table, "current", currentCount, "retain", policy.RetainRows)
		return 0, nil
	}

	zlog.Info("cleanByRows: 开始行数清理", "table", table, "current", currentCount, "retain", policy.RetainRows, "excess", excess)

	// 第1步：通过索引找截断阈值（只扫描 retain_rows 个索引条目）
	orderClause := fmt.Sprintf("%s %s", policy.RowOrderField, policy.RowOrderDir)
	thresholdSQL := fmt.Sprintf(
		"SELECT %s FROM %s ORDER BY %s LIMIT 1 OFFSET %d",
		policy.RowOrderField, table, orderClause, policy.RetainRows,
	)

	// 第2步：按阈值范围删除
	// 若排序方向为 DESC（保留值最大的），则删除 <= 阈值的记录
	// 若排序方向为 ASC（保留值最小的），则删除 >= 阈值的记录
	var compareOp string
	if policy.RowOrderDir == "DESC" {
		compareOp = "<="
	} else {
		compareOp = ">="
	}

	// 根据字段类型选择合适的 scan 目标
	if policy.DayFieldType == "int_day" || policy.RowOrderField == "day" || policy.RowOrderField == "cnt" {
		var thresholdVal int64
		if err := db.Raw(thresholdSQL).Scan(&thresholdVal).Error; err != nil {
			return 0, fmt.Errorf("查询行数阈值失败 (%s): %w", table, err)
		}
		if thresholdVal == 0 {
			zlog.Info("cleanByRows: 阈值查询为空，跳过", "table", table)
			return 0, nil
		}

		deleteSQL := dialect.Get().BatchDeleteSQL(
			table, fmt.Sprintf("%s %s ?", policy.RowOrderField, compareOp), cleanupBatchSize,
		)
		for {
			result := db.Exec(deleteSQL, thresholdVal)
			if result.Error != nil {
				return totalDeleted, result.Error
			}
			totalDeleted += result.RowsAffected
			if result.RowsAffected == 0 {
				break
			}
			time.Sleep(cleanupBatchSleep)
		}
	} else {
		// datetime 类型字段
		var thresholdVal time.Time
		if err := db.Raw(thresholdSQL).Scan(&thresholdVal).Error; err != nil {
			return 0, fmt.Errorf("查询行数阈值失败 (%s): %w", table, err)
		}
		if thresholdVal.IsZero() {
			zlog.Info("cleanByRows: 阈值查询为空，跳过", "table", table)
			return 0, nil
		}

		deleteSQL := dialect.Get().BatchDeleteSQL(
			table, fmt.Sprintf("%s %s ?", policy.RowOrderField, compareOp), cleanupBatchSize,
		)
		for {
			result := db.Exec(deleteSQL, thresholdVal)
			if result.Error != nil {
				return totalDeleted, result.Error
			}
			totalDeleted += result.RowsAffected
			if result.RowsAffected == 0 {
				break
			}
			time.Sleep(cleanupBatchSleep)
		}
	}

	return totalDeleted, nil
}

// calcIntDayThreshold 计算 YYYYMMDD 格式的天数阈值
func calcIntDayThreshold(retainDays int64) int64 {
	cutoff := time.Now().AddDate(0, 0, -int(retainDays))
	year, month, day := cutoff.Date()
	return int64(year*10000 + int(month)*100 + day)
}
