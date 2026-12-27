package wafdb

import (
	"SamWaf/common/zlog"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/utils"
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gorm.io/gorm/logger"

	//"github.com/kangarooxin/gorm-webplugin-crypto"
	//"github.com/kangarooxin/gorm-webplugin-crypto/strategy"
	"SamWaf/wafdb/dialect"
	gowxsqlite3 "github.com/samwafgo/go-wxsqlite3"
	sqlite "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
)

const (
	sqliteCoreCacheSizeKB  = -16384 // 核心库单连接 16MB 页缓存
	sqliteDataCacheSizeKB  = -32768 // 日志/统计库单连接 32MB 页缓存
	sqliteCoreMaxOpenConns = 4
	sqliteCoreMaxIdleConns = 2
	sqliteDataMaxOpenConns = 6
	sqliteDataMaxIdleConns = 3
	// WAL 轻量维护阈值：超过 64MB 触发非阻塞 PASSIVE；若无长读阻塞且仍超 128MB 再截断回收磁盘
	DefaultWALPassiveThresholdBytes  int64 = 64 * 1024 * 1024
	DefaultWALTruncateThresholdBytes int64 = 128 * 1024 * 1024
	DefaultWALWarnThresholdBytes     int64 = 256 * 1024 * 1024
)

// buildSQLiteDSN 构造带连接级性能参数的加密 SQLite DSN。
// go-wxsqlite3 会在连接池每新建一条连接时自动套用这些参数，避免仅靠单次 db.Exec("PRAGMA ...")
// 导致并发新连接退回默认 2MB 缓存、busy_timeout=0 与 synchronous=FULL。
// 严禁设置 _mmap_size：加密库绕过 codec 直读裸文件会导致 SQLITE_CORRUPT。
func buildSQLiteDSN(path, rawKey string, relaxedSync bool, cacheSizeKB int) string {
	syncMode := "FULL"
	if relaxedSync {
		syncMode = "NORMAL"
	}
	return fmt.Sprintf("%s?_db_key=%s&_journal_mode=WAL&_busy_timeout=5000&_synchronous=%s&_cache_size=%d",
		path, url.QueryEscape(rawKey), syncMode, cacheSizeKB)
}

// configureSQLitePool 为 SQLite 实时库设置合理的连接池上限并复用长连接，
// 避免并发突发无限建连导致页缓存内存膨胀与锁竞争。
func configureSQLitePool(db *gorm.DB, maxOpen, maxIdle int) {
	if db == nil {
		return
	}
	sqlDB, err := db.DB()
	if err != nil {
		return
	}
	sqlDB.SetMaxOpenConns(maxOpen)
	sqlDB.SetMaxIdleConns(maxIdle)
	sqlDB.SetConnMaxLifetime(0)
}

// WALCheckpointResult 记录一次 SQLite WAL 轻量维护的结果。
type WALCheckpointResult struct {
	Skipped      bool
	WalBefore    int64
	WalAfter     int64
	Busy         int
	LogFrames    int
	Checkpointed int
	Truncated    bool
}

// CheckpointSQLiteWAL 对单个 SQLite 库执行按需轻量 WAL checkpoint。
// 低于 passiveThresholdBytes 直接跳过；超阈值先执行非阻塞 PASSIVE，若无读者阻塞且仍超 truncateThresholdBytes 再 TRUNCATE 收缩文件。
func CheckpointSQLiteWAL(db *gorm.DB, label, dbPath string, passiveThresholdBytes, truncateThresholdBytes int64) (WALCheckpointResult, error) {
	var res WALCheckpointResult
	if !dialect.Get().IsFileBased() || db == nil || dbPath == "" {
		res.Skipped = true
		return res, nil
	}
	walPath := dbPath + "-wal"
	fi, err := os.Stat(walPath)
	if err != nil {
		res.Skipped = true
		return res, nil
	}
	res.WalBefore = fi.Size()
	res.WalAfter = fi.Size()
	if passiveThresholdBytes > 0 && fi.Size() < passiveThresholdBytes {
		res.Skipped = true
		return res, nil
	}

	if err := db.Raw("PRAGMA wal_checkpoint(PASSIVE);").Row().Scan(&res.Busy, &res.LogFrames, &res.Checkpointed); err != nil {
		return res, err
	}
	if fi2, err2 := os.Stat(walPath); err2 == nil {
		res.WalAfter = fi2.Size()
	}

	if res.Busy == 0 && truncateThresholdBytes > 0 && res.WalAfter >= truncateThresholdBytes {
		var tBusy, tLog, tCkpt int
		if err := db.Raw("PRAGMA wal_checkpoint(TRUNCATE);").Row().Scan(&tBusy, &tLog, &tCkpt); err == nil {
			res.Truncated = true
			if fi3, err3 := os.Stat(walPath); err3 == nil {
				res.WalAfter = fi3.Size()
			} else if os.IsNotExist(err3) {
				res.WalAfter = 0
			}
		}
	} else if res.Busy > 0 && res.WalAfter >= DefaultWALWarnThresholdBytes {
		zlog.Warn("SQLite WAL 高水位且存在长读阻塞回收",
			"db", label,
			"wal_mb", res.WalAfter/(1024*1024),
			"log_frames", res.LogFrames,
			"checkpointed", res.Checkpointed)
	}
	return res, nil
}

// CheckpointAllLiveSQLiteWALs 对 Core/Log/Stats 三个实时 SQLite 库执行按需轻量 WAL 维护。
func CheckpointAllLiveSQLiteWALs(currentDir string) {
	if !dialect.Get().IsFileBased() {
		return
	}
	if currentDir == "" {
		currentDir = utils.GetCurrentDir()
	}
	targets := []struct {
		label string
		db    *gorm.DB
		path  string
	}{
		{"core", global.GWAF_LOCAL_DB, currentDir + "/data/local.db"},
		{"log", global.GWAF_LOCAL_LOG_DB, currentDir + "/data/local_log.db"},
		{"stats", global.GWAF_LOCAL_STATS_DB, currentDir + "/data/local_stats.db"},
	}
	for _, t := range targets {
		if t.db == nil {
			continue
		}
		res, err := CheckpointSQLiteWAL(t.db, t.label, t.path, DefaultWALPassiveThresholdBytes, DefaultWALTruncateThresholdBytes)
		if err != nil {
			zlog.Warn("SQLite WAL 轻量维护失败", "db", t.label, "error", err.Error())
			continue
		}
		if !res.Skipped {
			zlog.Info("SQLite WAL 轻量维护完成",
				"db", t.label,
				"wal_before_mb", res.WalBefore/(1024*1024),
				"wal_after_mb", res.WalAfter/(1024*1024),
				"busy", res.Busy,
				"truncated", res.Truncated)
		}
	}
}

// applyPerfPragmas 统一设置 SQLite 性能/可靠性 pragma。
// relaxedSync=true 使用 synchronous=NORMAL（WAL 下安全，仅在 checkpoint 时 fsync，大幅减少磁盘同步、
// 提升高频写入吞吐），适用于日志/统计库（可容忍断电丢失最后若干条未 checkpoint 记录）；
// 核心库传 false 保持默认 FULL 以保证可靠性。
func applyPerfPragmas(db *gorm.DB, relaxedSync bool) {
	// 启用 WAL 模式（读写并发）
	_ = db.Exec("PRAGMA journal_mode=WAL;")
	// 升级重叠期可能新旧 Worker 并存写库，busy_timeout 让写操作在锁竞争时重试等待，避免立即报 database is locked
	_ = db.Exec("PRAGMA busy_timeout=5000;")
	if relaxedSync {
		_ = db.Exec("PRAGMA synchronous=NORMAL;")
	}
	// 32MB page cache，减少磁盘随机读
	_ = db.Exec("PRAGMA cache_size=-32768;")
	// 排序/临时表走内存，加速 ORDER BY / 临时表
	_ = db.Exec("PRAGMA temp_store=MEMORY;")
	// 注意：本项目所有库均带 _db_key 加密，禁止开启 PRAGMA mmap_size。
	// mmap 直接读裸文件、绕过加密 codec，会导致读出密文(integrity_check 报 SQLITE_CORRUPT、Count 归零)。
	// 每累计约 1000 页触发自动 checkpoint，配合主动 checkpoint 控制 WAL 增长
	_ = db.Exec("PRAGMA wal_autocheckpoint=1000;")
}

func InitCoreDb(currentDir string) (bool, error) {
	switch dialect.Get().Name() {
	case "mysql":
		return InitCoreDbMySQL()
	case "postgres":
		return InitCoreDbPostgres()
	}
	if currentDir == "" {
		currentDir = utils.GetCurrentDir()
	}
	// 判断备份目录是否存在，不存在则创建
	if _, err := os.Stat(currentDir + "/data/"); os.IsNotExist(err) {
		if err := os.MkdirAll(currentDir+"/data/", os.ModePerm); err != nil {
			zlog.Error("创建data目录失败:", err)
			return false, err
		}
	}
	if global.GWAF_LOCAL_DB == nil {
		path := currentDir + "/data/local.db"
		// 检查数据库文件是否存在
		isNewDb := false
		if _, err := os.Stat(path); os.IsNotExist(err) {
			isNewDb = true
			zlog.Debug("本地主数据库文件不存在，将创建新数据库")
		}
		// 检查文件是否存在
		// 升级接管(takeover)启动时旧 Worker 仍在写该库，跳过整库文件备份，避免拷贝到不一致的 WAL 状态
		if _, err := os.Stat(path); !os.IsNotExist(err) && !global.GWAF_RUNTIME_IS_TAKEOVER {
			// 文件存在的逻辑，使用工具函数进行备份
			backupDir := currentDir + "/data/backups"
			_, err := utils.BackupFile(path, backupDir, "local_backup", 10)
			if err != nil {
				zlog.Error("备份数据库文件失败:", err)
			}
		}

		dns := buildSQLiteDSN(path, global.GWAF_PWD_COREDB, false, sqliteCoreCacheSizeKB)
		db, err := gorm.Open(sqlite.Open(dns), &gorm.Config{})
		if err != nil {
			panic("failed to connect database")
		}
		configureSQLitePool(db, sqliteCoreMaxOpenConns, sqliteCoreMaxIdleConns)
		// 核心库保持 synchronous=FULL 保证可靠性，其余性能 pragma 补充设置
		applyPerfPragmas(db, false)

		// 自定义 logger 无条件挂载：关 debug 时 Error 级并忽略 record not found，
		// 否则会退回 GORM 内置默认 logger，把 record not found 连同 SQL 直写 stdout
		db = db.Session(&gorm.Session{
			Logger: NewGormZLoggerForConfig(),
		})
		global.GWAF_LOCAL_DB = db
		s, err := db.DB()
		if err != nil {
			zlog.Error("获取数据库连接句柄失败", "error", err)
			panic("failed to get database handle: " + err.Error())
		}
		if err := s.Ping(); err != nil {
			zlog.Error("本地数据库连接Ping失败", "error", err)
			panic("failed to ping database: " + err.Error())
		}
		//db.Use(crypto.NewCryptoPlugin())
		// 注册默认的AES加解密策略
		//crypto.RegisterCryptoStrategy(strategy.NewAesCryptoStrategy("3Y)(27EtO^tK8Bj~"))

		// ============ 使用 gormigrate 替代 AutoMigrate（完全向后兼容） ============
		zlog.Info("开始执行core数据库迁移...")
		if err := RunCoreDBMigrations(db); err != nil {
			// 记录详细的错误信息
			errStr := fmt.Sprintf("%v", err)
			zlog.Error("core数据库迁移失败", "error_string", errStr, "error_type", fmt.Sprintf("%T", err))
			zlog.Error("core数据库迁移失败详细信息: " + errStr)
			panic("core database migration failed: " + errStr)
		}

		// ============ 执行任务初始化迁移 ============
		zlog.Info("开始执行任务初始化迁移...")
		if err := RunTaskInitMigrations(db); err != nil {
			// 记录详细的错误信息
			errStr := fmt.Sprintf("%v", err)
			zlog.Error("任务初始化迁移失败", "error_string", errStr, "error_type", fmt.Sprintf("%T", err))
			zlog.Error("任务初始化迁移失败详细信息: " + errStr)
			panic("task initialization migration failed: " + errStr)
		}
		// ============ 迁移代码结束 ============

		global.GWAF_LOCAL_DB.Callback().Query().Before("gorm:query").Register("tenant_plugin:before_query", before_query)
		global.GWAF_LOCAL_DB.Callback().Query().Before("gorm:update").Register("tenant_plugin:before_update", before_update)

		//重启需要删除无效规则
		db.Where("user_code = ? and rule_status = 999", global.GWAF_USER_CODE).Delete(model.Rules{})

		// 执行数据补丁和默认值初始化（幂等操作，每次启动都执行）
		pathCoreSql(db)
		return isNewDb, nil
	} else {
		return false, nil
	}
}

// 归档分片只读连接的页缓存（负数为 KB）与连接数上限。实时库用 64MB 页缓存，
// 归档若也按 64MB，同时打开 8 个分片扫一遍就要五六百 MB；只读查询 8MB 足够。
const (
	archiveCacheSizeKB  = -8192
	archiveMaxOpenConns = 2
)

func InitLogDb(currentDir string) (bool, error) {
	switch dialect.Get().Name() {
	case "mysql":
		return InitLogDbMySQL()
	case "postgres":
		return InitLogDbPostgres()
	}
	if currentDir == "" {
		currentDir = utils.GetCurrentDir()
	}
	if global.GWAF_LOCAL_LOG_DB == nil {
		path := currentDir + "/data/local_log.db"

		// 检查数据库文件是否存在
		isNewDb := false
		if _, err := os.Stat(path); os.IsNotExist(err) {
			isNewDb = true
			zlog.Debug("本地日志数据库文件不存在，将创建新数据库")
		}

		dns := buildSQLiteDSN(path, global.GWAF_PWD_LOGDB, true, sqliteDataCacheSizeKB)
		db, err := gorm.Open(sqlite.Open(dns), &gorm.Config{})
		if err != nil {
			panic("failed to connect database")
		}
		configureSQLitePool(db, sqliteDataMaxOpenConns, sqliteDataMaxIdleConns)
		// 日志/统计库使用 synchronous=NORMAL 提升高频写入吞吐，其余性能 pragma 补充设置
		applyPerfPragmas(db, true)
		// 自定义 logger 无条件挂载（同核心库）
		db = db.Session(&gorm.Session{
			Logger: NewGormZLoggerForConfig(),
		})
		global.GWAF_LOCAL_LOG_DB = db
		//logDB.Use(crypto.NewCryptoPlugin())
		// 注册默认的AES加解密策略
		//crypto.RegisterCryptoStrategy(strategy.NewAesCryptoStrategy("3Y)(27EtO^tK8Bj~"))

		// ============ 使用 gormigrate 替代 AutoMigrate（完全向后兼容） ============
		zlog.Info("开始执行log数据库迁移...")
		if err := RunLogDBMigrations(db); err != nil {
			errStr := fmt.Sprintf("%v", err)
			zlog.Error("log数据库迁移失败", "error_string", errStr, "error_type", fmt.Sprintf("%T", err))
			zlog.Error("log数据库迁移失败详细信息: " + errStr)
			panic("log database migration failed: " + errStr)
		}
		// ============ 迁移代码结束 ============

		global.GWAF_LOCAL_LOG_DB.Callback().Query().Before("gorm:query").Register("tenant_plugin:before_query", before_query)
		global.GWAF_LOCAL_LOG_DB.Callback().Query().Before("gorm:update").Register("tenant_plugin:before_update", before_update)

		pathLogSql(db)
		ensureLiveShardRecord(global.GWAF_LOCAL_DB, global.GWAF_LOCAL_LOG_DB, LiveLogName())

		return isNewDb, nil
	} else {
		return false, nil
	}
}

// InitManaulLogDb 按需只读打开一个 SQLite 归档日志分片，已打开的直接复用。
//
// 归档文件只读：不跑迁移、连接层 query_only，打开前先确认文件在——不在就返回 ErrShardMissing，
// 不会在原位置建出一个空库。读侧按分片实际有的表与列取数（ResolveTierTables / webLogSelect），
// 不需要归档跟着实时库补表补列。页缓存与连接数按只读场景收小，多个分片同时打开时内存可控。
func InitManaulLogDb(currentDir string, custFileName string) error {
	if dialect.Get().Name() != "sqlite" {
		// MySQL 模式下所有日志写入同一个库，无需手动切换分库
		return nil
	}
	if db := getShardDB(custFileName); db != nil {
		return nil
	}
	path, err := ShardFilePath(custFileName)
	if err != nil {
		return err
	}
	if currentDir != "" {
		path = currentDir + "/data/" + custFileName
	}
	if _, serr := os.Stat(path); serr != nil {
		if os.IsNotExist(serr) {
			return fmt.Errorf("%w: %s", ErrShardMissing, custFileName)
		}
		return fmt.Errorf("读取归档分片 %s 失败: %w", custFileName, serr)
	}
	key := url.QueryEscape(global.GWAF_PWD_LOGDB)
	dns := fmt.Sprintf("%s?_db_key=%s&_query_only=1&_cache_size=%d&_busy_timeout=5000", path, key, archiveCacheSizeKB)
	db, err := gorm.Open(sqlite.Open(dns), &gorm.Config{})
	if err != nil {
		return fmt.Errorf("打开归档分片 %s 失败: %w", custFileName, err)
	}
	if sqlDB, derr := db.DB(); derr == nil {
		sqlDB.SetMaxOpenConns(archiveMaxOpenConns)
		sqlDB.SetMaxIdleConns(archiveMaxOpenConns)
	}
	// 自定义 logger 无条件挂载：压住 GORM 内置 logger，避免 record not found 直写 stdout
	db = db.Session(&gorm.Session{
		Logger: NewGormZLoggerForConfig(),
	})

	db.Callback().Query().Before("gorm:query").Register("tenant_plugin:before_query", before_query)
	db.Callback().Query().Before("gorm:update").Register("tenant_plugin:before_update", before_update)

	// 并发下可能已有别的协程抢先放入，这时关掉自己开的这一份
	if _, duplicated := putShardDB(custFileName, db); duplicated {
		closeShardConn(custFileName, db)
	}
	return nil
}

// CloseManualLogDb 关闭并移除一个按需打开的归档日志分片连接（若存在），
// 供归档清理删除文件前调用，避免删正在被打开查询的 .db 文件。
func CloseManualLogDb(custFileName string) {
	closeShardDB(custFileName)
}

func InitStatsDb(currentDir string) (bool, error) {
	switch dialect.Get().Name() {
	case "mysql":
		return InitStatsDbMySQL()
	case "postgres":
		return InitStatsDbPostgres()
	}
	if currentDir == "" {
		currentDir = utils.GetCurrentDir()
	}
	if global.GWAF_LOCAL_STATS_DB == nil {
		path := currentDir + "/data/local_stats.db"
		// 检查数据库文件是否存在
		isNewDb := false
		if _, err := os.Stat(path); os.IsNotExist(err) {
			isNewDb = true
			zlog.Debug("本地统计数据库文件不存在，将创建新数据库")
		}
		dns := buildSQLiteDSN(path, global.GWAF_PWD_STATDB, true, sqliteDataCacheSizeKB)
		db, err := gorm.Open(sqlite.Open(dns), &gorm.Config{})
		if err != nil {
			panic("failed to connect database")
		}
		configureSQLitePool(db, sqliteDataMaxOpenConns, sqliteDataMaxIdleConns)
		// 日志/统计库使用 synchronous=NORMAL 提升高频写入吞吐，其余性能 pragma 补充设置
		applyPerfPragmas(db, true)
		// 自定义 logger 无条件挂载（同核心库）
		db = db.Session(&gorm.Session{
			Logger: NewGormZLoggerForConfig(),
		})
		global.GWAF_LOCAL_STATS_DB = db
		//db.Use(crypto.NewCryptoPlugin())
		// 注册默认的AES加解密策略
		//crypto.RegisterCryptoStrategy(strategy.NewAesCryptoStrategy("3Y)(27EtO^tK8Bj~"))

		// ============ 使用 gormigrate 替代 AutoMigrate（完全向后兼容） ============
		zlog.Info("开始执行stats数据库迁移...")
		if err := RunStatsDBMigrations(db); err != nil {
			errStr := fmt.Sprintf("%v", err)
			zlog.Error("stats数据库迁移失败", "error_string", errStr, "error_type", fmt.Sprintf("%T", err))
			zlog.Error("stats数据库迁移失败详细信息: " + errStr)
			panic("stats database migration failed: " + errStr)
		}
		// ============ 迁移代码结束 ============

		global.GWAF_LOCAL_STATS_DB.Callback().Query().Before("gorm:query").Register("tenant_plugin:before_query", before_query)
		global.GWAF_LOCAL_STATS_DB.Callback().Query().Before("gorm:update").Register("tenant_plugin:before_update", before_update)

		pathStatsSql(db)

		return isNewDb, nil
	} else {
		return false, nil
	}
}

func before_query(db *gorm.DB) {
	if db.Statement.Table == "migrations" {
		return
	}
	db.Where("tenant_id = ? and user_code=? ", global.GWAF_TENANT_ID, global.GWAF_USER_CODE)
}
func before_update(db *gorm.DB) {
}

// 在线备份
func BackupDatabase(db *gorm.DB, backupFile string) error {
	if !dialect.Get().SupportsBackup() {
		return fmt.Errorf("BackupDatabase 仅在 SQLite 模式下可用，当前驱动: %s", dialect.Get().Name())
	}
	// 获取底层的 sql.DB 对象
	sqlDB, err := db.DB()
	if err != nil {
		return err
	}

	// 获取源数据库的连接
	srcConn, err := sqlDB.Conn(context.Background())
	if err != nil {
		return err
	}
	defer srcConn.Close()

	// 获取底层的 SQLiteConn 对象
	var srcSQLiteConn *gowxsqlite3.SQLiteConn
	err = srcConn.Raw(func(driverConn interface{}) error {
		// 将 driverConn 转换为 *wxsqlite3.SQLiteConn
		sqliteConn, ok := driverConn.(*gowxsqlite3.SQLiteConn)
		if !ok {
			return fmt.Errorf("not a SQLite connection")
		}
		srcSQLiteConn = sqliteConn
		return nil
	})
	if err != nil {
		return err
	}

	// 打开目标数据库连接
	destConn, err := sql.Open("sqlite3", backupFile)
	if err != nil {
		return err
	}
	defer destConn.Close()

	// 获取目标数据库的连接
	destSqlConn, err := destConn.Conn(context.Background())
	if err != nil {
		return err
	}
	defer destSqlConn.Close()

	// 获取目标数据库的 SQLiteConn 对象
	var destSQLiteConn *gowxsqlite3.SQLiteConn
	err = destSqlConn.Raw(func(driverConn interface{}) error {
		// 将 driverConn 转换为 *wxsqlite3.SQLiteConn
		sqliteConn, ok := driverConn.(*gowxsqlite3.SQLiteConn)
		if !ok {
			return fmt.Errorf("not a SQLite connection")
		}
		destSQLiteConn = sqliteConn
		return nil
	})
	if err != nil {
		return err
	}

	// 执行备份
	backup, err := destSQLiteConn.Backup("main", srcSQLiteConn, "main")
	if err != nil {
		return err
	}
	defer backup.Finish()

	// 执行备份步骤 (-1 代表全部备份)
	for {
		b, stepErr := backup.Step(-1) // 备份指定多个页面 -1 是所有
		if b == false {
			zlog.Debug("backup fail", stepErr)
			if stepErr != nil {
				return stepErr
			}
		} else {
			break
		}

	}

	fmt.Println("Backup completed successfully")
	return nil
}

// cleanupOldBackups 清理旧的备份文件，只保留最新的n个
func cleanupOldBackups(backupDir string, keepCount int) {
	// 获取备份目录中的所有文件
	files, err := os.ReadDir(backupDir)
	if err != nil {
		zlog.Error("读取备份目录失败:", err)
		return
	}

	// 筛选出数据库备份文件
	var backupFiles []os.DirEntry
	for _, file := range files {
		if !file.IsDir() && strings.HasPrefix(file.Name(), "local_backup_") && filepath.Ext(file.Name()) == ".db" {
			backupFiles = append(backupFiles, file)
		}
	}

	// 如果备份文件数量不超过保留数量，则不需要删除
	if len(backupFiles) <= keepCount {
		return
	}

	// 按文件修改时间排序（从旧到新）
	sort.Slice(backupFiles, func(i, j int) bool {
		infoI, err := backupFiles[i].Info()
		if err != nil {
			return false
		}
		infoJ, err := backupFiles[j].Info()
		if err != nil {
			return false
		}
		return infoI.ModTime().Before(infoJ.ModTime())
	})

	// 删除多余的旧文件
	for i := 0; i < len(backupFiles)-keepCount; i++ {
		filePath := filepath.Join(backupDir, backupFiles[i].Name())
		err := os.Remove(filePath)
		if err != nil {
			zlog.Error("删除旧备份文件失败:", err, filePath)
		} else {
			zlog.Info("已删除旧备份文件:", filePath)
		}
	}
}

// RepairDatabase 修复损坏的SQLite数据库
// dbPath: 数据库文件路径
// password: 数据库密码（如果有加密）
func RepairDatabase(dbPath string, password string) error {
	if !dialect.Get().SupportsRepair() {
		return fmt.Errorf("RepairDatabase 仅在 SQLite 模式下可用，当前驱动: %s", dialect.Get().Name())
	}
	zlog.Info("========================================")
	zlog.Info("开始修复数据库:", dbPath)
	zlog.Info("========================================")

	// 检查数据库文件是否存在
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return fmt.Errorf("数据库文件不存在: %s", dbPath)
	}

	// 创建备份文件名
	backupPath := dbPath + ".backup_before_repair_" + time.Now().Format("20060102150405")

	// 1. 先备份原数据库
	zlog.Info("步骤1: 备份原数据库...")
	input, err := os.ReadFile(dbPath)
	if err != nil {
		return fmt.Errorf("读取数据库文件失败: %w", err)
	}
	if err := os.WriteFile(backupPath, input, 0644); err != nil {
		return fmt.Errorf("创建备份失败: %w", err)
	}
	zlog.Info("✓ 备份成功:", backupPath)

	// 2. 打开数据库进行检查
	zlog.Info("步骤2: 检查数据库完整性...")
	key := url.QueryEscape(password)
	dns := fmt.Sprintf("%s?_db_key=%s", dbPath, key)
	db, err := gorm.Open(sqlite.Open(dns), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		zlog.Error("✗ 无法打开数据库，尝试使用 dump 方式修复...")
		return repairDatabaseByDump(dbPath, password, backupPath)
	}

	sqlDB, err := db.DB()
	if err != nil {
		return fmt.Errorf("获取数据库连接失败: %w", err)
	}
	defer sqlDB.Close()

	// 3. 运行完整性检查
	var result string
	err = db.Raw("PRAGMA integrity_check;").Scan(&result).Error
	if err != nil {
		zlog.Error("✗ 完整性检查失败:", err)
		return repairDatabaseByDump(dbPath, password, backupPath)
	}

	zlog.Info("完整性检查结果:", result)

	if result == "ok" {
		zlog.Info("✓ 数据库完整性良好，尝试优化...")

		// 4. 尝试 VACUUM 重建数据库
		zlog.Info("步骤3: 执行 VACUUM 优化...")
		if err := db.Exec("VACUUM;").Error; err != nil {
			zlog.Warn("✗ VACUUM 失败:", err)
		} else {
			zlog.Info("✓ VACUUM 成功")
		}

		// 5. 重新索引
		zlog.Info("步骤4: 重建索引...")
		if err := db.Exec("REINDEX;").Error; err != nil {
			zlog.Warn("✗ REINDEX 失败:", err)
		} else {
			zlog.Info("✓ REINDEX 成功")
		}

		zlog.Info("========================================")
		zlog.Info("✓ 数据库修复完成!")
		zlog.Info("========================================")
		return nil
	} else {
		zlog.Error("✗ 数据库存在完整性问题，尝试使用 dump 方式修复...")
		return repairDatabaseByDump(dbPath, password, backupPath)
	}
}

// repairDatabaseByDump 使用 dump 和重建的方式修复数据库
func repairDatabaseByDump(dbPath string, password string, backupPath string) error {
	zlog.Info("使用导出重建方式修复数据库...")

	// 创建临时修复文件
	repairedPath := dbPath + ".repaired_" + time.Now().Format("20060102150405")

	key := url.QueryEscape(password)

	// 1. 尝试打开源数据库（忽略错误继续）
	zlog.Info("步骤1: 读取源数据库数据...")
	srcDns := fmt.Sprintf("%s?_db_key=%s", dbPath, key)
	srcDB, err := gorm.Open(sqlite.Open(srcDns), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return fmt.Errorf("无法打开源数据库进行修复: %w", err)
	}

	srcSqlDB, err := srcDB.DB()
	if err != nil {
		return fmt.Errorf("获取源数据库连接失败: %w", err)
	}
	defer srcSqlDB.Close()

	// 2. 创建新的数据库
	zlog.Info("步骤2: 创建新数据库...")
	dstDns := fmt.Sprintf("%s?_db_key=%s", repairedPath, key)
	dstDB, err := gorm.Open(sqlite.Open(dstDns), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return fmt.Errorf("创建新数据库失败: %w", err)
	}

	dstSqlDB, err := dstDB.DB()
	if err != nil {
		return fmt.Errorf("获取新数据库连接失败: %w", err)
	}
	defer dstSqlDB.Close()

	// 3. 获取所有表名
	zlog.Info("步骤3: 读取表结构...")
	var tables []string
	err = srcDB.Raw("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;").Scan(&tables).Error
	if err != nil {
		return fmt.Errorf("获取表列表失败: %w", err)
	}

	zlog.Info(fmt.Sprintf("找到 %d 个表", len(tables)))

	// 4. 逐表复制数据
	successCount := 0
	errorCount := 0
	for _, tableName := range tables {
		zlog.Info("正在处理表:", tableName)

		// 获取建表语句
		var createSQL string
		err := srcDB.Raw("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", tableName).Scan(&createSQL).Error
		if err != nil {
			zlog.Error(fmt.Sprintf("✗ 获取表 %s 的建表语句失败: %v", tableName, err))
			errorCount++
			continue
		}

		// 在新数据库中创建表
		if err := dstDB.Exec(createSQL).Error; err != nil {
			zlog.Error(fmt.Sprintf("✗ 创建表 %s 失败: %v", tableName, err))
			errorCount++
			continue
		}

		// 复制数据
		var count int64
		if err := srcDB.Table(tableName).Count(&count).Error; err != nil {
			zlog.Warn(fmt.Sprintf("✗ 获取表 %s 记录数失败: %v", tableName, err))
		} else {
			zlog.Info(fmt.Sprintf("  - 表 %s 有 %d 条记录", tableName, count))
		}

		// 附加源数据库并复制
		attachSQL := fmt.Sprintf("ATTACH DATABASE '%s' AS source", dbPath)
		if err := dstDB.Exec(attachSQL).Error; err != nil {
			zlog.Error(fmt.Sprintf("✗ 附加源数据库失败: %v", err))
			errorCount++
			continue
		}

		copyDataSQL := fmt.Sprintf("INSERT INTO main.%s SELECT * FROM source.%s", tableName, tableName)
		if err := dstDB.Exec(copyDataSQL).Error; err != nil {
			zlog.Warn(fmt.Sprintf("✗ 复制表 %s 数据失败: %v", tableName, err))
			errorCount++
		} else {
			zlog.Info(fmt.Sprintf("✓ 表 %s 复制成功", tableName))
			successCount++
		}

		// 分离数据库
		dstDB.Exec("DETACH DATABASE source")
	}

	// 5. 复制索引和其他对象
	zlog.Info("步骤4: 复制索引...")
	var indexes []string
	err = srcDB.Raw("SELECT sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL ORDER BY name;").Scan(&indexes).Error
	if err == nil {
		for _, indexSQL := range indexes {
			if err := dstDB.Exec(indexSQL).Error; err != nil {
				zlog.Warn("创建索引失败:", err)
			}
		}
	}

	// 6. 关闭数据库连接
	srcSqlDB.Close()
	dstSqlDB.Close()

	// 7. 替换原数据库
	if successCount > 0 {
		zlog.Info("步骤5: 替换原数据库...")

		// 删除原数据库
		if err := os.Remove(dbPath); err != nil {
			return fmt.Errorf("删除原数据库失败: %w", err)
		}

		// 重命名修复后的数据库
		if err := os.Rename(repairedPath, dbPath); err != nil {
			return fmt.Errorf("重命名修复后数据库失败: %w", err)
		}

		zlog.Info("========================================")
		zlog.Info(fmt.Sprintf("✓ 数据库修复完成! 成功: %d 个表, 失败: %d 个表", successCount, errorCount))
		zlog.Info("原数据库备份在:", backupPath)
		zlog.Info("========================================")
		return nil
	} else {
		// 清理修复文件
		os.Remove(repairedPath)
		return fmt.Errorf("修复失败: 没有成功复制任何表")
	}
}

// ExecuteSQLCommand 执行SQL命令工具
func ExecuteSQLCommand(currentDir string) {
	if currentDir == "" {
		currentDir = utils.GetCurrentDir()
	}

	// 初始化审计日志
	auditLogger, auditLogPath := initSQLAuditLogger(currentDir)
	if auditLogger != nil {
		defer auditLogger.Close()
		writeAuditLog(auditLogger, "INFO", "SQL执行工具启动", "")
		fmt.Printf("📝 审计日志: %s\n", auditLogPath)
	}

	fmt.Println("================================================")
	fmt.Println("         SamWaf SQL 执行工具")
	fmt.Println("================================================")
	fmt.Println("\n可以在以下数据库上执行 SQL 语句：")
	fmt.Println("1. 核心数据库 (local.db) - 存储配置、规则等")
	fmt.Println("2. 日志数据库 (local_log.db) - 存储访问日志")
	fmt.Println("3. 统计数据库 (local_stats.db) - 存储统计数据")
	fmt.Println("\n⚠️  警告：")
	fmt.Println("- 执行前请确保已备份数据库")
	fmt.Println("- UPDATE/DELETE 操作会直接修改数据，请谨慎使用")
	fmt.Println("- 不当的 SQL 可能导致数据丢失或系统异常")
	fmt.Println("- 所有操作将被记录到审计日志")

	fmt.Print("\n请选择数据库 (1-3)，或输入 'q' 退出: ")
	var input string
	fmt.Scanln(&input)

	if input == "q" || input == "Q" {
		fmt.Println("已退出 SQL 执行工具")
		writeAuditLog(auditLogger, "INFO", "用户退出SQL执行工具", "")
		return
	}

	var db *gorm.DB
	var dbName string
	var dbPath string
	var password string

	switch input {
	case "1":
		dbPath = currentDir + "/data/local.db"
		dbName = "核心数据库 (local.db)"
		password = global.GWAF_PWD_COREDB
	case "2":
		dbPath = currentDir + "/data/local_log.db"
		dbName = "日志数据库 (local_log.db)"
		password = global.GWAF_PWD_LOGDB
	case "3":
		dbPath = currentDir + "/data/local_stats.db"
		dbName = "统计数据库 (local_stats.db)"
		password = global.GWAF_PWD_STATDB
	default:
		fmt.Println("✗ 无效的选择")
		writeAuditLog(auditLogger, "ERROR", "无效的数据库选择", fmt.Sprintf("输入: %s", input))
		return
	}

	// 检查文件是否存在
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		fmt.Printf("✗ 数据库文件不存在: %s\n", dbPath)
		writeAuditLog(auditLogger, "ERROR", "数据库文件不存在", dbPath)
		return
	}

	// 记录连接数据库
	writeAuditLog(auditLogger, "INFO", fmt.Sprintf("连接数据库: %s", dbName), dbPath)

	// 打开数据库
	fmt.Printf("\n正在连接到 %s...\n", dbName)
	key := url.QueryEscape(password)
	dns := fmt.Sprintf("%s?_db_key=%s", dbPath, key)
	var err error
	db, err = gorm.Open(sqlite.Open(dns), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		fmt.Printf("✗ 连接数据库失败: %v\n", err)
		writeAuditLog(auditLogger, "ERROR", "连接数据库失败", fmt.Sprintf("数据库: %s, 错误: %v", dbName, err))
		return
	}

	sqlDB, err := db.DB()
	if err != nil {
		fmt.Printf("✗ 获取数据库连接失败: %v\n", err)
		writeAuditLog(auditLogger, "ERROR", "获取数据库连接失败", fmt.Sprintf("错误: %v", err))
		return
	}
	defer sqlDB.Close()

	fmt.Printf("✓ 已连接到 %s\n", dbName)
	writeAuditLog(auditLogger, "INFO", "成功连接数据库", dbName)

	fmt.Println("\n================================================")
	fmt.Println("SQL 执行模式")
	fmt.Println("================================================")
	fmt.Println("提示:")
	fmt.Println("- 输入 SQL 语句并按回车执行")
	fmt.Println("- 输入 'tables' 查看所有表")
	fmt.Println("- 输入 'quit' 或 'exit' 退出")
	fmt.Println("- 示例: SELECT * FROM account LIMIT 10")
	fmt.Println("================================================")

	// 创建输入扫描器
	scanner := bufio.NewScanner(os.Stdin)

	// 交互式执行 SQL
	for {
		fmt.Print("SQL> ")

		if !scanner.Scan() {
			break
		}

		sqlInput := scanner.Text()
		sqlInput = strings.TrimSpace(sqlInput)

		// 跳过空行
		if sqlInput == "" {
			continue
		}

		// 特殊命令处理
		switch strings.ToLower(sqlInput) {
		case "quit", "exit", "q":
			fmt.Println("\n已退出 SQL 执行工具")
			writeAuditLog(auditLogger, "INFO", "用户退出SQL执行工具", "")
			return
		case "tables":
			writeAuditLog(auditLogger, "INFO", "查看表列表", dbName)
			listTables(db)
			continue
		case "help", "?":
			fmt.Println("\n可用命令:")
			fmt.Println("  tables       - 显示所有表")
			fmt.Println("  help/?       - 显示此帮助")
			fmt.Println("  quit/exit/q  - 退出")
			fmt.Println("\nSQL 语句示例:")
			fmt.Println("  SELECT * FROM account LIMIT 10;")
			fmt.Println("  UPDATE hosts SET status=1 WHERE code='xxx';")
			fmt.Println("  DELETE FROM web_logs WHERE unix_add_time < 1234567890;")
			fmt.Println("")
			continue
		}

		// 执行 SQL（带审计日志）
		executeSingleSQLWithAudit(db, sqlInput, dbName, auditLogger)
		fmt.Println("")
	}

	if err := scanner.Err(); err != nil {
		fmt.Printf("✗ 读取输入错误: %v\n", err)
		writeAuditLog(auditLogger, "ERROR", "读取输入错误", fmt.Sprintf("错误: %v", err))
	}
}

// initSQLAuditLogger 初始化SQL审计日志
func initSQLAuditLogger(currentDir string) (*os.File, string) {
	// 确保logs目录存在
	logsDir := filepath.Join(currentDir, "logs")
	if err := os.MkdirAll(logsDir, os.ModePerm); err != nil {
		fmt.Printf("⚠️  警告: 无法创建logs目录: %v\n", err)
		return nil, ""
	}

	// 创建审计日志文件
	logPath := filepath.Join(logsDir, "db.log")
	file, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		fmt.Printf("⚠️  警告: 无法创建审计日志文件: %v\n", err)
		return nil, ""
	}

	return file, logPath
}

// writeAuditLog 写入审计日志
func writeAuditLog(logger *os.File, level, action, detail string) {
	if logger == nil {
		return
	}

	timestamp := time.Now().Format("2006-01-02 15:04:05.000")
	logLine := fmt.Sprintf("[%s] [%s] %s", timestamp, level, action)
	if detail != "" {
		logLine += fmt.Sprintf(" | %s", detail)
	}
	logLine += "\n"

	if _, err := logger.WriteString(logLine); err != nil {
		fmt.Printf("⚠️  警告: 写入审计日志失败: %v\n", err)
	}
}

// executeSingleSQLWithAudit 执行单条 SQL 语句（带审计日志）
func executeSingleSQLWithAudit(db *gorm.DB, sqlStr string, dbName string, auditLogger *os.File) {
	sqlStr = strings.TrimSpace(sqlStr)
	if sqlStr == "" {
		return
	}

	// 记录SQL执行
	writeAuditLog(auditLogger, "INFO", fmt.Sprintf("执行SQL [数据库: %s]", dbName), sqlStr)

	// 判断 SQL 类型
	sqlUpper := strings.ToUpper(sqlStr)
	isQuery := strings.HasPrefix(sqlUpper, "SELECT") ||
		strings.HasPrefix(sqlUpper, "PRAGMA") ||
		strings.HasPrefix(sqlUpper, "SHOW")

	if isQuery {
		// 查询语句
		executeQuerySQLWithAudit(db, sqlStr, dbName, auditLogger)
	} else {
		// 修改语句（UPDATE/DELETE/INSERT等）
		executeModifySQLWithAudit(db, sqlStr, dbName, auditLogger)
	}
}

// listTables 列出所有表
func listTables(db *gorm.DB) {
	var tables []string
	err := db.Raw("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").Scan(&tables).Error
	if err != nil {
		fmt.Printf("✗ 查询表列表失败: %v\n", err)
		return
	}

	fmt.Println("\n数据库中的表:")
	fmt.Println("----------------------------------------")
	for i, table := range tables {
		// 获取表的记录数
		var count int64
		db.Table(table).Count(&count)
		fmt.Printf("%2d. %-30s (记录数: %d)\n", i+1, table, count)
	}
	fmt.Println("----------------------------------------")
}

// executeQuerySQLWithAudit 执行查询语句（带审计）
func executeQuerySQLWithAudit(db *gorm.DB, sqlStr string, dbName string, auditLogger *os.File) {
	rows, err := db.Raw(sqlStr).Rows()
	if err != nil {
		fmt.Printf("✗ 执行查询失败: %v\n", err)
		writeAuditLog(auditLogger, "ERROR", fmt.Sprintf("查询执行失败 [数据库: %s]", dbName), fmt.Sprintf("错误: %v", err))
		return
	}
	defer rows.Close()

	// 获取列名
	columns, err := rows.Columns()
	if err != nil {
		fmt.Printf("✗ 获取列信息失败: %v\n", err)
		writeAuditLog(auditLogger, "ERROR", fmt.Sprintf("获取列信息失败 [数据库: %s]", dbName), fmt.Sprintf("错误: %v", err))
		return
	}

	fmt.Println("\n查询结果:")
	fmt.Println("----------------------------------------")

	// 打印列名
	for i, col := range columns {
		if i > 0 {
			fmt.Print(" | ")
		}
		fmt.Printf("%-20s", col)
	}
	fmt.Println()
	fmt.Println(strings.Repeat("-", len(columns)*23))

	// 打印数据行
	rowCount := 0
	for rows.Next() {
		// 创建接收数据的切片
		values := make([]interface{}, len(columns))
		valuePtrs := make([]interface{}, len(columns))
		for i := range values {
			valuePtrs[i] = &values[i]
		}

		if err := rows.Scan(valuePtrs...); err != nil {
			fmt.Printf("✗ 读取数据失败: %v\n", err)
			writeAuditLog(auditLogger, "ERROR", fmt.Sprintf("读取数据失败 [数据库: %s]", dbName), fmt.Sprintf("错误: %v", err))
			return
		}

		// 打印每一列的值
		for i, val := range values {
			if i > 0 {
				fmt.Print(" | ")
			}
			// 处理 nil 值
			if val == nil {
				fmt.Printf("%-20s", "NULL")
			} else {
				// 将值转换为字符串
				strVal := fmt.Sprintf("%v", val)
				if len(strVal) > 20 {
					strVal = strVal[:17] + "..."
				}
				fmt.Printf("%-20s", strVal)
			}
		}
		fmt.Println()
		rowCount++

		// 限制显示行数，避免输出过多
		if rowCount >= 100 {
			fmt.Println("... (仅显示前100行)")
			break
		}
	}

	fmt.Println("----------------------------------------")
	fmt.Printf("✓ 查询完成，共 %d 行\n", rowCount)

	// 记录审计日志
	writeAuditLog(auditLogger, "SUCCESS", fmt.Sprintf("查询执行成功 [数据库: %s]", dbName), fmt.Sprintf("返回 %d 行", rowCount))
}

// executeModifySQLWithAudit 执行修改语句（带审计）
func executeModifySQLWithAudit(db *gorm.DB, sqlStr string, dbName string, auditLogger *os.File) {
	// 二次确认
	fmt.Print("\n⚠️  您即将执行修改操作，是否继续？(yes/no): ")

	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		fmt.Println("✗ 操作已取消")
		writeAuditLog(auditLogger, "CANCEL", fmt.Sprintf("用户取消修改操作 [数据库: %s]", dbName), "读取确认失败")
		return
	}

	confirm := strings.TrimSpace(strings.ToLower(scanner.Text()))

	if confirm != "yes" && confirm != "y" {
		fmt.Println("✗ 操作已取消")
		writeAuditLog(auditLogger, "CANCEL", fmt.Sprintf("用户取消修改操作 [数据库: %s]", dbName), fmt.Sprintf("用户输入: %s", confirm))
		return
	}

	// 记录用户确认执行
	writeAuditLog(auditLogger, "CONFIRM", fmt.Sprintf("用户确认执行修改 [数据库: %s]", dbName), "")

	result := db.Exec(sqlStr)
	if result.Error != nil {
		fmt.Printf("✗ 执行失败: %v\n", result.Error)
		writeAuditLog(auditLogger, "ERROR", fmt.Sprintf("修改执行失败 [数据库: %s]", dbName), fmt.Sprintf("错误: %v", result.Error))
		return
	}

	fmt.Printf("✓ 执行成功，影响 %d 行\n", result.RowsAffected)
	writeAuditLog(auditLogger, "SUCCESS", fmt.Sprintf("修改执行成功 [数据库: %s]", dbName), fmt.Sprintf("影响 %d 行", result.RowsAffected))
}

// RepairAllDatabases 修复所有数据库
func RepairAllDatabases(currentDir string) {
	if currentDir == "" {
		currentDir = utils.GetCurrentDir()
	}

	databases := []struct {
		Path     string
		Name     string
		Password string
	}{
		{
			Path:     currentDir + "/data/local.db",
			Name:     "核心数据库 (local.db)",
			Password: global.GWAF_PWD_COREDB,
		},
		{
			Path:     currentDir + "/data/local_log.db",
			Name:     "日志数据库 (local_log.db)",
			Password: global.GWAF_PWD_LOGDB,
		},
		{
			Path:     currentDir + "/data/local_stats.db",
			Name:     "统计数据库 (local_stats.db)",
			Password: global.GWAF_PWD_STATDB,
		},
	}

	fmt.Println("\n================================================")
	fmt.Println("         SamWaf 数据库修复工具")
	fmt.Println("================================================")
	fmt.Println("\n将检查并修复以下数据库：")
	for i, db := range databases {
		fmt.Printf("%d. %s\n", i+1, db.Name)
		fmt.Printf("   路径: %s\n", db.Path)
	}
	fmt.Println("\n⚠️  警告：修复前会自动备份数据库")
	fmt.Print("\n是否继续？请输入数据库编号 (1-3)，或输入 'all' 修复全部，输入 'q' 退出: ")

	var input string
	fmt.Scanln(&input)

	if input == "q" || input == "Q" {
		fmt.Println("已取消修复操作")
		return
	}

	var selectedDBs []int
	if input == "all" || input == "ALL" {
		selectedDBs = []int{0, 1, 2}
	} else {
		// 解析用户输入的数字
		var dbIndex int
		_, err := fmt.Sscanf(input, "%d", &dbIndex)
		if err != nil || dbIndex < 1 || dbIndex > 3 {
			fmt.Println("✗ 无效的输入")
			return
		}
		selectedDBs = []int{dbIndex - 1}
	}

	// 执行修复
	successCount := 0
	errorCount := 0

	for _, idx := range selectedDBs {
		db := databases[idx]
		fmt.Printf("\n正在修复: %s\n", db.Name)

		// 检查文件是否存在
		if _, err := os.Stat(db.Path); os.IsNotExist(err) {
			fmt.Printf("✗ 数据库文件不存在，跳过: %s\n", db.Path)
			continue
		}

		err := RepairDatabase(db.Path, db.Password)
		if err != nil {
			fmt.Printf("✗ 修复失败: %v\n", err)
			errorCount++
		} else {
			fmt.Printf("✓ 修复成功\n")
			successCount++
		}
	}

	fmt.Println("\n================================================")
	fmt.Printf("修复完成! 成功: %d, 失败: %d\n", successCount, errorCount)
	fmt.Println("================================================")

	if errorCount > 0 {
		fmt.Println("\n⚠️  部分数据库修复失败，请检查日志")
	}
}
