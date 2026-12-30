package wafdb

import (
	"SamWaf/common/zlog"
	"SamWaf/innerbean"
	"SamWaf/model"
	"fmt"
	"time"

	"github.com/go-gormigrate/gormigrate/v2"
	"gorm.io/gorm"
)

// RunLogDBMigrations 执行日志数据库迁移（完全兼容老用户）
func RunLogDBMigrations(db *gorm.DB) error {
	zlog.Info("开始执行log数据库迁移检查...")

	// 检测表和索引的存在情况
	tablesExist := checkLogTablesExist(db)
	indexesExist := checkLogIndexesExist(db)

	zlog.Info("数据库状态检测",
		"表是否存在", tablesExist,
		"索引是否完整", indexesExist)

	m := gormigrate.New(db, gormigrate.DefaultOptions, []*gormigrate.Migration{
		// 迁移1: 创建表（如果不存在）
		{
			ID: "202511140001_initial_log_tables",
			Migrate: func(tx *gorm.DB) error {
				if tablesExist {
					zlog.Info("迁移 202511140001: 表已存在，执行结构同步")
					// 表已存在，只做结构同步（安全操作，不会删除字段/数据）
					if err := tx.AutoMigrate(
						&innerbean.WebLog{},
						&model.AccountLog{},
						&model.WafSysLog{},
						&model.OneKeyMod{},
					); err != nil {
						return fmt.Errorf("同步表结构失败: %w", err)
					}
					zlog.Info("表结构同步成功（数据完整保留）")
				} else {
					zlog.Info("迁移 202511140001: 创建新表")
					// 表不存在，创建所有表
					if err := tx.AutoMigrate(
						&innerbean.WebLog{},
						&model.AccountLog{},
						&model.WafSysLog{},
						&model.OneKeyMod{},
					); err != nil {
						return fmt.Errorf("创建log表失败: %w", err)
					}
					zlog.Info("log表创建成功")
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				if tablesExist {
					// 如果是老数据库，不执行删除操作（保护数据）
					zlog.Info("回滚 202511140001: 检测到已存在数据，跳过表删除（保护用户数据）")
					return nil
				}
				// 新数据库可以安全删除
				zlog.Info("回滚 202511140001: 删除表")
				return tx.Migrator().DropTable(
					&innerbean.WebLog{},
					&model.AccountLog{},
					&model.WafSysLog{},
					&model.OneKeyMod{},
				)
			},
		},
		// 迁移2: 创建索引（幂等操作）
		{
			ID: "202511140002_create_log_indexes",
			Migrate: func(tx *gorm.DB) error {
				if indexesExist {
					zlog.Info("迁移 202511140002: 索引已完整，跳过创建")
					return nil
				}
				zlog.Info("迁移 202511140002: 开始创建索引")
				return createLogIndexes(tx)
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202511140002: 删除索引")
				return dropLogIndexes(tx)
			},
		},
		// 迁移3: 创建通知日志表
		{
			ID: "202511240001_add_notify_log_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202511240001: 创建通知日志表")
				// 创建通知日志表
				if err := tx.AutoMigrate(
					&model.NotifyLog{},
				); err != nil {
					return fmt.Errorf("创建通知日志表失败: %w", err)
				}
				zlog.Info("通知日志表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202511240001: 删除通知日志表")
				return tx.Migrator().DropTable(
					&model.NotifyLog{},
				)
			},
		},
		// 迁移4: 为 notify_log 表添加 recipients 字段（记录邮件收件人）
		{
			ID: "202601300002_add_notify_log_recipients",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202601300002: 为 notify_log 表添加 recipients 字段")

				// 检查字段是否已存在
				if tx.Migrator().HasColumn(&model.NotifyLog{}, "recipients") {
					zlog.Info("recipients 字段已存在，跳过添加")
					return nil
				}

				// 添加字段
				if err := tx.Migrator().AddColumn(&model.NotifyLog{}, "recipients"); err != nil {
					return fmt.Errorf("添加 recipients 字段失败: %w", err)
				}

				zlog.Info("recipients 字段添加成功（用于记录邮件通知的实际收件人）")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202601300002: 删除 notify_log 表的 recipients 字段")
				if tx.Migrator().HasColumn(&model.NotifyLog{}, "recipients") {
					return tx.Migrator().DropColumn(&model.NotifyLog{}, "recipients")
				}
				return nil
			},
		},
		// 迁移5: 创建开放平台调用日志表
		{
			ID: "202603060001_add_oplatform_log_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202603060001: 创建开放平台调用日志表")

				if tx.Migrator().HasTable(&model.OPlatformLog{}) {
					zlog.Info("o_platform_logs 表已存在，执行结构同步")
					if err := tx.AutoMigrate(&model.OPlatformLog{}); err != nil {
						return fmt.Errorf("同步 o_platform_logs 表结构失败: %w", err)
					}
					return nil
				}

				if err := tx.AutoMigrate(&model.OPlatformLog{}); err != nil {
					return fmt.Errorf("创建 o_platform_logs 表失败: %w", err)
				}

				zlog.Info("o_platform_logs 表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202603060001: 删除开放平台调用日志表")
				return tx.Migrator().DropTable(&model.OPlatformLog{})
			},
		},
		// 迁移5: 为 web_logs 表添加 res_content_length 字段（响应内容大小）
		{
			ID: "202603100001_add_web_logs_res_content_length",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202603100001: 为 web_logs 表添加 res_content_length 字段")

				if tx.Migrator().HasColumn(&innerbean.WebLog{}, "res_content_length") {
					zlog.Info("res_content_length 字段已存在，跳过添加")
					return nil
				}

				if err := tx.Migrator().AddColumn(&innerbean.WebLog{}, "RES_CONTENT_LENGTH"); err != nil {
					return fmt.Errorf("添加 res_content_length 字段失败: %w", err)
				}

				zlog.Info("res_content_length 字段添加成功（用于记录响应内容大小，支持流量统计）")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202603100001: 删除 web_logs 表的 res_content_length 字段")
				if tx.Migrator().HasColumn(&innerbean.WebLog{}, "res_content_length") {
					return tx.Migrator().DropColumn(&innerbean.WebLog{}, "RES_CONTENT_LENGTH")
				}
				return nil
			},
		},
		// 迁移6: 为 web_logs 表添加 ai_score 字段（AI智能检测得分，支持集中查看观察/拦截）
		{
			ID: "202606120001_add_web_logs_ai_score",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202606120001: 为 web_logs 表添加 ai_score 字段")

				if tx.Migrator().HasColumn(&innerbean.WebLog{}, "ai_score") {
					zlog.Info("ai_score 字段已存在，跳过添加")
					return nil
				}

				if err := tx.Migrator().AddColumn(&innerbean.WebLog{}, "AI_SCORE"); err != nil {
					return fmt.Errorf("添加 ai_score 字段失败: %w", err)
				}

				zlog.Info("ai_score 字段添加成功（用于记录AI检测得分，支持观察/拦截集中查看）")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202606120001: 删除 web_logs 表的 ai_score 字段")
				if tx.Migrator().HasColumn(&innerbean.WebLog{}, "ai_score") {
					return tx.Migrator().DropColumn(&innerbean.WebLog{}, "AI_SCORE")
				}
				return nil
			},
		},
		// 迁移7: 为 web_logs 表的 ai_score 建索引（AI看板按 ai_score>0 过滤，命中是极小子集，
		// 走索引可避免全表扫描；复合 day 兼顾按天范围过滤与趋势排序）
		{
			ID: "202606120002_add_web_logs_ai_score_index",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202606120002: 为 web_logs.ai_score 创建索引")
				return safeCreateIndex(tx, "web_logs", "idx_web_logs_ai_score_day",
					"CREATE INDEX IF NOT EXISTS idx_web_logs_ai_score_day ON web_logs (ai_score, day)")
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202606120002: 删除 web_logs.ai_score 索引")
				return safeDropIndex(tx, "web_logs", "idx_web_logs_ai_score_day")
			},
		},
		// 迁移: 创建统一访问认证审计日志表
		// 放 log 库而不是 core 库：它与 account_logs 同属审计流水，生命周期一致（按天清理）。
		// 而 wafdb/log_shard.go 的日志分库只搬 web_logs 一张表，本表不会因分库变得不可见。
		{
			ID: "202608040002_add_access_audit_log",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608040002: 创建统一安全审计日志表")
				// 注：该表已在 202608210001 升级重命名为 security_audit_log，模型 TableName 也随之更新，
				// 故此处 AutoMigrate 直接建成最终表名；索引统一由 202608210001 负责创建，这里不再单独建，
				// 避免引用旧表名产生无意义告警。存量库此迁移早已应用、不会重跑，行为不受影响。
				if err := tx.AutoMigrate(&model.SecurityAuditLog{}); err != nil {
					return fmt.Errorf("创建安全审计日志表失败: %w", err)
				}
				zlog.Info("安全审计日志表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608040002: 删除统一访问认证审计日志表")
				return tx.Migrator().DropTable(&model.SecurityAuditLog{})
			},
		},
		// 迁移: notify_log 增加可调试字段（issue #822）
		// 老表只记"发出去的"，用户问"为什么没收到通知"时完全查不到；
		// 补上订阅ID/抑制原因/抑制条数/模板来源后，管理端就能直接回答这个问题。
		{
			ID: "202608050002_add_notify_log_debug_columns",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608050002: 为 notify_log 表添加可调试字段")
				cols := []struct{ column, field string }{
					{"subscription_id", "SubscriptionId"},
					{"suppress_reason", "SuppressReason"},
					{"suppress_count", "SuppressCount"},
					{"template_used", "TemplateUsed"},
				}
				for _, c := range cols {
					if tx.Migrator().HasColumn(&model.NotifyLog{}, c.column) {
						zlog.Info("字段已存在，跳过", "column", c.column)
						continue
					}
					if err := tx.Migrator().AddColumn(&model.NotifyLog{}, c.field); err != nil {
						return fmt.Errorf("添加 notify_log.%s 字段失败: %w", c.column, err)
					}
				}
				zlog.Info("notify_log 可调试字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608050002: 删除 notify_log 可调试字段")
				for _, field := range []string{"SubscriptionId", "SuppressReason", "SuppressCount", "TemplateUsed"} {
					if tx.Migrator().HasColumn(&model.NotifyLog{}, field) {
						if err := tx.Migrator().DropColumn(&model.NotifyLog{}, field); err != nil {
							zlog.Warn("删除字段失败", "field", field, "error", err.Error())
						}
					}
				}
				return nil
			},
		},
		// 迁移: 创建管理端登录历史表（登录提醒 + 登录历史查询）
		{
			ID: "202608060001_add_login_history_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608060001: 创建登录历史表")
				if err := tx.AutoMigrate(
					&model.LoginHistory{},
				); err != nil {
					return fmt.Errorf("创建登录历史表失败: %w", err)
				}
				zlog.Info("登录历史表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608060001: 删除登录历史表")
				return tx.Migrator().DropTable(
					&model.LoginHistory{},
				)
			},
		},
		// 迁移: 创建主机远程登录(SSH/RDP)失败事件表
		// 放 log 库是因为它随攻击量线性增长，属于可按保留策略清理的观测数据。
		{
			ID: "202608070001_add_host_login_event_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608070001: 创建主机登录失败事件表")
				if err := tx.AutoMigrate(&model.HostLoginEvent{}); err != nil {
					return fmt.Errorf("创建主机登录失败事件表失败: %w", err)
				}
				// (ip, event_time)：单IP攻击历史下钻
				if err := safeCreateIndex(tx, "host_login_event", "idx_hle_ip_time",
					"CREATE INDEX IF NOT EXISTS idx_hle_ip_time ON host_login_event(ip, event_time)"); err != nil {
					zlog.Warn("创建索引 idx_hle_ip_time 失败", "error", err.Error())
				}
				// (source, event_time)：按来源分页 + 时间范围
				if err := safeCreateIndex(tx, "host_login_event", "idx_hle_src_time",
					"CREATE INDEX IF NOT EXISTS idx_hle_src_time ON host_login_event(source, event_time)"); err != nil {
					zlog.Warn("创建索引 idx_hle_src_time 失败", "error", err.Error())
				}
				// (event_time)：全局时间范围与保留期清理
				if err := safeCreateIndex(tx, "host_login_event", "idx_hle_event_time",
					"CREATE INDEX IF NOT EXISTS idx_hle_event_time ON host_login_event(event_time)"); err != nil {
					zlog.Warn("创建索引 idx_hle_event_time 失败", "error", err.Error())
				}
				zlog.Info("主机登录失败事件表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608070001: 删除主机登录失败事件表")
				return tx.Migrator().DropTable(&model.HostLoginEvent{})
			},
		},
		// 迁移: 创建威胁情报排除名单审计表
		// 排除是主动降低防护的操作，删除排除条目后原记录就没了，
		// 所以"曾经排除过什么、谁排的"必须另留一份只增不改的流水。
		{
			ID: "202608110002_add_threat_ip_exclude_audit_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608110002: 创建威胁情报排除名单审计表")
				if err := tx.AutoMigrate(&model.ThreatIPExcludeAudit{}); err != nil {
					return fmt.Errorf("创建威胁情报排除审计表失败: %w", err)
				}
				// (create_time)：按时间倒序分页 + 保留期清理
				if err := safeCreateIndex(tx, "threat_ip_exclude_audit", "idx_tiea_create_time",
					"CREATE INDEX IF NOT EXISTS idx_tiea_create_time ON threat_ip_exclude_audit(create_time)"); err != nil {
					zlog.Warn("创建索引 idx_tiea_create_time 失败", "error", err.Error())
				}
				zlog.Info("威胁情报排除名单审计表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608110002: 删除威胁情报排除名单审计表")
				return tx.Migrator().DropTable(&model.ThreatIPExcludeAudit{})
			},
		},
		// 把 access_audit_log 升级为「统一安全审计流水」security_audit_log：
		// 重命名表 + 加 Category 列（区分 access/config...），将来所有安全日志都进这张表。
		// 幂等且三驱动通用：ALTER TABLE ... RENAME TO 在 sqlite/mysql/postgres 都成立（用 GORM Migrator）。
		{
			ID: "202608210001_rename_access_audit_to_security_audit",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608210001: access_audit_log → security_audit_log 并加 category 列")
				hasOld := tx.Migrator().HasTable("access_audit_log")
				hasNew := tx.Migrator().HasTable("security_audit_log")
				// 升级场景：老表在、新表不在 → 重命名（索引随表一起迁移）
				if hasOld && !hasNew {
					if err := tx.Migrator().RenameTable("access_audit_log", "security_audit_log"); err != nil {
						return fmt.Errorf("重命名 access_audit_log→security_audit_log 失败: %w", err)
					}
					zlog.Info("已重命名 access_audit_log → security_audit_log")
				}
				// 新装或重命名后：对齐结构（补 category 列及其索引）
				if err := tx.AutoMigrate(&model.SecurityAuditLog{}); err != nil {
					return fmt.Errorf("对齐 security_audit_log 结构失败: %w", err)
				}
				// 存量库重命名后，老索引名 idx_access_audit_* 会随表迁移过来；best-effort 删掉，避免与下面的新名索引重复
				for _, oldIdx := range []string{"idx_access_audit_day_event", "idx_access_audit_account", "idx_access_audit_ip"} {
					if tx.Migrator().HasIndex(&model.SecurityAuditLog{}, oldIdx) {
						_ = tx.Migrator().DropIndex(&model.SecurityAuditLog{}, oldIdx)
					}
				}
				// 索引统一到新表名（IF NOT EXISTS，幂等；新装时补上老迁移里因表名变化没建成的那几条）
				for _, ix := range []struct{ name, ddl string }{
					{"idx_security_audit_day_event", "CREATE INDEX IF NOT EXISTS idx_security_audit_day_event ON security_audit_log (day, event)"},
					{"idx_security_audit_account", "CREATE INDEX IF NOT EXISTS idx_security_audit_account ON security_audit_log (account_name)"},
					{"idx_security_audit_ip", "CREATE INDEX IF NOT EXISTS idx_security_audit_ip ON security_audit_log (client_ip)"},
					{"idx_security_audit_category", "CREATE INDEX IF NOT EXISTS idx_security_audit_category ON security_audit_log (category)"},
				} {
					if err := safeCreateIndex(tx, "security_audit_log", ix.name, ix.ddl); err != nil {
						zlog.Warn("创建索引失败", "index", ix.name, "error", err.Error())
					}
				}
				// 存量行回填 category=access（历史事件全是访问认证类）
				if err := tx.Model(&model.SecurityAuditLog{}).
					Where("category IS NULL OR category = ?", "").
					Update("category", model.AuditCategoryAccess).Error; err != nil {
					zlog.Warn("回填 security_audit_log.category 失败", "error", err.Error())
				}
				zlog.Info("security_audit_log 升级完成")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608210001: security_audit_log → access_audit_log")
				if tx.Migrator().HasTable("security_audit_log") && !tx.Migrator().HasTable("access_audit_log") {
					return tx.Migrator().RenameTable("security_audit_log", "access_audit_log")
				}
				return nil
			},
		},
		// web_logs 增加 truncated 标记：报文列超过单列上限被截断时置 1，
		// 让详情页知道看到的报文不完整，也让 AI 导出能跳过残缺样本。
		{
			ID: "202609170001_add_web_logs_truncated",
			Migrate: func(tx *gorm.DB) error {
				if tx.Migrator().HasColumn(&innerbean.WebLog{}, "Truncated") {
					return nil
				}
				zlog.Info("迁移 202609170001: web_logs 增加 truncated 列")
				return tx.Migrator().AddColumn(&innerbean.WebLog{}, "Truncated")
			},
			Rollback: func(tx *gorm.DB) error {
				return tx.Migrator().DropColumn(&innerbean.WebLog{}, "Truncated")
			},
		},
		// 按 IP / 规则 / 日期查询的索引。原有索引首列全是 unix_add_time，
		// 「某 IP 全时段」「某规则全时段」只能扫整段时间索引再逐行过滤。
		// 大表上本次建索引耗时可能到分钟级，启动日志里有每条的耗时。
		{
			ID: "202609170002_add_web_logs_query_indexes",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202609170002: web_logs 增加 IP/规则/日期 查询索引")
				// rule 是 text 列：MySQL 对 text 建索引必须给前缀长度，sqlite/pg 不需要
				ruleCol := "rule"
				if tx.Dialector.Name() == "mysql" {
					ruleCol = "rule(191)"
				}
				for _, ix := range []struct{ name, ddl string }{
					{"idx_web_ip_time", "CREATE INDEX IF NOT EXISTS idx_web_ip_time ON web_logs (tenant_id, user_code, src_ip, unix_add_time desc)"},
					{"idx_web_rule_time", "CREATE INDEX IF NOT EXISTS idx_web_rule_time ON web_logs (tenant_id, user_code, " + ruleCol + ", unix_add_time desc)"},
					{"idx_web_day_isbot", "CREATE INDEX IF NOT EXISTS idx_web_day_isbot ON web_logs (day, is_bot)"},
				} {
					start := time.Now()
					if err := safeCreateIndex(tx, "web_logs", ix.name, ix.ddl); err != nil {
						// 建索引失败不阻断启动：查询只是慢，不是不能用
						zlog.Warn("创建索引失败", "index", ix.name, "error", err.Error())
						continue
					}
					zlog.Info("索引创建完成", "index", ix.name, "耗时", time.Since(start).String())
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				for _, name := range []string{"idx_web_ip_time", "idx_web_rule_time", "idx_web_day_isbot"} {
					if err := safeDropIndex(tx, "web_logs", name); err != nil {
						zlog.Warn("删除索引失败", "index", name, "error", err.Error())
					}
				}
				return nil
			},
		},
		// 报文垂直拆表：新写入的报文进 event_payload，web_logs 只留窄列。
		// 建表不搬历史——存量行的报文仍在 web_logs 自己的列里，读侧按 req_uuid 找不到报文行时回落读原列，
		// 所以升级当下任何一条老日志的详情都照旧能看。
		{
			ID: "202609170003_add_event_payload_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202609170003: 创建报文表 event_payload")
				if err := tx.AutoMigrate(&model.EventPayload{}); err != nil {
					return fmt.Errorf("创建 event_payload 表失败: %w", err)
				}
				zlog.Info("event_payload 表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202609170003: 删除 event_payload 表")
				return tx.Migrator().DropTable(&model.EventPayload{})
			},
		},
		// 分层写入的两张新表：access_log 装所有记录的窄行（安全事件双写一份进去），
		// security_event 只装事件、保留期更长。报文仍在 event_payload，按 req_uuid 一对一。
		// 三个分析键（actor_key/ua_hash/path_norm，事件表再加 payload_hash）随建表就位——
		// 事后补列等于没有历史数据。
		{
			ID: "202609180001_add_tiered_log_tables",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202609180001: 创建分层日志表 access_log / security_event")
				if err := tx.AutoMigrate(&model.AccessLog{}, &model.SecurityEvent{}); err != nil {
					return fmt.Errorf("创建分层日志表失败: %w", err)
				}
				// rule 是 text 列：MySQL 对 text 建索引必须给前缀长度，sqlite/pg 不需要
				ruleCol := "rule"
				if tx.Dialector.Name() == "mysql" {
					ruleCol = "rule(191)"
				}
				for _, ix := range []struct{ name, table, ddl string }{
					// 访问日志页默认排序（时间倒序 + 租户）与按 IP 查
					{"idx_al_time", "access_log", "CREATE INDEX IF NOT EXISTS idx_al_time ON access_log (tenant_id, user_code, unix_add_time desc)"},
					{"idx_al_ip_time", "access_log", "CREATE INDEX IF NOT EXISTS idx_al_ip_time ON access_log (tenant_id, user_code, src_ip, unix_add_time desc)"},
					// bot 分析按 day+is_bot 扫
					{"idx_al_day_isbot", "access_log", "CREATE INDEX IF NOT EXISTS idx_al_day_isbot ON access_log (day, is_bot)"},
					// 风险详情按 IP / 规则回查事件；事件视图默认按时间翻页
					{"idx_se_time", "security_event", "CREATE INDEX IF NOT EXISTS idx_se_time ON security_event (tenant_id, user_code, unix_add_time desc)"},
					{"idx_se_ip_time", "security_event", "CREATE INDEX IF NOT EXISTS idx_se_ip_time ON security_event (tenant_id, user_code, src_ip, unix_add_time desc)"},
					{"idx_se_rule_time", "security_event", "CREATE INDEX IF NOT EXISTS idx_se_rule_time ON security_event (tenant_id, user_code, " + ruleCol + ", unix_add_time desc)"},
					// 保留期清理按 create_time 删
					{"idx_al_create_time", "access_log", "CREATE INDEX IF NOT EXISTS idx_al_create_time ON access_log (create_time)"},
					{"idx_se_create_time", "security_event", "CREATE INDEX IF NOT EXISTS idx_se_create_time ON security_event (create_time)"},
					// 行为视角按访客键汇总（索引名全库唯一，两张表各建各的）
					{"idx_al_actor", "access_log", "CREATE INDEX IF NOT EXISTS idx_al_actor ON access_log (tenant_id, user_code, actor_key, day)"},
					{"idx_se_actor", "security_event", "CREATE INDEX IF NOT EXISTS idx_se_actor ON security_event (tenant_id, user_code, actor_key, day)"},
				} {
					start := time.Now()
					if err := safeCreateIndex(tx, ix.table, ix.name, ix.ddl); err != nil {
						zlog.Warn("创建索引失败", "index", ix.name, "error", err.Error())
						continue
					}
					zlog.Info("索引创建完成", "index", ix.name, "耗时", time.Since(start).String())
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202609180001: 删除分层日志表")
				return tx.Migrator().DropTable(&model.AccessLog{}, &model.SecurityEvent{})
			},
		},
		{
			ID:      "202611190001_add_security_audit_object_detail",
			Migrate: addSecurityAuditObjectFields,
			// 保留审计明细；旧版本仍可读取原有列。
			Rollback: func(tx *gorm.DB) error { return nil },
		},
		{
			ID: "202611280001_add_access_log_host_time_index",
			Migrate: func(tx *gorm.DB) error {
				if !tx.Migrator().HasTable(model.AccessLogTableName) {
					return nil
				}
				start := time.Now()
				if err := safeCreateIndex(tx, model.AccessLogTableName, "idx_al_host_time",
					"CREATE INDEX IF NOT EXISTS idx_al_host_time ON access_log (tenant_id, user_code, host_code, unix_add_time desc)"); err != nil {
					zlog.Warn("创建索引失败", "index", "idx_al_host_time", "error", err.Error())
					return nil
				}
				zlog.Info("索引创建完成", "index", "idx_al_host_time", "耗时", time.Since(start).String())
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				return safeDropIndex(tx, model.AccessLogTableName, "idx_al_host_time")
			},
		},
		// 迁移: 为 web_logs 添加 i18n 稳定码列（COUNTRY_CODE/ACTION_CODE/RULE_CODE）
		{
			ID: "202612300001_add_web_logs_i18n_codes",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202612300001: 为 web_logs 添加国家/动作/规则代码列")
				return addWebLogI18nColumns(tx)
			},
			Rollback: func(tx *gorm.DB) error {
				m := tx.Migrator()
				for _, field := range []string{"RULE_CODE", "ACTION_CODE", "COUNTRY_CODE"} {
					if m.HasTable("web_logs") && m.HasColumn(&innerbean.WebLog{}, field) {
						if err := m.DropColumn(&innerbean.WebLog{}, field); err != nil {
							zlog.Warn("删除 web_logs 列失败", "field", field, "error", err.Error())
						}
					}
				}
				return nil
			},
		},
		// 迁移: 为 security_event 与 web_logs 添加 match_detail 列（检测归因摘要 JSON，不进 access_log）
		{
			ID: "202612140001_add_match_detail_columns",
			Migrate: func(tx *gorm.DB) error {
				m := tx.Migrator()
				if m.HasTable(model.SecurityEventTableName) && !m.HasColumn(&model.SecurityEvent{}, "match_detail") {
					if err := m.AddColumn(&model.SecurityEvent{}, "MatchDetail"); err != nil {
						return fmt.Errorf("添加 security_event.match_detail 失败: %w", err)
					}
				}
				if m.HasTable("web_logs") && !m.HasColumn(&innerbean.WebLog{}, "match_detail") {
					if err := m.AddColumn(&innerbean.WebLog{}, "MatchDetail"); err != nil {
						return fmt.Errorf("添加 web_logs.match_detail 失败: %w", err)
					}
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error { return nil },
		},
	})

	// 执行迁移
	if err := m.Migrate(); err != nil {
		errMsg := fmt.Sprintf("log数据库迁移失败: %v", err)
		zlog.Error("迁移执行错误", "error", err.Error())
		return fmt.Errorf("%s", errMsg)
	}

	zlog.Info("log数据库迁移成功完成")
	return nil
}

// addWebLogI18nColumns 幂等补列；老分片只读、不迁移，读侧靠 webLogSelect 取交集列兜底。
func addWebLogI18nColumns(tx *gorm.DB) error {
	m := tx.Migrator()
	if !m.HasTable("web_logs") {
		return nil
	}
	for _, field := range []string{"COUNTRY_CODE", "ACTION_CODE", "RULE_CODE"} {
		if m.HasColumn(&innerbean.WebLog{}, field) {
			continue
		}
		if err := m.AddColumn(&innerbean.WebLog{}, field); err != nil {
			return fmt.Errorf("添加 web_logs.%s 失败: %w", field, err)
		}
	}
	return nil
}

func addSecurityAuditObjectFields(tx *gorm.DB) error {
	audit := &model.SecurityAuditLog{}
	m := tx.Migrator()
	for _, field := range []string{"ObjectType", "ObjectID", "Detail"} {
		if !m.HasColumn(audit, field) {
			if err := m.AddColumn(audit, field); err != nil {
				return fmt.Errorf("添加 security_audit_log.%s 失败: %w", field, err)
			}
		}
	}
	const index = "idx_security_audit_object"
	if !m.HasIndex(audit, index) {
		if err := m.CreateIndex(audit, index); err != nil {
			return fmt.Errorf("创建 %s 失败: %w", index, err)
		}
	}
	return nil
}

// checkLogTablesExist 检查所有log表是否存在
func checkLogTablesExist(db *gorm.DB) bool {
	tables := []interface{}{
		&innerbean.WebLog{},
		&model.AccountLog{},
		&model.WafSysLog{},
		&model.OneKeyMod{},
	}

	for _, table := range tables {
		if !db.Migrator().HasTable(table) {
			return false
		}
	}
	return true
}

// checkLogIndexesExist 检查所有log索引是否存在
func checkLogIndexesExist(db *gorm.DB) bool {
	// 需要检查的索引列表（表名, 索引名）
	indexes := []struct {
		TableName string
		IndexName string
	}{
		{"web_logs", "idx_web_logs_task_flag_time"},
		{"web_logs", "idx_web_time_tenant_user_code"},
		{"web_logs", "idx_req_uuid_web_logs"},
		{"web_logs", "idx_tenant_usercode_web_logs"},
		{"web_logs", "idx_web_time_desc_tenant_user_code"},
		{"web_logs", "idx_web_time_desc_tenant_user_code_ip"},
		{"web_logs", "idx_web_guest_id_entification"},
	}

	for _, idx := range indexes {
		if !checkIndexExists(db, idx.TableName, idx.IndexName) {
			zlog.Info("索引不存在", "table", idx.TableName, "index", idx.IndexName)
			return false
		}
	}
	return true
}

// createLogIndexes 创建所有log索引（幂等操作）
func createLogIndexes(tx *gorm.DB) error {
	zlog.Info("开始创建log索引（可能需要几分钟）...")
	startTime := time.Now()

	indexes := []struct {
		Name string
		SQL  string
	}{
		{
			Name: "idx_web_logs_task_flag_time",
			SQL:  "CREATE INDEX IF NOT EXISTS idx_web_logs_task_flag_time ON web_logs (task_flag, unix_add_time)",
		},
		{
			Name: "idx_web_time_tenant_user_code",
			SQL:  "CREATE INDEX IF NOT EXISTS idx_web_time_tenant_user_code ON web_logs (unix_add_time, tenant_id, user_code)",
		},
		{
			Name: "idx_req_uuid_web_logs",
			SQL:  "CREATE INDEX IF NOT EXISTS idx_req_uuid_web_logs ON web_logs (REQ_UUID, tenant_id, user_code)",
		},
		{
			Name: "idx_tenant_usercode_web_logs",
			SQL:  "CREATE INDEX IF NOT EXISTS idx_tenant_usercode_web_logs ON web_logs (tenant_id, user_code)",
		},
		{
			Name: "idx_web_time_desc_tenant_user_code",
			SQL:  "CREATE INDEX IF NOT EXISTS idx_web_time_desc_tenant_user_code ON web_logs (unix_add_time desc, tenant_id, user_code)",
		},
		{
			Name: "idx_web_time_desc_tenant_user_code_ip",
			SQL:  "CREATE INDEX IF NOT EXISTS idx_web_time_desc_tenant_user_code_ip ON web_logs (unix_add_time desc, tenant_id, user_code, src_ip)",
		},
		{
			Name: "idx_web_guest_id_entification",
			SQL:  "CREATE INDEX IF NOT EXISTS idx_web_guest_id_entification ON web_logs (guest_id_entification, day, is_bot, host_code)",
		},
	}

	for _, idx := range indexes {
		zlog.Info("开始创建索引", "index", idx.Name, "sql", idx.SQL)
		indexStartTime := time.Now()

		if err := safeCreateIndex(tx, "web_logs", idx.Name, idx.SQL); err != nil {
			errMsg := fmt.Sprintf("创建索引失败 %s: %v (错误类型: %T)", idx.Name, err, err)
			zlog.Error("索引创建失败详情", "index", idx.Name, "error", err.Error(), "sql", idx.SQL)
			return fmt.Errorf("%s", errMsg)
		}

		indexDuration := time.Since(indexStartTime)
		zlog.Info("索引创建成功", "index", idx.Name, "耗时", indexDuration.String())
	}

	duration := time.Since(startTime)
	zlog.Info("所有log索引创建完成", "耗时", duration.String())
	return nil
}

// dropLogIndexes 删除所有log索引
func dropLogIndexes(tx *gorm.DB) error {
	zlog.Info("开始删除log索引")

	indexes := []string{
		"idx_web_logs_task_flag_time",
		"idx_web_time_tenant_user_code",
		"idx_req_uuid_web_logs",
		"idx_tenant_usercode_web_logs",
		"idx_web_time_desc_tenant_user_code",
		"idx_web_time_desc_tenant_user_code_ip",
		"idx_web_guest_id_entification",
	}

	for _, indexName := range indexes {
		if err := safeDropIndex(tx, "web_logs", indexName); err != nil {
			zlog.Warn("删除索引失败（可能不存在）", "index", indexName, "error", err)
		} else {
			zlog.Info("索引删除成功", "index", indexName)
		}
	}

	zlog.Info("所有log索引删除完成")
	return nil
}

// RollbackLogDBMigration 回滚到指定版本
func RollbackLogDBMigration(db *gorm.DB, migrationID string) error {
	zlog.Info("准备回滚log迁移", "target_version", migrationID)

	m := gormigrate.New(db, gormigrate.DefaultOptions, []*gormigrate.Migration{})
	if err := m.RollbackTo(migrationID); err != nil {
		return fmt.Errorf("回滚失败: %w", err)
	}

	zlog.Info("回滚成功完成", "version", migrationID)
	return nil
}
