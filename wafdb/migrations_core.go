package wafdb

import (
	"SamWaf/common/uuid"
	"SamWaf/common/zlog"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"fmt"
	"strings"
	"time"

	"github.com/go-gormigrate/gormigrate/v2"
	"gorm.io/gorm"
)

// RunCoreDBMigrations 执行主数据库迁移（完全兼容老用户）
func RunCoreDBMigrations(db *gorm.DB) error {
	zlog.Info("开始执行core数据库迁移检查...")

	// 检测表和索引的存在情况
	tablesExist := checkCoreTablesExist(db)
	indexesExist := checkCoreIndexesExist(db)

	zlog.Info("数据库状态检测",
		"表是否存在", tablesExist,
		"索引是否完整", indexesExist)

	m := gormigrate.New(db, gormigrate.DefaultOptions, []*gormigrate.Migration{
		// 迁移1: 创建表（如果不存在）
		{
			ID: "202511140001_initial_core_tables",
			Migrate: func(tx *gorm.DB) error {
				if tablesExist {
					zlog.Info("迁移 202511140001: 表已存在，执行结构同步")
					// 表已存在，只做结构同步（安全操作，不会删除字段/数据）
					if err := tx.AutoMigrate(
						&model.Hosts{},
						&model.Rules{},
						&model.LDPUrl{},
						&model.IPAllowList{},
						&model.URLAllowList{},
						&model.IPBlockList{},
						&model.URLBlockList{},
						&model.AntiCC{},
						&model.TokenInfo{},
						&model.Account{},
						&model.SystemConfig{},
						&model.DelayMsg{},
						&model.ShareDb{},
						&model.Sensitive{},
						&model.LoadBalance{},
						&model.SslConfig{},
						&model.IPTag{},
						&model.BatchTask{},
						&model.SslOrder{},
						&model.SslExpire{},
						&model.HttpAuthBase{},
						&model.Task{},
						&model.BlockingPage{},
						&model.Otp{},
						&model.PrivateInfo{},
						&model.PrivateGroup{},
						&model.CacheRule{},
						&model.Tunnel{},
						&model.CaServerInfo{},
						&model.UIPreference{},
					); err != nil {
						return fmt.Errorf("同步表结构失败: %w", err)
					}
					zlog.Info("表结构同步成功（数据完整保留）")
				} else {
					zlog.Info("迁移 202511140001: 创建新表")
					// 表不存在，创建所有表
					if err := tx.AutoMigrate(
						&model.Hosts{},
						&model.Rules{},
						&model.LDPUrl{},
						&model.IPAllowList{},
						&model.URLAllowList{},
						&model.IPBlockList{},
						&model.URLBlockList{},
						&model.AntiCC{},
						&model.TokenInfo{},
						&model.Account{},
						&model.SystemConfig{},
						&model.DelayMsg{},
						&model.ShareDb{},
						&model.Sensitive{},
						&model.LoadBalance{},
						&model.SslConfig{},
						&model.IPTag{},
						&model.BatchTask{},
						&model.SslOrder{},
						&model.SslExpire{},
						&model.HttpAuthBase{},
						&model.Task{},
						&model.BlockingPage{},
						&model.Otp{},
						&model.PrivateInfo{},
						&model.PrivateGroup{},
						&model.CacheRule{},
						&model.Tunnel{},
						&model.CaServerInfo{},
						&model.UIPreference{},
					); err != nil {
						return fmt.Errorf("创建core表失败: %w", err)
					}
					zlog.Info("core表创建成功")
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
					&model.Hosts{},
					&model.Rules{},
					&model.LDPUrl{},
					&model.IPAllowList{},
					&model.URLAllowList{},
					&model.IPBlockList{},
					&model.URLBlockList{},
					&model.AntiCC{},
					&model.TokenInfo{},
					&model.Account{},
					&model.SystemConfig{},
					&model.DelayMsg{},
					&model.ShareDb{},
					&model.Sensitive{},
					&model.LoadBalance{},
					&model.SslConfig{},
					&model.IPTag{},
					&model.BatchTask{},
					&model.SslOrder{},
					&model.SslExpire{},
					&model.HttpAuthBase{},
					&model.Task{},
					&model.BlockingPage{},
					&model.Otp{},
					&model.PrivateInfo{},
					&model.PrivateGroup{},
					&model.CacheRule{},
					&model.Tunnel{},
					&model.CaServerInfo{},
				)
			},
		},
		// 迁移1b: 同步 MySQL ip_tags 表结构（补全缺失列 + 修复 longtext → varchar，支持建索引）
		{
			ID: "202511140001b_fix_mysql_varchar",
			Migrate: func(tx *gorm.DB) error {
				if tx.Dialector.Name() != "mysql" {
					return nil
				}
				zlog.Info("迁移 202511140001b: 同步 ip_tags 表结构")
				if err := tx.AutoMigrate(&model.IPTag{}); err != nil {
					return fmt.Errorf("同步 ip_tags 表结构失败: %w", err)
				}
				zlog.Info("迁移 202511140001b: ip_tags 表结构同步完成")
				return nil
			},
			Rollback: func(tx *gorm.DB) error { return nil },
		},
		// 迁移2: 创建索引（幂等操作）
		{
			ID: "202511140002_create_core_indexes",
			Migrate: func(tx *gorm.DB) error {
				if indexesExist {
					zlog.Info("迁移 202511140002: 索引已完整，跳过创建")
					return nil
				}
				zlog.Info("迁移 202511140002: 开始创建索引")
				return createCoreIndexes(tx)
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202511140002: 删除索引")
				return dropCoreIndexes(tx)
			},
		},
		// 迁移3: 创建通知管理相关表
		{
			ID: "202511240001_add_notify_tables",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202511240001: 创建通知管理表")
				// 创建通知渠道和订阅表
				if err := tx.AutoMigrate(
					&model.NotifyChannel{},
					&model.NotifySubscription{},
				); err != nil {
					return fmt.Errorf("创建通知管理表失败: %w", err)
				}
				zlog.Info("通知管理表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202511240001: 删除通知管理表")
				return tx.Migrator().DropTable(
					&model.NotifyChannel{},
					&model.NotifySubscription{},
				)
			},
		},
		// 迁移4: 创建防火墙IP封禁表
		{
			ID: "202511280001_add_firewall_ip_block_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202511280001: 创建防火墙IP封禁表")
				// 创建防火墙IP封禁表
				if err := tx.AutoMigrate(
					&model.FirewallIPBlock{},
				); err != nil {
					return fmt.Errorf("创建防火墙IP封禁表失败: %w", err)
				}

				// 创建索引
				if err := safeCreateIndex(tx, "firewall_ip_block", "idx_firewall_ip_block_ip",
					"CREATE INDEX IF NOT EXISTS idx_firewall_ip_block_ip ON firewall_ip_block(ip)"); err != nil {
					zlog.Warn("创建索引 idx_firewall_ip_block_ip 失败", "error", err.Error())
				}
				if err := safeCreateIndex(tx, "firewall_ip_block", "idx_firewall_ip_block_status",
					"CREATE INDEX IF NOT EXISTS idx_firewall_ip_block_status ON firewall_ip_block(status)"); err != nil {
					zlog.Warn("创建索引 idx_firewall_ip_block_status 失败", "error", err.Error())
				}
				if err := safeCreateIndex(tx, "firewall_ip_block", "idx_firewall_ip_block_expire_time",
					"CREATE INDEX IF NOT EXISTS idx_firewall_ip_block_expire_time ON firewall_ip_block(expire_time)"); err != nil {
					zlog.Warn("创建索引 idx_firewall_ip_block_expire_time 失败", "error", err.Error())
				}

				zlog.Info("防火墙IP封禁表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202511280001: 删除防火墙IP封禁表")
				return tx.Migrator().DropTable(&model.FirewallIPBlock{})
			},
		},
		// 迁移5: 为 tunnel 表添加 allowed_time_ranges 字段
		{
			ID: "202512100001_add_tunnel_allowed_time_ranges",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202512100001: 为 tunnel 表添加 allowed_time_ranges 字段")

				// 检查字段是否已存在
				if tx.Migrator().HasColumn(&model.Tunnel{}, "allowed_time_ranges") {
					zlog.Info("allowed_time_ranges 字段已存在，跳过添加")
					return nil
				}

				// 添加字段，默认值为空字符串（表示不限制）
				if err := tx.Migrator().AddColumn(&model.Tunnel{}, "allowed_time_ranges"); err != nil {
					return fmt.Errorf("添加 allowed_time_ranges 字段失败: %w", err)
				}

				zlog.Info("allowed_time_ranges 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202512100001: 删除 tunnel 表的 allowed_time_ranges 字段")
				if tx.Migrator().HasColumn(&model.Tunnel{}, "allowed_time_ranges") {
					return tx.Migrator().DropColumn(&model.Tunnel{}, "allowed_time_ranges")
				}
				return nil
			},
		},
		// 迁移6: 为 hosts 表添加 http_auth_base_type 字段
		{
			ID: "202512250001_add_hosts_http_auth_base_type",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202512250001: 为 hosts 表添加 http_auth_base_type 字段")

				// 检查字段是否已存在
				if tx.Migrator().HasColumn(&model.Hosts{}, "http_auth_base_type") {
					zlog.Info("http_auth_base_type 字段已存在，跳过添加")
					return nil
				}

				// 添加字段，默认值为 authorization（Basic Auth方式）
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "http_auth_base_type"); err != nil {
					return fmt.Errorf("添加 http_auth_base_type 字段失败: %w", err)
				}

				// 将所有已存在的记录设置默认值为 authorization
				if err := tx.Exec("UPDATE hosts SET http_auth_base_type = 'authorization' WHERE http_auth_base_type IS NULL OR http_auth_base_type = ''").Error; err != nil {
					zlog.Warn("设置 http_auth_base_type 默认值失败", "error", err.Error())
				}

				zlog.Info("http_auth_base_type 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202512250001: 删除 hosts 表的 http_auth_base_type 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "http_auth_base_type") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "http_auth_base_type")
				}
				return nil
			},
		},
		// 迁移7: 为 hosts 表添加 http_auth_path_prefix 字段（防路径泄漏功能）
		{
			ID: "202601050001_add_hosts_http_auth_path_prefix",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202601050001: 为 hosts 表添加 http_auth_path_prefix 字段")

				// 检查字段是否已存在
				if tx.Migrator().HasColumn(&model.Hosts{}, "http_auth_path_prefix") {
					zlog.Info("http_auth_path_prefix 字段已存在，跳过添加")
					return nil
				}

				// 添加字段，默认值为空字符串（空值时使用默认路径 /samwaf_httpauth）
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "http_auth_path_prefix"); err != nil {
					return fmt.Errorf("添加 http_auth_path_prefix 字段失败: %w", err)
				}

				zlog.Info("http_auth_path_prefix 字段添加成功（空值将使用默认路径保持兼容）")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202601050001: 删除 hosts 表的 http_auth_path_prefix 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "http_auth_path_prefix") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "http_auth_path_prefix")
				}
				return nil
			},
		},
		// 迁移8: 为 hosts 表添加 custom_headers_json 字段（自定义头信息功能）
		{
			ID: "202601060001_add_hosts_custom_headers_json",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202601060001: 为 hosts 表添加 custom_headers_json 字段")

				// 检查字段是否已存在
				if tx.Migrator().HasColumn(&model.Hosts{}, "custom_headers_json") {
					zlog.Info("custom_headers_json 字段已存在，跳过添加")
					return nil
				}

				// 添加字段
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "custom_headers_json"); err != nil {
					return fmt.Errorf("添加 custom_headers_json 字段失败: %w", err)
				}

				// 设置默认值
				defaultCustomHeadersConfig := `{"is_enable_custom_headers":0,"headers":[]}`
				if err := tx.Exec("UPDATE hosts SET custom_headers_json = ? WHERE custom_headers_json IS NULL OR custom_headers_json = ''", defaultCustomHeadersConfig).Error; err != nil {
					zlog.Warn("设置 custom_headers_json 默认值失败", "error", err.Error())
				}

				zlog.Info("custom_headers_json 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202601060001: 删除 hosts 表的 custom_headers_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "custom_headers_json") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "custom_headers_json")
				}
				return nil
			},
		},
		// 迁移9: 为 blocking_page 表添加 attack_type 字段（攻击类型）
		{
			ID: "202601090001_add_blocking_page_attack_type",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202601090001: 为 blocking_page 表添加 attack_type 字段")

				// 检查字段是否已存在
				if tx.Migrator().HasColumn(&model.BlockingPage{}, "attack_type") {
					zlog.Info("attack_type 字段已存在，跳过添加")
					return nil
				}

				// 添加字段，默认值为空字符串（表示通用拦截页面）
				if err := tx.Migrator().AddColumn(&model.BlockingPage{}, "attack_type"); err != nil {
					return fmt.Errorf("添加 attack_type 字段失败: %w", err)
				}

				zlog.Info("attack_type 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202601090001: 删除 blocking_page 表的 attack_type 字段")
				if tx.Migrator().HasColumn(&model.BlockingPage{}, "attack_type") {
					return tx.Migrator().DropColumn(&model.BlockingPage{}, "attack_type")
				}
				return nil
			},
		},
		// 迁移10: 为 otp 表添加 issuer 字段（发行者标识）
		{
			ID: "202601090002_add_otp_issuer",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202601090002: 为 otp 表添加 issuer 字段")

				// 检查字段是否已存在
				if tx.Migrator().HasColumn(&model.Otp{}, "issuer") {
					zlog.Info("issuer 字段已存在，跳过添加")
					return nil
				}

				// 添加字段
				if err := tx.Migrator().AddColumn(&model.Otp{}, "issuer"); err != nil {
					return fmt.Errorf("添加 issuer 字段失败: %w", err)
				}

				// 为已存在的记录设置默认值为 "SamWaf-{服务器名称}"
				defaultIssuer := "SamWaf-" + global.GWAF_CUSTOM_SERVER_NAME
				if err := tx.Exec("UPDATE otp SET issuer = ? WHERE issuer IS NULL OR issuer = ''", defaultIssuer).Error; err != nil {
					zlog.Warn("设置 issuer 默认值失败", "error", err.Error())
				}

				zlog.Info("issuer 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202601090002: 删除 otp 表的 issuer 字段")
				if tx.Migrator().HasColumn(&model.Otp{}, "issuer") {
					return tx.Migrator().DropColumn(&model.Otp{}, "issuer")
				}
				return nil
			},
		},
		// 迁移11: 初始化 ZeroSSL CA 服务器记录
		{
			ID: "202601100001_init_zerossl_ca_server",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202601100001: 初始化 ZeroSSL CA 服务器记录")

				// 检查是否已存在 ZeroSSL 记录（通过名称或地址检查）
				var zerosslCount int64
				tx.Model(&model.CaServerInfo{}).Where("ca_server_name = ? OR ca_server_address = ?", "ZeroSSL", "https://acme.zerossl.com/v2/DV90").Count(&zerosslCount)

				// 如果已存在，跳过创建
				if zerosslCount > 0 {
					zlog.Info("ZeroSSL CA 服务器记录已存在，跳过创建")
					return nil
				}

				// 创建 ZeroSSL CA 服务器记录
				zerosslCA := model.CaServerInfo{
					BaseOrm: baseorm.BaseOrm{
						Id:          uuid.GenUUID(),
						USER_CODE:   global.GWAF_USER_CODE,
						Tenant_ID:   global.GWAF_TENANT_ID,
						CREATE_TIME: customtype.JsonTime(time.Now()),
						UPDATE_TIME: customtype.JsonTime(time.Now()),
					},
					CaServerName:    "zerossl",
					CaServerAddress: "https://acme.zerossl.com/v2/DV90",
					Remarks:         "ZeroSSL",
				}

				if err := tx.Create(&zerosslCA).Error; err != nil {
					return fmt.Errorf("创建 ZeroSSL CA 服务器记录失败: %w", err)
				}

				zlog.Info("ZeroSSL CA 服务器记录创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202601100001: 删除 ZeroSSL CA 服务器记录")
				// 只删除我们创建的记录（通过名称和地址匹配）
				return tx.Where("ca_server_name = ? AND ca_server_address = ?", "ZeroSSL", "https://acme.zerossl.com/v2/DV90").Delete(&model.CaServerInfo{}).Error
			},
		},
		// 迁移12: 为 tunnel 表添加 ip_version 字段（IP版本支持）
		{
			ID: "202601110001_add_tunnel_ip_version",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202601110001: 为 tunnel 表添加 ip_version 字段")

				// 检查字段是否已存在
				if tx.Migrator().HasColumn(&model.Tunnel{}, "ip_version") {
					zlog.Info("ip_version 字段已存在，跳过添加")
					return nil
				}

				// 添加字段
				if err := tx.Migrator().AddColumn(&model.Tunnel{}, "ip_version"); err != nil {
					return fmt.Errorf("添加 ip_version 字段失败: %w", err)
				}

				// 为已存在的记录设置默认值为 "both"（同时支持IPv4和IPv6）
				if err := tx.Exec("UPDATE tunnels SET ip_version = 'both' WHERE ip_version IS NULL OR ip_version = ''").Error; err != nil {
					zlog.Warn("设置 ip_version 默认值失败", "error", err.Error())
				}

				zlog.Info("ip_version 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202601110001: 删除 tunnel 表的 ip_version 字段")
				if tx.Migrator().HasColumn(&model.Tunnel{}, "ip_version") {
					return tx.Migrator().DropColumn(&model.Tunnel{}, "ip_version")
				}
				return nil
			},
		},
		// 迁移13: 为 notify_subscription 表添加 recipients 字段（订阅级收件人）
		{
			ID: "202601300001_add_notify_subscription_recipients",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202601300001: 为 notify_subscription 表添加 recipients 字段")

				// 检查字段是否已存在
				if tx.Migrator().HasColumn(&model.NotifySubscription{}, "recipients") {
					zlog.Info("recipients 字段已存在，跳过添加")
					return nil
				}

				// 添加字段，默认值为空字符串（表示使用渠道默认收件人）
				if err := tx.Migrator().AddColumn(&model.NotifySubscription{}, "recipients"); err != nil {
					return fmt.Errorf("添加 recipients 字段失败: %w", err)
				}

				zlog.Info("recipients 字段添加成功（空值时将使用渠道配置的默认收件人，保持向后兼容）")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202601300001: 删除 notify_subscription 表的 recipients 字段")
				if tx.Migrator().HasColumn(&model.NotifySubscription{}, "recipients") {
					return tx.Migrator().DropColumn(&model.NotifySubscription{}, "recipients")
				}
				return nil
			},
		},
		// 迁移14: 为 hosts 表添加 ip_mode 字段（IP提取模式统一管理）
		{
			ID: "202602090001_add_hosts_ip_mode",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202602090001: 为 hosts 表添加 ip_mode 字段")

				// 检查字段是否已存在
				if tx.Migrator().HasColumn(&model.Hosts{}, "ip_mode") {
					zlog.Info("ip_mode 字段已存在，跳过添加")
					return nil
				}

				// 添加字段
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "ip_mode"); err != nil {
					return fmt.Errorf("添加 ip_mode 字段失败: %w", err)
				}

				zlog.Info("ip_mode 字段添加成功，开始迁移老数据...")

				// 迁移老数据：从 anti_ccs 和 captcha_json 中读取 ip_mode
				var hosts []model.Hosts
				if err := tx.Find(&hosts).Error; err != nil {
					zlog.Warn("查询 hosts 记录失败", "error", err.Error())
					return nil // 非致命错误，继续执行
				}

				for _, host := range hosts {
					ipMode := "nic" // 默认值

					// 1. 优先从 anti_ccs 表读取
					var antiCC model.AntiCC
					if err := tx.Where("host_code = ?", host.Code).First(&antiCC).Error; err == nil {
						if antiCC.IPMode == "proxy" {
							ipMode = "proxy"
						}
					}

					// 2. 如果还是 nic，尝试从 captcha_json 读取
					if ipMode == "nic" && host.CaptchaJSON != "" {
						captchaConfig := model.ParseCaptchaConfig(host.CaptchaJSON)
						if captchaConfig.IPMode == "proxy" {
							ipMode = "proxy"
						}
					}

					// 3. 更新 host 的 ip_mode
					if err := tx.Model(&model.Hosts{}).Where("code = ?", host.Code).Update("ip_mode", ipMode).Error; err != nil {
						zlog.Warn("更新 host ip_mode 失败", "host_code", host.Code, "error", err.Error())
					}
				}

				zlog.Info("老数据迁移完成，所有 hosts 记录已设置 ip_mode")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202602090001: 删除 hosts 表的 ip_mode 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "ip_mode") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "ip_mode")
				}
				return nil
			},
		},
		// 迁移15: 为 hosts 表添加 custom_response_headers_json 字段（自定义响应头信息功能）
		{
			ID: "202602110001_add_hosts_custom_response_headers_json",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202602110001: 为 hosts 表添加 custom_response_headers_json 字段")

				// 检查字段是否已存在
				if tx.Migrator().HasColumn(&model.Hosts{}, "custom_response_headers_json") {
					zlog.Info("custom_response_headers_json 字段已存在，跳过添加")
					return nil
				}

				// 添加字段
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "custom_response_headers_json"); err != nil {
					return fmt.Errorf("添加 custom_response_headers_json 字段失败: %w", err)
				}

				// 设置默认值
				defaultCustomResponseHeadersConfig := `{"is_enable_custom_headers":0,"headers":[]}`
				if err := tx.Exec("UPDATE hosts SET custom_response_headers_json = ? WHERE custom_response_headers_json IS NULL OR custom_response_headers_json = ''", defaultCustomResponseHeadersConfig).Error; err != nil {
					zlog.Warn("设置 custom_response_headers_json 默认值失败", "error", err.Error())
				}

				zlog.Info("custom_response_headers_json 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202602110001: 删除 hosts 表的 custom_response_headers_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "custom_response_headers_json") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "custom_response_headers_json")
				}
				return nil
			},
		},
		// 迁移16: 创建开放平台 API Key 表（不含 api_secret）
		{
			ID: "202603060001_add_oplatform_key_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202603060001: 创建开放平台 API Key 表")

				if tx.Migrator().HasTable(&model.OPlatformKey{}) {
					zlog.Info("o_platform_keys 表已存在，执行结构同步")
					if err := tx.AutoMigrate(&model.OPlatformKey{}); err != nil {
						return fmt.Errorf("同步 o_platform_keys 表结构失败: %w", err)
					}
					return nil
				}

				if err := tx.AutoMigrate(&model.OPlatformKey{}); err != nil {
					return fmt.Errorf("创建 o_platform_keys 表失败: %w", err)
				}

				zlog.Info("o_platform_keys 表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202603060001: 删除开放平台 API Key 表")
				return tx.Migrator().DropTable(&model.OPlatformKey{})
			},
		},
		// 迁移17: 移除开放平台 API Key 表中冗余的 api_secret 列
		{
			ID: "202603060002_drop_api_secret_from_oplatform_key",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202603060002: 移除 o_platform_keys.api_secret 列")
				if tx.Migrator().HasColumn(&model.OPlatformKey{}, "api_secret") {
					if err := tx.Migrator().DropColumn(&model.OPlatformKey{}, "api_secret"); err != nil {
						return fmt.Errorf("删除 api_secret 列失败: %w", err)
					}
					zlog.Info("api_secret 列已删除")
				} else {
					zlog.Info("api_secret 列不存在，跳过")
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				return nil
			},
		},
		// 迁移18: 为 tunnel 表添加 SSL 相关字段
		{
			ID: "202603170001_add_tunnel_ssl_fields",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202603170001: 为 tunnel 表添加 SSL 相关字段")

				sslFields := []string{"ssl_status", "ssl_certificate", "ssl_certificate_key", "ssl_protocols"}
				for _, field := range sslFields {
					if tx.Migrator().HasColumn(&model.Tunnel{}, field) {
						zlog.Info(field + " 字段已存在，跳过添加")
						continue
					}
					if err := tx.Migrator().AddColumn(&model.Tunnel{}, field); err != nil {
						return fmt.Errorf("添加 %s 字段失败: %w", field, err)
					}
					zlog.Info(field + " 字段添加成功")
				}

				// ssl_status 默认值为 0（关闭）
				if err := tx.Exec("UPDATE tunnels SET ssl_status = 0 WHERE ssl_status IS NULL").Error; err != nil {
					zlog.Warn("设置 ssl_status 默认值失败", "error", err.Error())
				}

				zlog.Info("tunnel 表 SSL 相关字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202603170001: 删除 tunnel 表的 SSL 相关字段")
				sslFields := []string{"ssl_status", "ssl_certificate", "ssl_certificate_key", "ssl_protocols"}
				for _, field := range sslFields {
					if tx.Migrator().HasColumn(&model.Tunnel{}, field) {
						if err := tx.Migrator().DropColumn(&model.Tunnel{}, field); err != nil {
							zlog.Warn("删除字段失败", "field", field, "error", err.Error())
						}
					}
				}
				return nil
			},
		},
		// 迁移19: 为 hosts 表添加 response_compress_json（站点级响应压缩）
		{
			ID: "202603200001_add_hosts_response_compress_json",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202603200001: 为 hosts 表添加 response_compress_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "response_compress_json") {
					zlog.Info("response_compress_json 字段已存在，跳过添加")
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "response_compress_json"); err != nil {
					return fmt.Errorf("添加 response_compress_json 字段失败: %w", err)
				}
				defaultJSON := `{"is_enable":0,"prefer":"br_first","min_length":256,"include_types":"","include_extensions":"","exclude_extensions":"","exclude_paths":"","compress_when_static_assist":0}`
				if err := tx.Exec("UPDATE hosts SET response_compress_json = ? WHERE response_compress_json IS NULL OR response_compress_json = ''", defaultJSON).Error; err != nil {
					zlog.Warn("设置 response_compress_json 默认值失败", "error", err.Error())
				}
				zlog.Info("response_compress_json 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202603200001: 删除 hosts 表的 response_compress_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "response_compress_json") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "response_compress_json")
				}
				return nil
			},
		},
		// 迁移20: 为 ssl_orders 表添加 skip_dns_verify 字段（DNS校验跳过开关）
		{
			ID: "202603250001_add_ssl_orders_skip_dns_verify",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202603250001: 为 ssl_orders 表添加 skip_dns_verify 字段")

				// 检查字段是否已存在
				if tx.Migrator().HasColumn(&model.SslOrder{}, "skip_dns_verify") {
					zlog.Info("skip_dns_verify 字段已存在，执行默认值回填")
					if err := tx.Exec("UPDATE ssl_orders SET skip_dns_verify = 0 WHERE skip_dns_verify IS NULL").Error; err != nil {
						zlog.Warn("回填 skip_dns_verify 默认值失败", "error", err.Error())
					}
					return nil
				}

				// 添加字段
				if err := tx.Migrator().AddColumn(&model.SslOrder{}, "skip_dns_verify"); err != nil {
					return fmt.Errorf("添加 skip_dns_verify 字段失败: %w", err)
				}

				// 为历史数据回填默认值 0（不跳过DNS校验）
				if err := tx.Exec("UPDATE ssl_orders SET skip_dns_verify = 0 WHERE skip_dns_verify IS NULL").Error; err != nil {
					zlog.Warn("设置 skip_dns_verify 默认值失败", "error", err.Error())
				}

				zlog.Info("skip_dns_verify 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202603250001: 删除 ssl_orders 表的 skip_dns_verify 字段")
				if tx.Migrator().HasColumn(&model.SslOrder{}, "skip_dns_verify") {
					return tx.Migrator().DropColumn(&model.SslOrder{}, "skip_dns_verify")
				}
				return nil
			},
		},
		// 迁移: 创建数据保留策略表并初始化默认策略
		{
			ID: "202604100002_add_data_retention_policies",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202604100002: 创建 data_retention_policies 表")
				if err := tx.AutoMigrate(&model.DataRetentionPolicy{}); err != nil {
					return fmt.Errorf("创建 data_retention_policies 表失败: %w", err)
				}

				// 初始化默认策略（幂等：按 table_name 检查）
				defaultPolicies := []model.DataRetentionPolicy{
					{
						BaseOrm: baseorm.BaseOrm{
							Id:          uuid.GenUUID(),
							USER_CODE:   global.GWAF_USER_CODE,
							Tenant_ID:   global.GWAF_TENANT_ID,
							CREATE_TIME: customtype.JsonTime(time.Now()),
							UPDATE_TIME: customtype.JsonTime(time.Now()),
						},
						TableName:     "stats_ip_days",
						DbType:        "stats",
						RetainDays:    90,
						RetainRows:    100000,
						DayField:      "day",
						DayFieldType:  "int_day",
						RowOrderField: "day",
						RowOrderDir:   "DESC",
						CleanEnabled:  0,
						Remarks:       "IP日统计-按day字段判断天数,保留day值最大(最新)的行",
					},
					{
						BaseOrm: baseorm.BaseOrm{
							Id:          uuid.GenUUID(),
							USER_CODE:   global.GWAF_USER_CODE,
							Tenant_ID:   global.GWAF_TENANT_ID,
							CREATE_TIME: customtype.JsonTime(time.Now()),
							UPDATE_TIME: customtype.JsonTime(time.Now()),
						},
						TableName:     "stats_ip_city_days",
						DbType:        "stats",
						RetainDays:    90,
						RetainRows:    100000,
						DayField:      "day",
						DayFieldType:  "int_day",
						RowOrderField: "day",
						RowOrderDir:   "DESC",
						CleanEnabled:  0,
						Remarks:       "IP城市日统计-按day字段判断天数,保留day值最大(最新)的行",
					},
					{
						BaseOrm: baseorm.BaseOrm{
							Id:          uuid.GenUUID(),
							USER_CODE:   global.GWAF_USER_CODE,
							Tenant_ID:   global.GWAF_TENANT_ID,
							CREATE_TIME: customtype.JsonTime(time.Now()),
							UPDATE_TIME: customtype.JsonTime(time.Now()),
						},
						TableName:     "ip_tags",
						DbType:        "stats",
						RetainDays:    90,
						RetainRows:    50000,
						DayField:      "create_time",
						DayFieldType:  "datetime",
						RowOrderField: "update_time",
						RowOrderDir:   "DESC",
						CleanEnabled:  0,
						Remarks:       "IP标签-按create_time判断天数,按update_time排序保留最近活跃的行",
					},
				}

				for _, policy := range defaultPolicies {
					var count int64
					tx.Model(&model.DataRetentionPolicy{}).Where("table_name = ?", policy.TableName).Count(&count)
					if count == 0 {
						if err := tx.Create(&policy).Error; err != nil {
							return fmt.Errorf("初始化策略 %s 失败: %w", policy.TableName, err)
						}
						zlog.Info("默认保留策略已创建", "table", policy.TableName)
					} else {
						zlog.Debug("默认保留策略已存在，跳过", "table", policy.TableName)
					}
				}

				zlog.Info("迁移 202604100002: data_retention_policies 初始化完成")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202604100002: 删除 data_retention_policies 表")
				return tx.Migrator().DropTable(&model.DataRetentionPolicy{})
			},
		},
		// 迁移: 给分析层三张汇总表预置保留策略
		// 保留策略页只能改不能加（策略由系统预置），所以新表必须在这里补一行，
		// 否则它既不会出现在页面上、也永远不会被清理任务碰到——只进 allowedCleanupTables 不够。
		{
			ID: "202609200001_add_analysis_retention_policies",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202609200001: 预置分析层汇总表的保留策略")
				if err := tx.AutoMigrate(&model.DataRetentionPolicy{}); err != nil {
					return fmt.Errorf("同步 data_retention_policies 表失败: %w", err)
				}

				newPolicy := func(table string, rows int64, remarks string) model.DataRetentionPolicy {
					return model.DataRetentionPolicy{
						BaseOrm: baseorm.BaseOrm{
							Id:          uuid.GenUUID(),
							USER_CODE:   global.GWAF_USER_CODE,
							Tenant_ID:   global.GWAF_TENANT_ID,
							CREATE_TIME: customtype.JsonTime(time.Now()),
							UPDATE_TIME: customtype.JsonTime(time.Now()),
						},
						TableName:     table,
						DbType:        "stats",
						RetainDays:    90,
						RetainRows:    rows,
						DayField:      "day",
						DayFieldType:  "int_day",
						RowOrderField: "day",
						RowOrderDir:   "DESC",
						// 与现有三条策略一致，默认禁用：清理是删数据，不替用户做这个决定。
						// 行数上限只是失控兜底，真正的日常过期要用户在页面上启用。
						CleanEnabled: 0,
						Remarks:      remarks,
					}
				}
				policies := []model.DataRetentionPolicy{
					// 行数随「站点×天的 (IP,路径) 去重对数」增长，是分析层最大的一张
					newPolicy("stats_actor_path_days", 1000000,
						"行为×目标日汇总-按day字段判断天数,保留day值最大(最新)的行"),
					newPolicy("stats_actor_ua_days", 200000,
						"行为×UA日汇总-按day字段判断天数,保留day值最大(最新)的行"),
					newPolicy("stats_path_rule_days", 200000,
						"目标×规则日汇总-按day字段判断天数,保留day值最大(最新)的行"),
				}

				for _, policy := range policies {
					var count int64
					tx.Model(&model.DataRetentionPolicy{}).Where("table_name = ?", policy.TableName).Count(&count)
					if count > 0 {
						zlog.Debug("保留策略已存在，跳过", "table", policy.TableName)
						continue
					}
					if err := tx.Create(&policy).Error; err != nil {
						return fmt.Errorf("初始化策略 %s 失败: %w", policy.TableName, err)
					}
					zlog.Info("分析层保留策略已创建", "table", policy.TableName)
				}
				zlog.Info("迁移 202609200001: 完成")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202609200001: 删除分析层保留策略")
				return tx.Where("table_name in ?", []string{
					"stats_actor_path_days", "stats_actor_ua_days", "stats_path_rule_days",
				}).Delete(&model.DataRetentionPolicy{}).Error
			},
		},
		// 迁移: 创建路径路由规则表
		{
			ID: "202605130001_add_host_path_rules_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202605130001: 创建 host_path_rules 表")
				if err := tx.AutoMigrate(&model.HostPathRule{}); err != nil {
					return fmt.Errorf("创建 host_path_rules 表失败: %w", err)
				}
				zlog.Info("host_path_rules 表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202605130001: 删除 host_path_rules 表")
				return tx.Migrator().DropTable(&model.HostPathRule{})
			},
		},
		// 迁移21: 为 anti_ccs 表添加 skip_global_cc 字段（局部CC命中后跳过全局CC检测）
		{
			ID: "202604170001_add_anticc_skip_global_cc",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202604170001: 为 anti_ccs 表添加 skip_global_cc 字段")

				if tx.Migrator().HasColumn(&model.AntiCC{}, "skip_global_cc") {
					zlog.Info("skip_global_cc 字段已存在，跳过添加")
					return nil
				}

				if err := tx.Migrator().AddColumn(&model.AntiCC{}, "skip_global_cc"); err != nil {
					return fmt.Errorf("添加 skip_global_cc 字段失败: %w", err)
				}

				// 历史数据默认值为 false（保持原有行为：继续检测全局CC）
				// 用 false 而非 0：skip_global_cc 是 boolean 列，PostgreSQL 不接受整数字面量
				// （42804: type boolean but expression is of type integer）；false 三种引擎通用。
				if err := tx.Exec("UPDATE anti_ccs SET skip_global_cc = false WHERE skip_global_cc IS NULL").Error; err != nil {
					zlog.Warn("设置 skip_global_cc 默认值失败", "error", err.Error())
				}

				zlog.Info("skip_global_cc 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202604170001: 删除 anti_ccs 表的 skip_global_cc 字段")
				if tx.Migrator().HasColumn(&model.AntiCC{}, "skip_global_cc") {
					return tx.Migrator().DropColumn(&model.AntiCC{}, "skip_global_cc")
				}
				return nil
			},
		},
		// 迁移22: 为 host_path_rules 表添加 spa_fallback 字段
		{
			ID: "202605140001_add_host_path_rules_spa_fallback",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202605140001: 为 host_path_rules 表添加 spa_fallback 字段")
				if tx.Migrator().HasColumn(&model.HostPathRule{}, "spa_fallback") {
					zlog.Info("spa_fallback 字段已存在，跳过添加")
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.HostPathRule{}, "spa_fallback"); err != nil {
					return fmt.Errorf("添加 spa_fallback 字段失败: %w", err)
				}
				zlog.Info("spa_fallback 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202605140001: 删除 host_path_rules 表的 spa_fallback 字段")
				if tx.Migrator().HasColumn(&model.HostPathRule{}, "spa_fallback") {
					return tx.Migrator().DropColumn(&model.HostPathRule{}, "spa_fallback")
				}
				return nil
			},
		},
		// 迁移23: 为 hosts 表添加 nickname 字段（网站昵称）
		{
			ID: "202606080001_add_hosts_nickname",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202606080001: 为 hosts 表添加 nickname 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "nickname") {
					zlog.Info("nickname 字段已存在，跳过添加")
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "nickname"); err != nil {
					return fmt.Errorf("添加 nickname 字段失败: %w", err)
				}
				zlog.Info("nickname 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202606080001: 删除 hosts 表的 nickname 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "nickname") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "nickname")
				}
				return nil
			},
		},
		// 迁移24: 创建应用管理表
		{
			ID: "202606080002_add_waf_apps_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202606080002: 创建 waf_apps 表")
				if err := tx.AutoMigrate(&model.WafApp{}); err != nil {
					return fmt.Errorf("创建 waf_apps 表失败: %w", err)
				}
				zlog.Info("waf_apps 表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202606080002: 删除 waf_apps 表")
				return tx.Migrator().DropTable(&model.WafApp{})
			},
		},
		// 迁移25: 创建应用变更记录表
		{
			ID: "202606090001_add_waf_app_change_logs_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202606090001: 创建 waf_app_change_logs 表")
				if err := tx.AutoMigrate(&model.WafAppChangeLog{}); err != nil {
					return fmt.Errorf("创建 waf_app_change_logs 表失败: %w", err)
				}
				zlog.Info("waf_app_change_logs 表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202606090001: 删除 waf_app_change_logs 表")
				return tx.Migrator().DropTable(&model.WafAppChangeLog{})
			},
		},
		{
			ID: "202606120003_add_waf_log_label_marks_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202606120003: 创建 waf_log_label_marks 表（AI训练标签人工修正）")
				if err := tx.AutoMigrate(&model.WafLogLabelMark{}); err != nil {
					return fmt.Errorf("创建 waf_log_label_marks 表失败: %w", err)
				}
				zlog.Info("waf_log_label_marks 表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202606120003: 删除 waf_log_label_marks 表")
				return tx.Migrator().DropTable(&model.WafLogLabelMark{})
			},
		},
		{
			ID: "202606120004_add_label_mark_attack_type",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202606120004: 为 waf_log_label_marks 添加 attack_type 字段")
				if tx.Migrator().HasColumn(&model.WafLogLabelMark{}, "attack_type") {
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.WafLogLabelMark{}, "AttackType"); err != nil {
					return fmt.Errorf("添加 attack_type 字段失败: %w", err)
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				if tx.Migrator().HasColumn(&model.WafLogLabelMark{}, "attack_type") {
					return tx.Migrator().DropColumn(&model.WafLogLabelMark{}, "AttackType")
				}
				return nil
			},
		},
		{
			ID: "202606120005_add_label_mark_snapshot_fields",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202606120005: 为 waf_log_label_marks 添加请求快照字段")
				// AutoMigrate 仅新增缺失列，幂等安全
				if err := tx.AutoMigrate(&model.WafLogLabelMark{}); err != nil {
					return fmt.Errorf("同步 waf_log_label_marks 快照字段失败: %w", err)
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				return nil
			},
		},
		{
			ID: "202606300001_add_hosts_cookie_security_json",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202606300001: 为 hosts 表添加 cookie_security_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "cookie_security_json") {
					zlog.Info("cookie_security_json 字段已存在，跳过添加")
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "cookie_security_json"); err != nil {
					return fmt.Errorf("添加 cookie_security_json 字段失败: %w", err)
				}
				defaultJSON := `{"is_enable":0,"http_only":1,"secure":2,"same_site":"Lax","exclude_cookies":""}`
				if err := tx.Exec("UPDATE hosts SET cookie_security_json = ? WHERE cookie_security_json IS NULL OR cookie_security_json = ''", defaultJSON).Error; err != nil {
					zlog.Warn("设置 cookie_security_json 默认值失败", "error", err.Error())
				}
				zlog.Info("cookie_security_json 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202606300001: 删除 hosts 表的 cookie_security_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "cookie_security_json") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "cookie_security_json")
				}
				return nil
			},
		},
		{
			ID: "202606300002_add_hosts_csrf_json",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202606300002: 为 hosts 表添加 csrf_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "csrf_json") {
					zlog.Info("csrf_json 字段已存在，跳过添加")
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "csrf_json"); err != nil {
					return fmt.Errorf("添加 csrf_json 字段失败: %w", err)
				}
				defaultJSON := `{"is_enable":0,"protect_methods":"POST,PUT,DELETE,PATCH","allowed_origins":"","allow_empty_ref":1,"exclude_paths":""}`
				if err := tx.Exec("UPDATE hosts SET csrf_json = ? WHERE csrf_json IS NULL OR csrf_json = ''", defaultJSON).Error; err != nil {
					zlog.Warn("设置 csrf_json 默认值失败", "error", err.Error())
				}
				zlog.Info("csrf_json 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202606300002: 删除 hosts 表的 csrf_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "csrf_json") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "csrf_json")
				}
				return nil
			},
		},
		{
			ID: "202607010001_add_tamper_protection",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202607010001: 为 hosts 表添加 tamper_json 字段并新建 tamper_rule 表")
				if !tx.Migrator().HasColumn(&model.Hosts{}, "tamper_json") {
					if err := tx.Migrator().AddColumn(&model.Hosts{}, "tamper_json"); err != nil {
						return fmt.Errorf("添加 tamper_json 字段失败: %w", err)
					}
					defaultJSON := `{"is_enable":0,"action":"replace","max_size_kb":1024}`
					if err := tx.Exec("UPDATE hosts SET tamper_json = ? WHERE tamper_json IS NULL OR tamper_json = ''", defaultJSON).Error; err != nil {
						zlog.Warn("设置 tamper_json 默认值失败", "error", err.Error())
					}
				} else {
					zlog.Info("tamper_json 字段已存在，跳过添加")
				}
				// 创建/同步网页防篡改规则表（幂等）
				if err := tx.AutoMigrate(&model.TamperRule{}); err != nil {
					return fmt.Errorf("同步 tamper_rule 表失败: %w", err)
				}
				zlog.Info("网页防篡改结构迁移成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202607010001: 删除 tamper_json 字段与 tamper_rule 表")
				if tx.Migrator().HasColumn(&model.Hosts{}, "tamper_json") {
					_ = tx.Migrator().DropColumn(&model.Hosts{}, "tamper_json")
				}
				if tx.Migrator().HasTable(&model.TamperRule{}) {
					return tx.Migrator().DropTable(&model.TamperRule{})
				}
				return nil
			},
		},
		{
			ID: "202606290001_add_rbac_and_password_policy",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202606290001: RBAC 角色 + 口令策略字段，新增密码历史表")
				// AutoMigrate 仅新增缺失列/表，幂等安全
				if err := tx.AutoMigrate(&model.Account{}); err != nil {
					return fmt.Errorf("同步 account 字段失败: %w", err)
				}
				if err := tx.AutoMigrate(&model.TokenInfo{}); err != nil {
					return fmt.Errorf("同步 token_info 字段失败: %w", err)
				}
				if err := tx.AutoMigrate(&model.AccountPwdHistory{}); err != nil {
					return fmt.Errorf("创建 account_pwd_histories 表失败: %w", err)
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202606290001: 删除 account_pwd_histories 表")
				return tx.Migrator().DropTable(&model.AccountPwdHistory{})
			},
		},
		// 迁移: 为 ssl_configs 表添加 auto_load_path 字段（证书夹路径自动加载开关，默认开启）
		{
			ID: "202606290002_add_ssl_config_auto_load_path",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202606290002: 为 ssl_configs 表添加 auto_load_path 字段")

				// 检查字段是否已存在
				if tx.Migrator().HasColumn(&model.SslConfig{}, "auto_load_path") {
					zlog.Info("auto_load_path 字段已存在，执行默认值回填")
					if err := tx.Model(&model.SslConfig{}).Where("auto_load_path IS NULL").Update("auto_load_path", 1).Error; err != nil {
						zlog.Warn("回填 auto_load_path 默认值失败", "error", err.Error())
					}
					return nil
				}

				// 添加字段（gorm default:1，存量数据列默认值为1）
				if err := tx.Migrator().AddColumn(&model.SslConfig{}, "auto_load_path"); err != nil {
					return fmt.Errorf("添加 auto_load_path 字段失败: %w", err)
				}

				// 历史数据回填默认值 1（保持原有路径自动加载行为不变）
				if err := tx.Model(&model.SslConfig{}).Where("auto_load_path IS NULL").Update("auto_load_path", 1).Error; err != nil {
					zlog.Warn("设置 auto_load_path 默认值失败", "error", err.Error())
				}

				zlog.Info("auto_load_path 字段添加成功（默认开启，行为兼容）")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202606290002: 删除 ssl_configs 表的 auto_load_path 字段")
				if tx.Migrator().HasColumn(&model.SslConfig{}, "auto_load_path") {
					return tx.Migrator().DropColumn(&model.SslConfig{}, "auto_load_path")
				}
				return nil
			},
		},
		{
			ID: "202607020001_add_hosts_upload_security_json",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202607020001: 为 hosts 表添加 upload_security_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "upload_security_json") {
					zlog.Info("upload_security_json 字段已存在，跳过添加")
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "upload_security_json"); err != nil {
					return fmt.Errorf("添加 upload_security_json 字段失败: %w", err)
				}
				defaultJSON := `{"is_enable":0,"check_ext":0,"ext_blacklist":"","check_content":0,"check_magic":0,"check_size":0,"max_size_kb":10240,"over_limit_action":"block","include_paths":"","exclude_paths":""}`
				if err := tx.Exec("UPDATE hosts SET upload_security_json = ? WHERE upload_security_json IS NULL OR upload_security_json = ''", defaultJSON).Error; err != nil {
					zlog.Warn("设置 upload_security_json 默认值失败", "error", err.Error())
				}
				zlog.Info("upload_security_json 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202607020001: 删除 hosts 表的 upload_security_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "upload_security_json") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "upload_security_json")
				}
				return nil
			},
		},
		// 迁移: 为 host_path_rules 表添加 remote_scheme（后端协议）、record_access_log（访问记录开关）、response_time_out（响应超时覆盖）字段
		{
			ID: "202607020002_add_host_path_rules_scheme_and_record_log",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202607020002: 为 host_path_rules 表添加 remote_scheme、record_access_log、response_time_out 字段")
				if !tx.Migrator().HasColumn(&model.HostPathRule{}, "remote_scheme") {
					if err := tx.Migrator().AddColumn(&model.HostPathRule{}, "RemoteScheme"); err != nil {
						return fmt.Errorf("添加 remote_scheme 字段失败: %w", err)
					}
					// 存量规则回填空串（=auto，保持原有“跟随客户端协议”行为）
					if err := tx.Exec("UPDATE host_path_rules SET remote_scheme = '' WHERE remote_scheme IS NULL").Error; err != nil {
						zlog.Warn("回填 remote_scheme 默认值失败", "error", err.Error())
					}
				} else {
					zlog.Info("remote_scheme 字段已存在，跳过添加")
				}
				if !tx.Migrator().HasColumn(&model.HostPathRule{}, "record_access_log") {
					if err := tx.Migrator().AddColumn(&model.HostPathRule{}, "RecordAccessLog"); err != nil {
						return fmt.Errorf("添加 record_access_log 字段失败: %w", err)
					}
					if err := tx.Exec("UPDATE host_path_rules SET record_access_log = 0 WHERE record_access_log IS NULL").Error; err != nil {
						zlog.Warn("回填 record_access_log 默认值失败", "error", err.Error())
					}
				} else {
					zlog.Info("record_access_log 字段已存在，跳过添加")
				}
				if !tx.Migrator().HasColumn(&model.HostPathRule{}, "response_time_out") {
					if err := tx.Migrator().AddColumn(&model.HostPathRule{}, "ResponseTimeOut"); err != nil {
						return fmt.Errorf("添加 response_time_out 字段失败: %w", err)
					}
					// 存量规则回填 0（=继承网站响应超时设置）
					if err := tx.Exec("UPDATE host_path_rules SET response_time_out = 0 WHERE response_time_out IS NULL").Error; err != nil {
						zlog.Warn("回填 response_time_out 默认值失败", "error", err.Error())
					}
				} else {
					zlog.Info("response_time_out 字段已存在，跳过添加")
				}
				zlog.Info("host_path_rules 协议、访问记录、响应超时字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202607020002: 删除 host_path_rules 表的 remote_scheme、record_access_log、response_time_out 字段")
				if tx.Migrator().HasColumn(&model.HostPathRule{}, "remote_scheme") {
					_ = tx.Migrator().DropColumn(&model.HostPathRule{}, "remote_scheme")
				}
				if tx.Migrator().HasColumn(&model.HostPathRule{}, "record_access_log") {
					_ = tx.Migrator().DropColumn(&model.HostPathRule{}, "record_access_log")
				}
				if tx.Migrator().HasColumn(&model.HostPathRule{}, "response_time_out") {
					_ = tx.Migrator().DropColumn(&model.HostPathRule{}, "response_time_out")
				}
				return nil
			},
		},
		// 迁移: 为 hosts 表添加 disable_http2 字段（per-host 对外 HTTP/2 开关，0启用/1关闭）
		{
			ID: "202607220001_add_hosts_disable_http2",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202607220001: 为 hosts 表添加 disable_http2 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "disable_http2") {
					zlog.Info("disable_http2 字段已存在，跳过添加")
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "DisableHTTP2"); err != nil {
					return fmt.Errorf("添加 disable_http2 字段失败: %w", err)
				}
				// 存量站点回填 0（=保持现状：对外启用 HTTP/2）
				if err := tx.Exec("UPDATE hosts SET disable_http2 = 0 WHERE disable_http2 IS NULL").Error; err != nil {
					zlog.Warn("回填 disable_http2 默认值失败", "error", err.Error())
				}
				zlog.Info("disable_http2 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202607220001: 删除 hosts 表的 disable_http2 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "disable_http2") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "disable_http2")
				}
				return nil
			},
		},
		// 迁移: 创建威胁情报 IP 订阅渠道表与紧凑快照表
		{
			ID: "202607160001_add_threat_ip_subscription_tables",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202607160001: 创建 threat_ip_channel / threat_ip_snapshot 表")
				if err := tx.AutoMigrate(
					&model.ThreatIPChannel{},
					&model.ThreatIPSnapshot{},
				); err != nil {
					return fmt.Errorf("创建威胁情报订阅表失败: %w", err)
				}
				if err := safeCreateIndex(tx, "threat_ip_channel", "idx_threat_ip_channel_code",
					"CREATE INDEX IF NOT EXISTS idx_threat_ip_channel_code ON threat_ip_channel(code)"); err != nil {
					zlog.Warn("创建索引 idx_threat_ip_channel_code 失败", "error", err.Error())
				}
				if err := safeCreateIndex(tx, "threat_ip_snapshot", "idx_threat_ip_snapshot_channel",
					"CREATE INDEX IF NOT EXISTS idx_threat_ip_snapshot_channel ON threat_ip_snapshot(channel_code)"); err != nil {
					zlog.Warn("创建索引 idx_threat_ip_snapshot_channel 失败", "error", err.Error())
				}
				zlog.Info("威胁情报订阅表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202607160001: 删除威胁情报订阅表")
				return tx.Migrator().DropTable(
					&model.ThreatIPChannel{},
					&model.ThreatIPSnapshot{},
				)
			},
		},
		// 迁移: 为 hosts 表添加真实客户端 IP 提取加固字段(默认空=与旧版行为完全一致)
		{
			ID: "202607160003_add_hosts_ip_source_hardening",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202607160003: 为 hosts 表添加真实IP来源加固字段")
				cols := []string{"ip_source_mode", "ip_trust_depth", "ip_real_header", "ip_trust_proxies", "cdn_provider"}
				fields := map[string]string{
					"ip_source_mode":   "IPSourceMode",
					"ip_trust_depth":   "IPTrustDepth",
					"ip_real_header":   "IPRealHeader",
					"ip_trust_proxies": "IPTrustProxies",
					"cdn_provider":     "CDNProvider",
				}
				for _, col := range cols {
					if tx.Migrator().HasColumn(&model.Hosts{}, col) {
						continue
					}
					if err := tx.Migrator().AddColumn(&model.Hosts{}, fields[col]); err != nil {
						return fmt.Errorf("添加 hosts.%s 字段失败: %w", col, err)
					}
				}
				zlog.Info("hosts 真实IP来源加固字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202607160003: 删除 hosts 真实IP来源加固字段")
				for _, field := range []string{"IPSourceMode", "IPTrustDepth", "IPRealHeader", "IPTrustProxies", "CDNProvider"} {
					if tx.Migrator().HasColumn(&model.Hosts{}, field) {
						_ = tx.Migrator().DropColumn(&model.Hosts{}, field)
					}
				}
				return nil
			},
		},
		// 迁移: 创建界面偏好表（按登录账号保存管理端界面偏好，如访问日志列配置）
		{
			ID: "202607280001_add_ui_preferences_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202607280001: 创建界面偏好表")
				if err := tx.AutoMigrate(&model.UIPreference{}); err != nil {
					return fmt.Errorf("创建界面偏好表失败: %w", err)
				}
				// 同一账号同一偏好名只允许一行
				if err := safeCreateIndex(tx, "ui_preferences", "uni_ui_pref",
					"CREATE UNIQUE INDEX IF NOT EXISTS uni_ui_pref ON ui_preferences (user_code, tenant_id, login_account, pref_name)"); err != nil {
					zlog.Warn("创建索引 uni_ui_pref 失败", "error", err.Error())
				}
				zlog.Info("界面偏好表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202607280001: 删除界面偏好表")
				if tx.Migrator().HasTable(&model.UIPreference{}) {
					return tx.Migrator().DropTable(&model.UIPreference{})
				}
				return nil
			},
		},
		// 迁移: 为 firewall_ip_block 加 (status, expire_time) 复合索引
		// 过期清理任务查询 `status='active' AND expire_time 范围`，原单列索引各只覆盖一半谓词，
		// 表变大后可能退化为全表扫描(加密 SQLite 全扫更慢，出现秒级 SLOW SQL)。复合索引精确命中该查询。
		{
			ID: "202607160004_add_firewall_ip_block_status_expire_index",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202607160004: 创建 firewall_ip_block (status, expire_time) 复合索引")
				if err := safeCreateIndex(tx, "firewall_ip_block", "idx_firewall_ip_block_status_expire",
					"CREATE INDEX IF NOT EXISTS idx_firewall_ip_block_status_expire ON firewall_ip_block(status, expire_time)"); err != nil {
					zlog.Warn("创建复合索引 idx_firewall_ip_block_status_expire 失败", "error", err.Error())
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202607160004: 删除 firewall_ip_block 复合索引")
				return tx.Exec("DROP INDEX IF EXISTS idx_firewall_ip_block_status_expire").Error
			},
		},
		// 迁移: 创建 CDN 厂商回源段中心库(每厂商一行，含加密凭证与最新回源段快照)
		{
			ID: "202607170001_add_cdn_provider_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202607170001: 创建 cdn_provider 表")
				if err := tx.AutoMigrate(&model.CDNProvider{}); err != nil {
					return fmt.Errorf("创建 cdn_provider 表失败: %w", err)
				}
				if err := safeCreateIndex(tx, "cdn_provider", "idx_cdn_provider_code",
					"CREATE INDEX IF NOT EXISTS idx_cdn_provider_code ON cdn_provider(provider)"); err != nil {
					zlog.Warn("创建索引 idx_cdn_provider_code 失败", "error", err.Error())
				}
				zlog.Info("cdn_provider 表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202607170001: 删除 cdn_provider 表")
				return tx.Migrator().DropTable(&model.CDNProvider{})
			},
		},
		// 迁移: 创建 IP 组与组内条目表
		// IP 组是可跨站点复用的 IP 集合（不带 host_code），黑/白名单条目与自定义规则都能引用；
		// 组内容变更走 ipset 全局原子快照实时生效，不需要给每个引用站点单独下发。
		{
			ID: "202608030001_add_ip_group_tables",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608030001: 创建 ip_group / ip_group_item 表")
				if err := tx.AutoMigrate(&model.IPGroup{}, &model.IPGroupItem{}); err != nil {
					return fmt.Errorf("创建IP组表失败: %w", err)
				}
				// 组短码在租户内唯一（组是租户级资源，不带 host_code）
				if err := safeCreateIndex(tx, "ip_group", "uni_ip_group_code",
					"CREATE UNIQUE INDEX IF NOT EXISTS uni_ip_group_code ON ip_group (user_code, tenant_id, group_code)"); err != nil {
					zlog.Warn("创建索引 uni_ip_group_code 失败", "error", err.Error())
				}
				// 重建组匹配集时按 group_code 聚合读取
				if err := safeCreateIndex(tx, "ip_group_item", "idx_ip_group_item_group",
					"CREATE INDEX IF NOT EXISTS idx_ip_group_item_group ON ip_group_item (group_code)"); err != nil {
					zlog.Warn("创建索引 idx_ip_group_item_group 失败", "error", err.Error())
				}
				// 同组内同一条目只允许一行（新表无存量重复，不需要先清洗）
				if err := safeCreateIndex(tx, "ip_group_item", "uni_ip_group_item",
					"CREATE UNIQUE INDEX IF NOT EXISTS uni_ip_group_item ON ip_group_item (user_code, tenant_id, group_code, ip)"); err != nil {
					zlog.Warn("创建索引 uni_ip_group_item 失败", "error", err.Error())
				}
				zlog.Info("IP组表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608030001: 删除 IP 组表")
				return tx.Migrator().DropTable(&model.IPGroupItem{}, &model.IPGroup{})
			},
		},
		// 迁移: 黑/白名单表加「条目类型 + 引用组短码」两列，并把 ip 列扩容到 128
		// 扩容原因：ip 现在还能写通配符与区间，IPv6 区间最长 79 字符，原 size:64 会被截断
		// （SQLite 静默截断、MySQL 严格模式直接报错）。
		{
			ID: "202608030002_add_ip_list_group_ref_columns",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608030002: 为 IP 黑/白名单表添加 ip_type / group_code 字段并扩容 ip 列")
				targets := []struct {
					model interface{}
					name  string
				}{
					{&model.IPBlockList{}, "IP黑名单"},
					{&model.IPAllowList{}, "IP白名单"},
				}
				// 列名 -> 结构体字段名（AddColumn 用字段名更稳，HasColumn 用列名）
				cols := []struct{ column, field string }{
					{"ip_type", "IpType"},
					{"group_code", "GroupCode"},
				}
				for _, t := range targets {
					for _, c := range cols {
						if tx.Migrator().HasColumn(t.model, c.column) {
							continue
						}
						if err := tx.Migrator().AddColumn(t.model, c.field); err != nil {
							return fmt.Errorf("添加 %s.%s 字段失败: %w", t.name, c.column, err)
						}
					}
					// AlterColumn 走的是扩容（64 → 128），不会丢数据；失败不阻断迁移，
					// 因为 SQLite 本身不限制 varchar 长度，只有 MySQL/PG 需要真正扩容。
					if err := tx.Migrator().AlterColumn(t.model, "Ip"); err != nil {
						zlog.Warn("扩容 "+t.name+" 的 ip 列失败(不影响 SQLite，MySQL/PG 请关注)", "error", err.Error())
					}
				}
				// 不回填 ip_type：留空即代表「单条IP」，判定处一律只判 == "group"。
				// 回填会在大表上产生一次全表 UPDATE，收益为零。
				zlog.Info("IP黑/白名单组引用字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608030002: 删除 IP 黑/白名单组引用字段")
				for _, m := range []interface{}{&model.IPBlockList{}, &model.IPAllowList{}} {
					for _, f := range []string{"IpType", "GroupCode"} {
						if tx.Migrator().HasColumn(m, f) {
							if err := tx.Migrator().DropColumn(m, f); err != nil {
								zlog.Warn("删除字段失败", "error", err.Error())
							}
						}
					}
				}
				return nil
			},
		},
		// 迁移: 统一访问认证(Access 模式) —— 账号/会话/子令牌/票据/全局配置 五张表
		// 对标 Cloudflare Access：开启后访问任何被代理的站点都要先登录，登录一次可放行多个站点。
		// 会话与子令牌落库而不是只放缓存，是为了「重启不掉线」和「管理端能看到谁在线并踢下线」。
		{
			ID: "202608040001_add_access_tables",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608040001: 创建统一访问认证相关表")
				if err := tx.AutoMigrate(&model.AccessAccount{}, &model.AccessSession{},
					&model.AccessToken{}, &model.AccessTicket{}, &model.AccessConfig{}); err != nil {
					return fmt.Errorf("创建统一访问认证表失败: %w", err)
				}
				// 登录名在租户内唯一
				if err := safeCreateIndex(tx, "access_account", "uni_access_account_name",
					"CREATE UNIQUE INDEX IF NOT EXISTS uni_access_account_name ON access_account (user_code, tenant_id, account_name)"); err != nil {
					zlog.Warn("创建索引 uni_access_account_name 失败", "error", err.Error())
				}
				// session_code / token_code / ticket_code 都是 sha256hex，全局唯一即可，
				// 不带 user_code：它们是引擎热路径的查询键，多一列比较就多一分出错空间。
				if err := safeCreateIndex(tx, "access_session", "uni_access_session_code",
					"CREATE UNIQUE INDEX IF NOT EXISTS uni_access_session_code ON access_session (session_code)"); err != nil {
					zlog.Warn("创建索引 uni_access_session_code 失败", "error", err.Error())
				}
				if err := safeCreateIndex(tx, "access_session", "idx_access_session_account",
					"CREATE INDEX IF NOT EXISTS idx_access_session_account ON access_session (account_code, status)"); err != nil {
					zlog.Warn("创建索引 idx_access_session_account 失败", "error", err.Error())
				}
				if err := safeCreateIndex(tx, "access_token", "uni_access_token_code",
					"CREATE UNIQUE INDEX IF NOT EXISTS uni_access_token_code ON access_token (token_code)"); err != nil {
					zlog.Warn("创建索引 uni_access_token_code 失败", "error", err.Error())
				}
				// 踢下线要按会话批量摘子令牌
				if err := safeCreateIndex(tx, "access_token", "idx_access_token_session",
					"CREATE INDEX IF NOT EXISTS idx_access_token_session ON access_token (session_code)"); err != nil {
					zlog.Warn("创建索引 idx_access_token_session 失败", "error", err.Error())
				}
				// 清理任务按 status+expire_time 扫
				if err := safeCreateIndex(tx, "access_token", "idx_access_token_expire",
					"CREATE INDEX IF NOT EXISTS idx_access_token_expire ON access_token (status, expire_time)"); err != nil {
					zlog.Warn("创建索引 idx_access_token_expire 失败", "error", err.Error())
				}
				if err := safeCreateIndex(tx, "access_ticket", "uni_access_ticket_code",
					"CREATE UNIQUE INDEX IF NOT EXISTS uni_access_ticket_code ON access_ticket (ticket_code)"); err != nil {
					zlog.Warn("创建索引 uni_access_ticket_code 失败", "error", err.Error())
				}
				if err := safeCreateIndex(tx, "access_ticket", "idx_access_ticket_expire",
					"CREATE INDEX IF NOT EXISTS idx_access_ticket_expire ON access_ticket (expire_time)"); err != nil {
					zlog.Warn("创建索引 idx_access_ticket_expire 失败", "error", err.Error())
				}
				zlog.Info("统一访问认证表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608040001: 删除统一访问认证表")
				return tx.Migrator().DropTable(&model.AccessTicket{}, &model.AccessToken{},
					&model.AccessSession{}, &model.AccessConfig{}, &model.AccessAccount{})
			},
		},
		// 迁移: 站点表增加 access_json 列（站点级三态 + 路径白名单）
		// 只改结构体不写迁移的话，存量 MySQL 库会直接报 1054 Unknown column。
		{
			ID: "202608040004_add_hosts_access_json",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608040004: 为 hosts 表添加 access_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "access_json") {
					zlog.Info("access_json 字段已存在，跳过")
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "AccessJSON"); err != nil {
					return fmt.Errorf("添加 hosts.access_json 字段失败: %w", err)
				}
				// 不回填任何值：空字符串经 model.ParseAccessConfig 解析即为 Mode=0(继承全局)，
				// 而全局总开关默认关闭，所以存量站点升级后行为完全不变。
				zlog.Info("hosts.access_json 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608040004: 删除 hosts.access_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "AccessJSON") {
					if err := tx.Migrator().DropColumn(&model.Hosts{}, "AccessJSON"); err != nil {
						zlog.Warn("删除字段失败", "error", err.Error())
					}
				}
				return nil
			},
		},
		// 迁移: 通知订阅表增加频控与模板列（issue #822 通知精细化配置）
		// 全部留空 => 继承全局默认 => 与升级前行为一致，所以不需要任何数据回填。
		{
			ID: "202608050001_add_notify_subscription_throttle",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608050001: 为 notify_subscription 表添加频控与模板字段")
				cols := []struct{ column, field string }{
					{"throttle_mode", "ThrottleMode"},
					{"throttle_json", "ThrottleJSON"},
					{"title_template", "TitleTemplate"},
					{"content_template", "ContentTemplate"},
				}
				for _, c := range cols {
					if tx.Migrator().HasColumn(&model.NotifySubscription{}, c.column) {
						zlog.Info("字段已存在，跳过", "column", c.column)
						continue
					}
					if err := tx.Migrator().AddColumn(&model.NotifySubscription{}, c.field); err != nil {
						return fmt.Errorf("添加 notify_subscription.%s 字段失败: %w", c.column, err)
					}
				}
				zlog.Info("notify_subscription 频控与模板字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608050001: 删除 notify_subscription 频控与模板字段")
				for _, field := range []string{"ThrottleMode", "ThrottleJSON", "TitleTemplate", "ContentTemplate"} {
					if tx.Migrator().HasColumn(&model.NotifySubscription{}, field) {
						if err := tx.Migrator().DropColumn(&model.NotifySubscription{}, field); err != nil {
							zlog.Warn("删除字段失败", "field", field, "error", err.Error())
						}
					}
				}
				return nil
			},
		},
		// 迁移: 账号表增加上次登录信息列（登录后提示「本次IP/归属地，与上次是否一致」）
		// 三列都留空 => 首次登录判定 => 只提示本次信息不报"不一致"，存量账号升级后不会被误报异地登录。
		{
			ID: "202608060001_add_account_last_login",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608060001: 为 account 表添加上次登录信息字段")
				cols := []struct{ column, field string }{
					{"last_login_ip", "LastLoginIp"},
					{"last_login_area", "LastLoginArea"},
					{"last_login_time", "LastLoginTime"},
				}
				for _, c := range cols {
					if tx.Migrator().HasColumn(&model.Account{}, c.column) {
						zlog.Info("字段已存在，跳过", "column", c.column)
						continue
					}
					if err := tx.Migrator().AddColumn(&model.Account{}, c.field); err != nil {
						return fmt.Errorf("添加 account.%s 字段失败: %w", c.column, err)
					}
				}
				zlog.Info("account 上次登录信息字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608060001: 删除 account 上次登录信息字段")
				for _, field := range []string{"LastLoginIp", "LastLoginArea", "LastLoginTime"} {
					if tx.Migrator().HasColumn(&model.Account{}, field) {
						if err := tx.Migrator().DropColumn(&model.Account{}, field); err != nil {
							zlog.Warn("删除字段失败", "field", field, "error", err.Error())
						}
					}
				}
				return nil
			},
		},
		// 迁移: 主机防爆破(SSH/RDP)三张表 —— 封禁账本 / 攻击者档案 / 阶梯配置
		// 阶梯默认播种 5 级(5分→15分→60分→1天→永久)，用户可在页面上增删改。
		{
			ID: "202608070002_add_host_guard_tables",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608070002: 创建主机防爆破相关表")
				if err := tx.AutoMigrate(
					&model.HostGuardBan{},
					&model.HostGuardOffender{},
					&model.HostGuardBanLadder{},
				); err != nil {
					return fmt.Errorf("创建主机防爆破表失败: %w", err)
				}

				// (status, expire_time)：解封任务每分钟按这两列查，单列索引各只覆盖一半谓词
				if err := safeCreateIndex(tx, "host_guard_ban", "idx_hgb_status_expire",
					"CREATE INDEX IF NOT EXISTS idx_hgb_status_expire ON host_guard_ban(status, expire_time)"); err != nil {
					zlog.Warn("创建索引 idx_hgb_status_expire 失败", "error", err.Error())
				}
				// (ip, status)：判断某IP当前是否已被封
				if err := safeCreateIndex(tx, "host_guard_ban", "idx_hgb_ip_status",
					"CREATE INDEX IF NOT EXISTS idx_hgb_ip_status ON host_guard_ban(ip, status)"); err != nil {
					zlog.Warn("创建索引 idx_hgb_ip_status 失败", "error", err.Error())
				}
				// (start_time)：封禁列表按时间倒序分页
				if err := safeCreateIndex(tx, "host_guard_ban", "idx_hgb_start_time",
					"CREATE INDEX IF NOT EXISTS idx_hgb_start_time ON host_guard_ban(start_time)"); err != nil {
					zlog.Warn("创建索引 idx_hgb_start_time 失败", "error", err.Error())
				}
				// 档案按 IP 查(阶梯决策每次封禁都要查一次，必须走索引)
				if err := safeCreateIndex(tx, "host_guard_offender", "idx_hgo_ip",
					"CREATE INDEX IF NOT EXISTS idx_hgo_ip ON host_guard_offender(ip)"); err != nil {
					zlog.Warn("创建索引 idx_hgo_ip 失败", "error", err.Error())
				}

				// 播种默认阶梯：先计数，避免重复执行(老库回滚重跑时)把阶梯播成两份
				var count int64
				tx.Model(&model.HostGuardBanLadder{}).Count(&count)
				if count > 0 {
					zlog.Info("封禁阶梯已存在，跳过播种", "count", count)
					return nil
				}
				for _, ladder := range model.DefaultBanLadders() {
					ladder.BaseOrm = baseorm.BaseOrm{
						Id:          uuid.GenUUID(),
						USER_CODE:   global.GWAF_USER_CODE,
						Tenant_ID:   global.GWAF_TENANT_ID,
						CREATE_TIME: customtype.JsonTime(time.Now()),
						UPDATE_TIME: customtype.JsonTime(time.Now()),
					}
					if err := tx.Create(&ladder).Error; err != nil {
						return fmt.Errorf("播种封禁阶梯(第%d级)失败: %w", ladder.Level, err)
					}
				}
				zlog.Info("主机防爆破表创建成功，默认阶梯已播种")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608070002: 删除主机防爆破相关表")
				return tx.Migrator().DropTable(
					&model.HostGuardBan{},
					&model.HostGuardOffender{},
					&model.HostGuardBanLadder{},
				)
			},
		},
		// 迁移: 修正 http3 / http3_bbr 两个配置项的展示元数据(item_type/options/remarks)。
		// updateConfigIntItem 只在【行不存在】时插入，永远不会更新已存在行的备注，
		// 老用户看到的还是「是否启用http3（1启用 0关闭）」，看不出还需要 SSL + 放行 UDP 端口(issue #916)。
		{
			ID: "202608080001_update_http3_config_meta",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608080001: 更新 http3/http3_bbr 配置项说明")
				fixes := []struct {
					item       string
					oldRemarks string
					newRemarks string
					options    string
				}{
					{
						item:       "http3",
						oldRemarks: "是否启用http3（1启用 0关闭）",
						newRemarks: "是否启用HTTP/3(QUIC)。生效前提：①站点必须开启SSL（HTTP/3 只跑在 TLS 上，非HTTPS端口不会监听UDP）；②必须在防火墙/安全组放行对应的【UDP】端口（如 443/udp）。开启后立即生效、无需重启；浏览器通过响应头 Alt-Svc 升级到 h3",
						options:    "0|关闭,1|开启",
					},
					{
						item:       "http3_bbr",
						oldRemarks: "配置http3是否用BBR(默认NewReno)",
						newRemarks: "HTTP/3 拥塞控制算法：0=NewReno(默认) 1=BBR。仅在已启用 HTTP/3 时有意义，修改后会自动重建 QUIC 监听",
						options:    "0|NewReno,1|BBR",
					},
				}
				for _, f := range fixes {
					// 只覆盖仍是出厂默认备注(或为空)的行，避免把用户自己改过的备注冲掉；value 一律不动。
					// 用裸 Exec 绕开租户 query callback(同 patch_sql.go)；item 是固定字面量，无注入面。
					if err := tx.Exec(
						"UPDATE system_configs SET item_type = ?, options = ?, remarks = ? WHERE item = ? AND (remarks = ? OR remarks IS NULL OR remarks = '')",
						"options", f.options, f.newRemarks, f.item, f.oldRemarks).Error; err != nil {
						zlog.Warn("更新配置项说明失败", "item", f.item, "error", err.Error())
					}
				}
				zlog.Info("http3 配置项说明更新完成")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				// 纯展示元数据，不影响功能，无需回滚
				return nil
			},
		},
		// 迁移: 威胁情报渠道表增加"已落地快照"列（落地态与内容态分离）
		//
		// 背景：原先只有内容 sha（threat_ip_snapshot.Sha256），它同时承担了"内容变没变"和
		// "落地成功没有"两个语义。Windows 上一次全量重建是几十次独立 netsh 调用，中途失败会
		// 留下半截规则，而快照 sha 已经先落库了 —— 下次同步按"内容无变化"早退，永远不再落地，
		// 页面却显示 ok。分出 landed_sha 后，判据变成"内容没变且落地态==内容态"才跳过。
		//
		// 两列留空 => 存量渠道首次同步/对账时会被判定为"落地态未知"，从而做一次覆盖式重建，
		// 正好把升级前可能残留的半截/重复规则一次性修正，不需要额外的数据回填。
		{
			ID: "202608100001_add_threat_ip_channel_landed",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608100001: 为 threat_ip_channel 表添加已落地快照字段")
				cols := []struct{ column, field string }{
					{"landed_sha", "LandedSha"},
					{"landed_count", "LandedCount"},
				}
				for _, c := range cols {
					if tx.Migrator().HasColumn(&model.ThreatIPChannel{}, c.column) {
						zlog.Info("字段已存在，跳过", "column", c.column)
						continue
					}
					if err := tx.Migrator().AddColumn(&model.ThreatIPChannel{}, c.field); err != nil {
						return fmt.Errorf("添加 threat_ip_channel.%s 字段失败: %w", c.column, err)
					}
				}
				zlog.Info("threat_ip_channel 已落地快照字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608100001: 删除 threat_ip_channel 已落地快照字段")
				for _, field := range []string{"LandedSha", "LandedCount"} {
					if tx.Migrator().HasColumn(&model.ThreatIPChannel{}, field) {
						if err := tx.Migrator().DropColumn(&model.ThreatIPChannel{}, field); err != nil {
							zlog.Warn("删除字段失败", "field", field, "error", err.Error())
						}
					}
				}
				return nil
			},
		},
		// 迁移: 创建威胁情报误报排除名单表
		//
		// 订阅源是全量快照且每周期整份覆盖，用户手工从防火墙删掉的条目下次同步就回来；
		// 系统层又是内核丢包，WAF 白名单救不了。所以误报需要一份"每次同步/对账都重新应用"
		// 的本地排除声明，见 SamWafTechDoc/威胁IP库同步/SamWaf-威胁情报IP误报排除-设计文档.md
		{
			ID: "202608110001_add_threat_ip_exclude_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608110001: 创建威胁情报误报排除名单表")
				if err := tx.AutoMigrate(&model.ThreatIPExclude{}); err != nil {
					return fmt.Errorf("创建威胁情报排除名单表失败: %w", err)
				}
				zlog.Info("威胁情报误报排除名单表创建成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608110001: 删除威胁情报误报排除名单表")
				return tx.Migrator().DropTable(&model.ThreatIPExclude{})
			},
		},
		// 迁移: 为 blocking_page 表添加 content_priority 字段（模版/后端内容优先级）
		//
		// 背景：后端真实返回的 4xx/5xx 会被自定义模版整个覆盖，接口的 JSON 错误详情丢失（gitee issue IK8KA7）。
		// 新增该字段让用户按页面选择"优先自定义模版"（默认，等同历史行为）或"优先后端响应"。
		// 空值即默认值，老数据无需回填。
		{
			ID: "202608140001_add_blocking_page_content_priority",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608140001: 为 blocking_page 表添加 content_priority 字段")
				if tx.Migrator().HasColumn(&model.BlockingPage{}, "content_priority") {
					zlog.Info("content_priority 字段已存在，跳过添加")
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.BlockingPage{}, "content_priority"); err != nil {
					return fmt.Errorf("添加 content_priority 字段失败: %w", err)
				}
				zlog.Info("content_priority 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608140001: 删除 blocking_page 表的 content_priority 字段")
				if tx.Migrator().HasColumn(&model.BlockingPage{}, "content_priority") {
					return tx.Migrator().DropColumn(&model.BlockingPage{}, "content_priority")
				}
				return nil
			},
		},
		// 迁移: 为 ssl_config 表添加证书导出(落盘)三列
		//
		// 背景：issue #929，SamWaf 申请/续期成功后把证书同步成实体文件，供 nginx 等
		// 外部程序使用。原有的 cert_path/key_path 是「读入」方向，不能复用（复用会把用户的
		// 源文件反向覆盖掉），所以新增独立的导出路径列。留空即不导出，老数据无需回填。
		{
			ID: "202608150001_add_ssl_config_export_columns",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608150001: 为 ssl_config 表添加证书导出字段")
				// 列名 -> 结构体字段名（AddColumn 用字段名更稳，HasColumn 用列名）
				cols := []struct{ column, field string }{
					{"export_cert_path", "ExportCertPath"},
					{"export_key_path", "ExportKeyPath"},
					{"export_status", "ExportStatus"},
				}
				for _, c := range cols {
					if tx.Migrator().HasColumn(&model.SslConfig{}, c.column) {
						continue
					}
					if err := tx.Migrator().AddColumn(&model.SslConfig{}, c.field); err != nil {
						return fmt.Errorf("添加 ssl_config.%s 字段失败: %w", c.column, err)
					}
				}
				zlog.Info("ssl_config 证书导出字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608150001: 删除 ssl_config 表的证书导出字段")
				for _, f := range []string{"ExportCertPath", "ExportKeyPath", "ExportStatus"} {
					if tx.Migrator().HasColumn(&model.SslConfig{}, f) {
						if err := tx.Migrator().DropColumn(&model.SslConfig{}, f); err != nil {
							zlog.Warn("删除字段失败", "error", err.Error())
						}
					}
				}
				return nil
			},
		},
		// 迁移: 为 hosts 表添加 is_enable_response_buffering 字段（响应缓冲，1开启/0关闭，默认1）
		{
			ID: "202608170001_add_hosts_is_enable_response_buffering",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608170001: 为 hosts 表添加 is_enable_response_buffering 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "is_enable_response_buffering") {
					zlog.Info("is_enable_response_buffering 字段已存在，跳过添加")
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "IsEnableResponseBuffering"); err != nil {
					return fmt.Errorf("添加 is_enable_response_buffering 字段失败: %w", err)
				}
				// 存量站点回填 1（=开启响应缓冲，保持现状；AddColumn 后常见默认 0，需一并纠正）
				if err := tx.Exec("UPDATE hosts SET is_enable_response_buffering = 1 WHERE is_enable_response_buffering IS NULL OR is_enable_response_buffering = 0").Error; err != nil {
					zlog.Warn("回填 is_enable_response_buffering 默认值失败", "error", err.Error())
				}
				zlog.Info("is_enable_response_buffering 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608170001: 删除 hosts 表的 is_enable_response_buffering 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "is_enable_response_buffering") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "is_enable_response_buffering")
				}
				return nil
			},
		},
		// 迁移: 创建升级须知记录表（升级后在产品内提示本次变更与建议操作）
		{
			ID: "202608220001_add_upgrade_notice_record_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608220001: 创建升级须知记录表")
				if err := tx.AutoMigrate(&model.UpgradeNoticeRecord{}); err != nil {
					return fmt.Errorf("创建升级须知记录表失败: %w", err)
				}
				// notice_id 唯一：同一条须知跨多次重启只生成一次，用户处理过的状态不会被覆盖
				if err := safeCreateIndex(tx, "upgrade_notice_record", "uni_upgrade_notice_id",
					"CREATE UNIQUE INDEX IF NOT EXISTS uni_upgrade_notice_id ON upgrade_notice_record(notice_id, user_code, tenant_id)"); err != nil {
					zlog.Warn("创建索引 uni_upgrade_notice_id 失败", "error", err.Error())
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608220001: 删除升级须知记录表")
				return tx.Migrator().DropTable(&model.UpgradeNoticeRecord{})
			},
		},
		// 迁移: 删除中心管控客户端表。
		// 中心管控功能已整体下架（该链路从未接通，正常部署下此表始终为空），
		// 相关路由/中间件/服务已删除，表随之删除，不留无人读取的残留数据。
		{
			ID: "202608240002_drop_centers_table",
			Migrate: func(tx *gorm.DB) error {
				if !tx.Migrator().HasTable("centers") {
					return nil
				}
				// 正常部署下这张表应当是空的（客户端自注册从未接通）。
				// 非空则记一条，让运维知道曾有过写入，数据随功能一并清除。
				var cnt int64
				if err := tx.Table("centers").Count(&cnt).Error; err == nil && cnt > 0 {
					zlog.Warn(fmt.Sprintf("迁移 202608240002: centers 表存在 %d 条记录，随中心管控功能一并清除", cnt))
				}
				zlog.Info("迁移 202608240002: 删除中心管控客户端表")
				return tx.Migrator().DropTable("centers")
			},
			Rollback: func(tx *gorm.DB) error {
				// 功能已下架，模型也已删除，无法重建，回滚为空操作
				return nil
			},
		},
		// 迁移: 清掉中心管控留在系统配置表里的两项。
		// gwaf_center_enable / gwaf_center_url 随功能下架已无任何读取方，留着只会在
		// 「系统配置」里显示成一对改了也不起作用的开关，将来重做多节点管控时也不该
		// 沿用这两个键（设计完全不同），直接删干净避免歧义。
		{
			ID: "202608240003_remove_center_system_configs",
			Migrate: func(tx *gorm.DB) error {
				if !tx.Migrator().HasTable(&model.SystemConfig{}) {
					return nil
				}
				zlog.Info("迁移 202608240003: 删除中心管控遗留系统配置项")
				return tx.Where("item IN ?", []string{"gwaf_center_enable", "gwaf_center_url"}).
					Delete(&model.SystemConfig{}).Error
			},
			Rollback: func(tx *gorm.DB) error {
				// 功能已下架，不重建这两个配置项
				return nil
			},
		},
		// 迁移: 创建网站分组表并为 hosts 表添加 group_code 字段。
		// 分组只是管理端的组织与筛选维度，不承载防护配置；存量站点 group_code 留空即「未分组」，行为与升级前一致。
		{
			ID: "202608280001_add_host_group",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608280001: 创建网站分组表并为 hosts 添加 group_code 字段")
				if err := tx.AutoMigrate(&model.HostGroup{}); err != nil {
					return fmt.Errorf("创建网站分组表失败: %w", err)
				}
				if tx.Migrator().HasColumn(&model.Hosts{}, "group_code") {
					zlog.Info("group_code 字段已存在，跳过添加")
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "GroupCode"); err != nil {
					return fmt.Errorf("添加 group_code 字段失败: %w", err)
				}
				zlog.Info("group_code 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608280001: 删除 group_code 字段与网站分组表")
				if tx.Migrator().HasColumn(&model.Hosts{}, "group_code") {
					if err := tx.Migrator().DropColumn(&model.Hosts{}, "group_code"); err != nil {
						return err
					}
				}
				return tx.Migrator().DropTable(&model.HostGroup{})
			},
		},
		// 迁移: 为 hosts 表添加 port_listens_json 字段（端口监听表，issue #955）
		// 只加列不回填：空值 = 按老规则派生，存量站点行为逐字节不变（见 utils.ResolveHostListens）
		{
			ID: "202608290001_add_hosts_port_listens_json",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608290001: 为 hosts 表添加 port_listens_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "port_listens_json") {
					zlog.Info("port_listens_json 字段已存在，跳过添加")
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "PortListensJSON"); err != nil {
					return fmt.Errorf("添加 port_listens_json 字段失败: %w", err)
				}
				zlog.Info("port_listens_json 字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608290001: 删除 hosts 表的 port_listens_json 字段")
				if tx.Migrator().HasColumn(&model.Hosts{}, "port_listens_json") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "PortListensJSON")
				}
				return nil
			},
		},
		// 迁移: 创建 CC 多规则表，并把旧的单条 AntiCC 配置逐条转成等价规则
		// 转换刻意保留旧行为（全部请求口径、全站作用域、原限流算法），升级后防护效果不变；
		// 更合理的新默认值只作用于之后新建的规则。
		{
			ID: "202608310001_add_anti_cc_rules",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202608310001: 创建CC多规则表并转换存量配置")
				if err := tx.AutoMigrate(&model.AntiCCRule{}); err != nil {
					return fmt.Errorf("创建CC多规则表失败: %w", err)
				}

				var olds []model.AntiCC
				if err := tx.Find(&olds).Error; err != nil {
					return fmt.Errorf("读取存量CC配置失败: %w", err)
				}
				converted := 0
				for _, old := range olds {
					if old.Id == "" || old.HostCode == "" {
						continue
					}
					// 同一网站已有转换结果就跳过，保证迁移可重复执行
					var exist int64
					if err := tx.Model(&model.AntiCCRule{}).
						Where("host_code = ?", old.HostCode).Count(&exist).Error; err != nil {
						return fmt.Errorf("检查CC规则是否已存在失败: %w", err)
					}
					if exist > 0 {
						continue
					}
					if err := tx.Create(buildRuleFromLegacyAntiCC(old)).Error; err != nil {
						return fmt.Errorf("转换CC配置失败(host_code=%s): %w", old.HostCode, err)
					}
					converted++
				}
				zlog.Info(fmt.Sprintf("CC多规则表创建完成，存量配置转换 %d 条", converted))
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202608310001: 删除CC多规则表")
				return tx.Migrator().DropTable(&model.AntiCCRule{})
			},
		},
		{
			ID: "202609010001_add_anti_cc_rule_code",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202609010001: CC规则补充短码列")
				if !tx.Migrator().HasColumn(&model.AntiCCRule{}, "rule_code") {
					if err := tx.Migrator().AddColumn(&model.AntiCCRule{}, "rule_code"); err != nil {
						return fmt.Errorf("新增CC规则短码列失败: %w", err)
					}
				}
				// 存量规则逐条补码：短码要唯一，不能一条 UPDATE 批量填同一个值
				var olds []model.AntiCCRule
				if err := tx.Where("rule_code IS NULL OR rule_code = ''").Find(&olds).Error; err != nil {
					return fmt.Errorf("读取待补码的CC规则失败: %w", err)
				}
				used := map[string]bool{}
				var exists []string
				tx.Model(&model.AntiCCRule{}).Where("rule_code <> ''").Pluck("rule_code", &exists)
				for _, c := range exists {
					used[c] = true
				}
				for _, rule := range olds {
					code := ""
					for i := 0; i < 8; i++ {
						c := model.GenCCRuleCode()
						if !used[c] {
							code = c
							break
						}
					}
					if code == "" {
						code = "CC-" + rule.Id[:6]
					}
					used[code] = true
					if err := tx.Model(&model.AntiCCRule{}).Where("id = ?", rule.Id).
						Update("rule_code", code).Error; err != nil {
						return fmt.Errorf("补充CC规则短码失败(id=%s): %w", rule.Id, err)
					}
				}
				zlog.Info(fmt.Sprintf("CC规则短码补充完成，共 %d 条", len(olds)))
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202609010001: 删除CC规则短码列")
				if !tx.Migrator().HasColumn(&model.AntiCCRule{}, "rule_code") {
					return nil
				}
				return tx.Migrator().DropColumn(&model.AntiCCRule{}, "rule_code")
			},
		},
		{
			ID: "202609010002_add_anti_cc_rule_bot_exempt",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202609010002: CC规则新增已验证爬虫豁免开关")
				if !tx.Migrator().HasColumn(&model.AntiCCRule{}, "bot_exempt") {
					if err := tx.Migrator().AddColumn(&model.AntiCCRule{}, "bot_exempt"); err != nil {
						return fmt.Errorf("新增CC规则爬虫豁免列失败: %w", err)
					}
				}
				// 存量规则一律置 0（不豁免），保持升级前的防护行为不变；
				// 新默认值只作用于之后新建的规则。
				if err := tx.Model(&model.AntiCCRule{}).
					Where("bot_exempt IS NULL").Update("bot_exempt", 0).Error; err != nil {
					return fmt.Errorf("初始化CC规则爬虫豁免列失败: %w", err)
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202609010002: 删除CC规则爬虫豁免列")
				if !tx.Migrator().HasColumn(&model.AntiCCRule{}, "bot_exempt") {
					return nil
				}
				return tx.Migrator().DropColumn(&model.AntiCCRule{}, "bot_exempt")
			},
		},
		{
			ID: "202609020001_add_hosts_emergency_mode",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202609020001: 网站新增紧急模式开关与到期时间")
				cols := map[string]string{"emergency_mode": "EmergencyMode", "emergency_until": "EmergencyUntil"}
				for col, field := range cols {
					if tx.Migrator().HasColumn(&model.Hosts{}, col) {
						continue
					}
					if err := tx.Migrator().AddColumn(&model.Hosts{}, field); err != nil {
						return fmt.Errorf("新增网站紧急模式列 %s 失败: %w", col, err)
					}
				}
				// 存量站点一律置关。这个开关会让全部访客多走一道人机验证，
				// 升级顺带把它打开等于静默改变每个站点的访问体验。
				if err := tx.Model(&model.Hosts{}).
					Where("emergency_mode IS NULL").Update("emergency_mode", 0).Error; err != nil {
					return fmt.Errorf("初始化网站紧急模式列失败: %w", err)
				}
				if err := tx.Model(&model.Hosts{}).
					Where("emergency_until IS NULL").Update("emergency_until", 0).Error; err != nil {
					return fmt.Errorf("初始化网站紧急模式到期列失败: %w", err)
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202609020001: 删除网站紧急模式列")
				for col, field := range map[string]string{"emergency_mode": "EmergencyMode", "emergency_until": "EmergencyUntil"} {
					if !tx.Migrator().HasColumn(&model.Hosts{}, col) {
						continue
					}
					if err := tx.Migrator().DropColumn(&model.Hosts{}, field); err != nil {
						return err
					}
				}
				return nil
			},
		},
		{
			ID: "202609040001_add_hosts_http_auth_json",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202609040001: 网站密码访问新增会话时效配置列")
				if !tx.Migrator().HasColumn(&model.Hosts{}, "http_auth_json") {
					if err := tx.Migrator().AddColumn(&model.Hosts{}, "HttpAuthJSON"); err != nil {
						return fmt.Errorf("新增网站密码访问时效配置列失败: %w", err)
					}
				}
				// 存量站点留空即可：DecodeHttpAuthConfig 对空值的解析结果就是改造前的行为
				// （24 小时有效期 + 绑定登录 IP），不需要也不应该在这里回填具体数值。
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202609040001: 删除网站密码访问会话时效配置列")
				if tx.Migrator().HasColumn(&model.Hosts{}, "http_auth_json") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "HttpAuthJSON")
				}
				return nil
			},
		},
		{
			ID: "202609040002_add_http_auth_session",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202609040002: 新增网站密码访问会话表")
				return tx.AutoMigrate(&model.HttpAuthSession{})
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202609040002: 删除网站密码访问会话表")
				return tx.Migrator().DropTable(&model.HttpAuthSession{})
			},
		},
		// 迁移: access_config 表增加跨源(CORS)四列。
		// access_config 是 202608040001 用 AutoMigrate 一次性建的，存量库不会自动跟着结构体加列，
		// 只改结构体的话存量 MySQL 库会直接报 1054 Unknown column。
		// 四列全空即「不启用」，存量站点行为完全不变。
		{
			ID: "202609060001_add_access_config_cors",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202609060001: 为 access_config 表添加跨源(CORS)字段")
				cols := []struct {
					col   string
					field string
				}{
					{"cors_allow_origins", "CorsAllowOrigins"},
					{"cors_allow_methods", "CorsAllowMethods"},
					{"cors_allow_headers", "CorsAllowHeaders"},
					{"cors_max_age", "CorsMaxAge"},
				}
				for _, c := range cols {
					if tx.Migrator().HasColumn(&model.AccessConfig{}, c.col) {
						continue
					}
					if err := tx.Migrator().AddColumn(&model.AccessConfig{}, c.field); err != nil {
						return fmt.Errorf("添加 access_config.%s 失败: %w", c.col, err)
					}
				}
				zlog.Info("access_config 跨源字段添加成功")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202609060001: 删除 access_config 跨源字段")
				for _, col := range []string{"cors_allow_origins", "cors_allow_methods",
					"cors_allow_headers", "cors_max_age"} {
					if !tx.Migrator().HasColumn(&model.AccessConfig{}, col) {
						continue
					}
					if err := tx.Migrator().DropColumn(&model.AccessConfig{}, col); err != nil {
						return err
					}
				}
				return nil
			},
		},
		// 迁移: 创建重点 IP 观察名单表（命中后该 IP 的请求全量留痕）
		{
			ID: "202609180002_add_ip_watchlist",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202609180002: 创建 ip_watchlist 表（重点IP观察名单）")
				if err := tx.AutoMigrate(&model.IPWatchlist{}); err != nil {
					return fmt.Errorf("创建 ip_watchlist 表失败: %w", err)
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202609180002: 删除 ip_watchlist 表")
				return tx.Migrator().DropTable(&model.IPWatchlist{})
			},
		},
		// 迁移: 网站表新增「排除记录日志的IP」清单列（M6 H1，全局级清单走系统配置 exclude_ip_log）
		{
			ID: "202609210001_add_hosts_exclude_ip_log",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202609210001: 网站新增排除记录日志的IP清单列")
				if tx.Migrator().HasColumn(&model.Hosts{}, "EXCLUDE_IP_LOG") {
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.Hosts{}, "EXCLUDE_IP_LOG"); err != nil {
					return fmt.Errorf("新增网站排除IP列失败: %w", err)
				}
				zlog.Info("迁移 202609210001: 完成")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202609210001: 删除网站排除记录日志的IP清单列")
				if tx.Migrator().HasColumn(&model.Hosts{}, "EXCLUDE_IP_LOG") {
					return tx.Migrator().DropColumn(&model.Hosts{}, "EXCLUDE_IP_LOG")
				}
				return nil
			},
		},
		// 迁移: 日志分片表新增周期键列（M3 E1/E2，按时间周期切分区；旧的按体积分片该列为空）
		{
			ID: "202609240001_add_share_dbs_period_key",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202609240001: 日志分片新增周期键列")
				if tx.Migrator().HasColumn(&model.ShareDb{}, "PeriodKey") {
					return nil
				}
				if err := tx.Migrator().AddColumn(&model.ShareDb{}, "PeriodKey"); err != nil {
					return fmt.Errorf("新增分片周期键列失败: %w", err)
				}
				zlog.Info("迁移 202609240001: 完成")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				if !tx.Migrator().HasColumn(&model.ShareDb{}, "PeriodKey") {
					return nil
				}
				return tx.Migrator().DropColumn(&model.ShareDb{}, "PeriodKey")
			},
		},
		// 迁移: 清理所属站点已不存在的新版CC规则。
		// 引擎按站点加载规则，这类记录没有任何消费方，留着只会把列表统计数抬高
		{
			ID: "202610130001_clean_orphan_anti_cc_rules",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202610130001: 清理无对应站点的新版CC规则")
				subQuery := tx.Model(&model.Hosts{}).Select("CODE").Where("CODE <> ''")
				res := tx.Where("host_code NOT IN (?)", subQuery).Delete(&model.AntiCCRule{})
				if res.Error != nil {
					return fmt.Errorf("清理无对应站点的CC规则失败: %w", res.Error)
				}
				if res.RowsAffected > 0 {
					zlog.Info(fmt.Sprintf("迁移 202610130001: 清除 %d 条无对应站点的CC规则", res.RowsAffected))
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				// 数据清除类迁移，回滚为空操作
				return nil
			},
		},
		// 迁移: 四类名单表（IP/URL 黑白名单）新增条目级启用开关列。
		// 存量行回填 1（启用），升级前后生效行为不变
		{
			ID: "202610210001_add_list_entry_is_enable",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202610210001: 四类名单表新增条目启用开关列")
				type listCol struct {
					model any
					field string
					col   string
				}
				cols := []listCol{
					{&model.IPAllowList{}, "IsEnable", "is_enable"},
					{&model.URLAllowList{}, "IsEnable", "is_enable"},
					{&model.IPBlockList{}, "IsEnable", "is_enable"},
					{&model.URLBlockList{}, "IsEnable", "is_enable"},
				}
				for _, c := range cols {
					if tx.Migrator().HasColumn(c.model, c.col) {
						continue
					}
					if err := tx.Migrator().AddColumn(c.model, c.field); err != nil {
						return fmt.Errorf("新增名单条目启用列失败: %w", err)
					}
				}
				// 只回填 NULL：0 是「用户主动停用」的合法值，不能动
				for _, c := range cols {
					if err := tx.Model(c.model).Where("is_enable IS NULL").Update("is_enable", 1).Error; err != nil {
						return fmt.Errorf("回填名单条目启用默认值失败: %w", err)
					}
				}
				zlog.Info("迁移 202610210001: 完成")
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				zlog.Info("回滚 202610210001: 删除四类名单表的条目启用开关列")
				// 注意：删列即丢弃开关状态——用户停用过的条目回滚后回到「全部生效」，
				// 再升级也不会恢复停用标记
				for _, m := range []any{&model.IPAllowList{}, &model.URLAllowList{}, &model.IPBlockList{}, &model.URLBlockList{}} {
					if tx.Migrator().HasColumn(m, "is_enable") {
						if err := tx.Migrator().DropColumn(m, "is_enable"); err != nil {
							return err
						}
					}
				}
				return nil
			},
		},
		{
			ID: "202610290001_add_log_export_task",
			Migrate: func(tx *gorm.DB) error {
				return tx.AutoMigrate(&model.LogExportTask{})
			},
			Rollback: func(tx *gorm.DB) error {
				return tx.Migrator().DropTable(&model.LogExportTask{})
			},
		},
		{
			ID: "202611040001_add_oplatform_key_local_only",
			Migrate: func(tx *gorm.DB) error {
				if !tx.Migrator().HasColumn(&model.OPlatformKey{}, "local_only") {
					if err := tx.Migrator().AddColumn(&model.OPlatformKey{}, "LocalOnly"); err != nil {
						return fmt.Errorf("新增本机 API Key 标记列失败: %w", err)
					}
				}
				return tx.Model(&model.OPlatformKey{}).Where("local_only IS NULL").Update("local_only", 0).Error
			},
			Rollback: func(tx *gorm.DB) error {
				if !tx.Migrator().HasColumn(&model.OPlatformKey{}, "local_only") {
					return nil
				}
				return tx.Migrator().DropColumn(&model.OPlatformKey{}, "LocalOnly")
			},
		},
		{
			ID: "202611120001_add_security_report",
			Migrate: func(tx *gorm.DB) error {
				return tx.AutoMigrate(&model.SecurityReportSettings{}, &model.SecurityReportTask{})
			},
			Rollback: func(tx *gorm.DB) error {
				return tx.Migrator().DropTable(&model.SecurityReportTask{}, &model.SecurityReportSettings{})
			},
		},
		{
			ID:      "202611190001_add_tunnel_access_protection",
			Migrate: addTunnelProtectionColumns,
			// 保留配置，旧版本忽略这两个字段。
			Rollback: func(*gorm.DB) error { return nil },
		},
		{
			ID:      "202611280001_dedup_and_unique_notify_subscriptions",
			Migrate: dedupAndUniqueNotifySubscriptions,
			Rollback: func(tx *gorm.DB) error {
				return safeDropIndex(tx, "notify_subscriptions", "uni_notify_sub_tenant_user_ch_type")
			},
		},
		{
			ID: "202610300001_add_log_export_task_user_code",
			Migrate: func(tx *gorm.DB) error {
				if !tx.Migrator().HasTable(&model.LogExportTask{}) {
					return nil
				}
				if !tx.Migrator().HasColumn(&model.LogExportTask{}, "user_code") {
					if err := tx.Migrator().AddColumn(&model.LogExportTask{}, "UserCode"); err != nil {
						return fmt.Errorf("新增 log_export_task.user_code 列失败: %w", err)
					}
				}
				if global.GWAF_USER_CODE != "" {
					if err := tx.Model(&model.LogExportTask{}).
						Where("user_code IS NULL OR user_code = ''").
						Update("user_code", global.GWAF_USER_CODE).Error; err != nil {
						return fmt.Errorf("回填 log_export_task.user_code 失败: %w", err)
					}
				}
				return nil
			},
			Rollback: func(*gorm.DB) error { return nil },
		},
		// 实时安全动态监测与通知联动策略表
		{
			ID: "202612210001_create_live_incident_policy_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202612210001: 创建实时安全动态策略表")
				if err := tx.AutoMigrate(&model.LiveIncidentPolicy{}); err != nil {
					return fmt.Errorf("创建 live_incident_policies 表失败: %w", err)
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				return tx.Migrator().DropTable(&model.LiveIncidentPolicy{})
			},
		},
		// 预置 live_incidents 的统计库数据保留策略
		{
			ID: "202612210002_seed_live_incidents_retention_policy",
			Migrate: func(tx *gorm.DB) error {
				if err := tx.AutoMigrate(&model.DataRetentionPolicy{}); err != nil {
					return fmt.Errorf("确保 data_retention_policies 表失败: %w", err)
				}
				var count int64
				tx.Model(&model.DataRetentionPolicy{}).Where("table_name = ?", "live_incidents").Count(&count)
				if count == 0 {
					now := customtype.JsonTime(time.Now())
					policy := model.DataRetentionPolicy{
						BaseOrm: baseorm.BaseOrm{
							Id:          uuid.GenUUID(),
							USER_CODE:   global.GWAF_USER_CODE,
							Tenant_ID:   global.GWAF_TENANT_ID,
							CREATE_TIME: now,
							UPDATE_TIME: now,
						},
						TableName:     "live_incidents",
						DbType:        "stats",
						RetainDays:    90,
						RetainRows:    50000,
						DayField:      "create_time",
						DayFieldType:  "datetime",
						RowOrderField: "create_time",
						RowOrderDir:   "DESC",
						CleanEnabled:  0,
						Remarks:       "实时安全动态事件-按create_time判断天数,保留最新事件行",
					}
					if err := tx.Create(&policy).Error; err != nil {
						return fmt.Errorf("初始化 live_incidents 保留策略失败: %w", err)
					}
					zlog.Info("默认保留策略已创建", "table", "live_incidents")
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				return tx.Where("table_name = ?", "live_incidents").Delete(&model.DataRetentionPolicy{}).Error
			},
		},
		// 搜索引擎爬虫库本地覆盖与自定义爬虫表
		{
			ID: "202612220001_create_bot_provider_override_table",
			Migrate: func(tx *gorm.DB) error {
				zlog.Info("迁移 202612220001: 创建搜索引擎爬虫库覆盖表 bot_provider_override")
				if err := tx.AutoMigrate(&model.BotProviderOverride{}); err != nil {
					return fmt.Errorf("创建 bot_provider_override 表失败: %w", err)
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				return tx.Migrator().DropTable(&model.BotProviderOverride{})
			},
		},
		// 路径路由规则新增传输配置 JSON 字段
		{
			ID: "202612300001_add_host_path_rule_transport_json",
			Migrate: func(tx *gorm.DB) error {
				if !tx.Migrator().HasTable(&model.HostPathRule{}) {
					return nil
				}
				if !tx.Migrator().HasColumn(&model.HostPathRule{}, "transport_json") {
					if err := tx.Migrator().AddColumn(&model.HostPathRule{}, "TransportJSON"); err != nil {
						return fmt.Errorf("新增 host_path_rules.transport_json 列失败: %w", err)
					}
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				if tx.Migrator().HasTable(&model.HostPathRule{}) && tx.Migrator().HasColumn(&model.HostPathRule{}, "transport_json") {
					return tx.Migrator().DropColumn(&model.HostPathRule{}, "TransportJSON")
				}
				return nil
			},
		},
		// 统一 live_incident_policies.bw_min_abs_mbps 列名（兼容旧版 GORM 默认推导的 bw_min_abs_m_bps 并保留原数据）
		{
			ID: "202612300002_rename_live_incident_policy_bw_column",
			Migrate: func(tx *gorm.DB) error {
				return migrateLiveIncidentPolicyBWColumn(tx)
			},
			Rollback: func(*gorm.DB) error { return nil },
		},
		// 统一 bot_provider_override.extra_cidrs 列名（兼容旧版 GORM 默认推导的 extra_c_id_rs 并保留原数据）
		{
			ID: "202612300003_rename_bot_provider_override_extra_cidrs",
			Migrate: func(tx *gorm.DB) error {
				return migrateBotProviderOverrideExtraCIDRsColumn(tx)
			},
			Rollback: func(*gorm.DB) error { return nil },
		},
		// rules 表新增 exempt_safe_bot 列（规则级自动放行已验证安全蜘蛛，存量默认 0）
		{
			ID: "202612300004_add_rules_exempt_safe_bot",
			Migrate: func(tx *gorm.DB) error {
				if tx.Migrator().HasTable(&model.Rules{}) && !tx.Migrator().HasColumn(&model.Rules{}, "exempt_safe_bot") {
					return tx.Migrator().AddColumn(&model.Rules{}, "ExemptSafeBot")
				}
				return nil
			},
			Rollback: func(tx *gorm.DB) error {
				if tx.Migrator().HasTable(&model.Rules{}) && tx.Migrator().HasColumn(&model.Rules{}, "exempt_safe_bot") {
					return tx.Migrator().DropColumn(&model.Rules{}, "ExemptSafeBot")
				}
				return nil
			},
		},
		// 通知渠道语言字段（lang）：为空表示使用系统默认语言
		{
			ID:      "202612300005_add_notify_channel_lang",
			Migrate: addNotifyChannelLangColumn,
			Rollback: func(tx *gorm.DB) error {
				if !tx.Migrator().HasTable(&model.NotifyChannel{}) ||
					!tx.Migrator().HasColumn(&model.NotifyChannel{}, "lang") {
					return nil
				}
				return tx.Migrator().DropColumn(&model.NotifyChannel{}, "lang")
			},
		},
	})

	// 执行迁移
	if err := m.Migrate(); err != nil {
		errMsg := fmt.Sprintf("core数据库迁移失败: %v", err)
		zlog.Error("迁移执行错误", "error", err.Error())
		return fmt.Errorf("%s", errMsg)
	}

	// 必需索引按“每次启动、全部迁移之后”的不变量检查，不进 gormigrate
	ensureIPTagIndexes(db, true)

	zlog.Info("core数据库迁移成功完成")
	return nil
}

// addNotifyChannelLangColumn 为通知渠道表补充 lang 列（幂等，保留存量数据）。
func addNotifyChannelLangColumn(tx *gorm.DB) error {
	if !tx.Migrator().HasTable(&model.NotifyChannel{}) {
		return nil
	}
	if tx.Migrator().HasColumn(&model.NotifyChannel{}, "lang") {
		return nil
	}
	if err := tx.Migrator().AddColumn(&model.NotifyChannel{}, "lang"); err != nil {
		return fmt.Errorf("新增 notify_channels.lang 列失败: %w", err)
	}
	// 存量渠道统一回填空串，表示跟随系统默认语言，避免 NULL 语义歧义。
	if err := tx.Model(&model.NotifyChannel{}).Where("lang IS NULL").Update("lang", "").Error; err != nil {
		return fmt.Errorf("回填 notify_channels.lang 失败: %w", err)
	}
	return nil
}

func dedupAndUniqueNotifySubscriptions(tx *gorm.DB) error {
	if !tx.Migrator().HasTable(&model.NotifySubscription{}) {
		return nil
	}

	type subRow struct {
		ID          string `gorm:"column:id"`
		TenantID    string `gorm:"column:tenant_id"`
		UserCode    string `gorm:"column:user_code"`
		ChannelID   string `gorm:"column:channel_id"`
		MessageType string `gorm:"column:message_type"`
	}
	var rows []subRow
	// 使用原生 SELECT 覆盖全部租户并由数据库比较时间列，兼容 SQLite/MySQL/PostgreSQL。
	if err := tx.Raw(`
		SELECT id, tenant_id, user_code, channel_id, message_type
		FROM notify_subscriptions
		ORDER BY update_time DESC, create_time DESC, id DESC
	`).Scan(&rows).Error; err != nil {
		return fmt.Errorf("查询通知订阅去重候选失败: %w", err)
	}

	type subKey struct {
		tenantID    string
		userCode    string
		channelID   string
		messageType string
	}
	seen := make(map[subKey]struct{}, len(rows))
	dupGroupSeen := make(map[subKey]struct{})
	var deleteIDs []string
	for _, r := range rows {
		k := subKey{
			tenantID:    r.TenantID,
			userCode:    r.UserCode,
			channelID:   r.ChannelID,
			messageType: r.MessageType,
		}
		if _, ok := seen[k]; ok {
			dupGroupSeen[k] = struct{}{}
			deleteIDs = append(deleteIDs, r.ID)
			continue
		}
		seen[k] = struct{}{}
	}

	if len(deleteIDs) > 0 {
		const batchSize = 500
		for i := 0; i < len(deleteIDs); i += batchSize {
			end := i + batchSize
			if end > len(deleteIDs) {
				end = len(deleteIDs)
			}
			if err := tx.Exec("DELETE FROM notify_subscriptions WHERE id IN ?", deleteIDs[i:end]).Error; err != nil {
				return fmt.Errorf("清理重复通知订阅记录失败: %w", err)
			}
		}
		zlog.Info("清理重复通知订阅记录完成", "重复组数", len(dupGroupSeen), "删除条数", len(deleteIDs))
	}

	return safeCreateIndex(
		tx,
		"notify_subscriptions",
		"uni_notify_sub_tenant_user_ch_type",
		"CREATE UNIQUE INDEX IF NOT EXISTS uni_notify_sub_tenant_user_ch_type ON notify_subscriptions (tenant_id, user_code, channel_id, message_type)",
	)
}

func addTunnelProtectionColumns(tx *gorm.DB) error {
	for _, field := range []string{"RegionProtection", "DDNSProtection"} {
		if !tx.Migrator().HasColumn(&model.Tunnel{}, field) {
			if err := tx.Migrator().AddColumn(&model.Tunnel{}, field); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkCoreTablesExist 检查核心表是否存在（检查几个关键表）
func checkCoreTablesExist(db *gorm.DB) bool {
	// 检查几个关键表，如果都存在则认为是老数据库
	keyTables := []interface{}{
		&model.Hosts{},
		&model.Rules{},
		&model.Account{},
		&model.SystemConfig{},
	}

	for _, table := range keyTables {
		if !db.Migrator().HasTable(table) {
			return false
		}
	}
	return true
}

// checkCoreIndexesExist 检查所有core索引是否存在
func checkCoreIndexesExist(db *gorm.DB) bool {
	// 需要检查的索引列表（表名, 索引名）
	indexes := []struct {
		TableName string
		IndexName string
	}{
		{"ip_tags", "uni_iptags_full"},
		{"ip_tags", "idx_iptag_ip"},
	}

	for _, idx := range indexes {
		if !checkIndexExists(db, idx.TableName, idx.IndexName) {
			zlog.Info("索引不存在", "table", idx.TableName, "index", idx.IndexName)
			return false
		}
	}
	return true
}

// createCoreIndexes 创建所有core索引（幂等操作）
func createCoreIndexes(tx *gorm.DB) error {
	zlog.Info("开始创建core索引...")
	startTime := time.Now()

	// 先检查并清理 ip_tags 表中的重复数据（针对唯一索引）
	if err := cleanupDuplicateIPTags(tx); err != nil {
		zlog.Warn("清理重复数据时出现问题（非致命）", "error", err.Error())
	}

	indexes := []struct {
		Name string
		SQL  string
	}{
		{
			Name: "uni_iptags_full",
			SQL:  "CREATE UNIQUE INDEX IF NOT EXISTS uni_iptags_full ON ip_tags (user_code, tenant_id, ip, ip_tag)",
		},
		{
			Name: "idx_iptag_ip",
			SQL:  "CREATE INDEX IF NOT EXISTS idx_iptag_ip ON ip_tags (user_code, tenant_id, ip)",
		},
	}

	for _, idx := range indexes {
		zlog.Info("开始创建索引", "index", idx.Name, "sql", idx.SQL)
		indexStartTime := time.Now()

		if err := safeCreateIndex(tx, "ip_tags", idx.Name, idx.SQL); err != nil {
			errMsg := fmt.Sprintf("创建索引失败 %s: %v (错误类型: %T)", idx.Name, err, err)
			zlog.Error("索引创建失败详情", "index", idx.Name, "error", err.Error(), "sql", idx.SQL)
			return fmt.Errorf("%s", errMsg)
		}

		indexDuration := time.Since(indexStartTime)
		zlog.Info("索引创建成功", "index", idx.Name, "耗时", indexDuration.String())
	}

	duration := time.Since(startTime)
	zlog.Info("所有core索引创建完成", "耗时", duration.String())
	return nil
}

// cleanupDuplicateIPTags 清理 ip_tags 表中的重复数据
func cleanupDuplicateIPTags(tx *gorm.DB) error {
	zlog.Info("检查 ip_tags 表中的重复数据...")

	// 检查是否存在重复数据
	var duplicateCount int64
	// HAVING 必须写 COUNT(*) 而不是 SELECT 里的别名 cnt：
	// SQLite/MySQL 容忍在 HAVING 中引用 SELECT 别名，PostgreSQL 不允许。
	// COUNT(*) 三个引擎都合法。
	err := tx.Raw(`
		SELECT COUNT(*) FROM (
			SELECT user_code, tenant_id, ip, ip_tag, COUNT(*) as cnt
			FROM ip_tags
			GROUP BY user_code, tenant_id, ip, ip_tag
			HAVING COUNT(*) > 1
		) AS t
	`).Scan(&duplicateCount).Error

	if err != nil {
		return fmt.Errorf("检查重复数据失败: %w", err)
	}

	if duplicateCount == 0 {
		zlog.Info("ip_tags 表无重复数据，可以安全创建唯一索引")
		return nil
	}

	zlog.Warn("发现重复数据，开始清理", "重复组数", duplicateCount)

	// 删除重复数据，保留 id 最小的记录
	result := tx.Exec(`
		DELETE FROM ip_tags
		WHERE id NOT IN (
			SELECT MIN(id)
			FROM ip_tags
			GROUP BY user_code, tenant_id, ip, ip_tag
		)
	`)

	if result.Error != nil {
		return fmt.Errorf("清理重复数据失败: %w", result.Error)
	}

	zlog.Info("重复数据清理完成", "删除记录数", result.RowsAffected)
	return nil
}

// dropCoreIndexes 删除所有core索引
func dropCoreIndexes(tx *gorm.DB) error {
	zlog.Info("开始删除core索引")

	indexes := []struct{ table, name string }{
		{"ip_tags", "uni_iptags_full"},
		{"ip_tags", "idx_iptag_ip"},
	}

	for _, idx := range indexes {
		if err := safeDropIndex(tx, idx.table, idx.name); err != nil {
			zlog.Warn("删除索引失败（可能不存在）", "index", idx.name, "error", err)
		} else {
			zlog.Info("索引删除成功", "index", idx.name)
		}
	}

	zlog.Info("所有core索引删除完成")
	return nil
}

// RollbackCoreDBMigration 回滚到指定版本
func RollbackCoreDBMigration(db *gorm.DB, migrationID string) error {
	zlog.Info("准备回滚core迁移", "target_version", migrationID)

	m := gormigrate.New(db, gormigrate.DefaultOptions, []*gormigrate.Migration{})
	if err := m.RollbackTo(migrationID); err != nil {
		return fmt.Errorf("回滚失败: %w", err)
	}

	zlog.Info("回滚成功完成", "version", migrationID)
	return nil
}

// buildRuleFromLegacyAntiCC 把旧的单条 CC 配置转成一条等价的多规则记录。
//
// 转换原则是「行为不变」：口径仍为全部请求、封禁仍作用于全部站点、限流算法沿用原设置。
// 这些取值与新建规则的默认值刻意不同——新默认值只作用于新建规则，
// 存量配置保持原样，避免升级后防护强度悄悄改变。
func buildRuleFromLegacyAntiCC(old model.AntiCC) *model.AntiCCRule {
	algo := model.CCAlgoTokenBucket
	if old.LimitMode == "window" {
		algo = model.CCAlgoWindow
	}
	matchMode := model.CCMatchModeAll
	matchExpr := ""
	if old.IsEnableRule && strings.TrimSpace(old.RuleContent) != "" {
		matchMode = model.CCMatchModeExpr
		matchExpr = old.RuleContent
	}
	stopGlobal := 0
	if old.SkipGlobalCC {
		stopGlobal = 1
	}
	lockSeconds := old.LockIPMinutes * 60
	if lockSeconds <= 0 {
		lockSeconds = 600
	}
	now := customtype.JsonTime(time.Now())
	return &model.AntiCCRule{
		BaseOrm: baseorm.BaseOrm{
			Id:          uuid.GenUUID(),
			USER_CODE:   old.USER_CODE,
			Tenant_ID:   old.Tenant_ID,
			CREATE_TIME: now,
			UPDATE_TIME: now,
		},
		HostCode:      old.HostCode,
		RuleCode:      model.GenCCRuleCode(),
		RuleName:      "默认CC防护",
		Priority:      100,
		IsEnable:      1,
		MatchMode:     matchMode,
		MatchExpr:     matchExpr,
		CountPhase:    model.CCCountPhaseRequest,
		CountScope:    model.CCCountScopeAll,
		StatDim:       model.CCStatDimIP,
		Algo:          algo,
		WindowSec:     old.Rate,
		Threshold:     old.Limit,
		Action:        model.CCActionBan,
		ActionSeconds: lockSeconds,
		BanScope:      model.CCBanScopeGlobal,
		StopGlobal:    stopGlobal,
		Remarks:       "由旧版CC防护配置自动转换，保持原有行为",
	}
}

// migrateLiveIncidentPolicyBWColumn 将 live_incident_policies 旧列名 bw_min_abs_m_bps 安全迁移为 bw_min_abs_mbps（保留原数据）
func migrateLiveIncidentPolicyBWColumn(tx *gorm.DB) error {
	return migrateRenameColumn(
		tx,
		&model.LiveIncidentPolicy{},
		model.LiveIncidentPolicy{}.TableName(),
		"bw_min_abs_m_bps",
		"bw_min_abs_mbps",
		"BWMinAbsMBps",
		false,
	)
}

// migrateBotProviderOverrideExtraCIDRsColumn 将 bot_provider_override 旧列名 extra_c_id_rs 安全迁移为 extra_cidrs（保留原数据）
func migrateBotProviderOverrideExtraCIDRsColumn(tx *gorm.DB) error {
	return migrateRenameColumn(
		tx,
		&model.BotProviderOverride{},
		model.BotProviderOverride{}.TableName(),
		"extra_c_id_rs",
		"extra_cidrs",
		"ExtraCIDRs",
		true,
	)
}
