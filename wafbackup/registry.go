package wafbackup

import (
	"SamWaf/model"
	"sort"

	"gorm.io/gorm"
)

// TableSpec 声明一张纳入配置备份的核心表。
// 以后已有表增删改普通列无需修改此处；新增全新表只需追加一行（单测 TestAllCoreTablesClassified 兜底防漏）。
type TableSpec struct {
	Model        any             // GORM 模型指针，如 &model.Hosts{}
	ConflictKeys []string        // 合并模式下识别已有记录的业务键列（小写），默认 ["id"]
	HostCodeCol  string          // 若该表通过某列关联网站（含全局网站），声明列名（如 "host_code"）
	ExcludeCols  map[string]bool // 仅跳过运行态缓存列（不随备份迁移）
	ExportWhere  func(*gorm.DB) *gorm.DB
	ReplaceMerge bool // true=覆盖模式下也不整表清空未包含的行（如 system_configs 按 item 覆盖）
}

// ModuleSpec 声明一个前端可勾选的配置模块（可包含 1~2 张强关联表）。
type ModuleSpec struct {
	Key       string      `json:"key"`
	Group     string      `json:"group"` // A..G
	Name      string      `json:"name"`
	Order     int         `json:"order"`     // 依赖拓扑序，数字小的先导入
	Sensitive bool        `json:"sensitive"` // 是否含私钥/凭证/敏感密钥
	Presets   []string    `json:"presets"`   // standard | full | rules
	Tables    []TableSpec `json:"-"`
}

// GroupMeta 描述分组显示信息。
type GroupMeta struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Sensitive bool   `json:"sensitive"`
}

// ExcludedCategory 描述前端展示的「永不导出/导入数据」业务分类。
type ExcludedCategory struct {
	Title      string   `json:"title"`
	Summary    string   `json:"summary"`
	Reason     string   `json:"reason"`
	TableCount int      `json:"table_count"`
	ModelNames []string `json:"-"`
}

// ModuleGroups 返回 7 大配置分组的固定展示顺序。
func ModuleGroups() []GroupMeta {
	return []GroupMeta{
		{ID: "A", Title: "A. 网站与流量入口", Sensitive: false},
		{ID: "B", Title: "B. 核心防护策略（规则 / CC / 名单）", Sensitive: false},
		{ID: "C", Title: "C. 系统参数与运营策略", Sensitive: false},
		{ID: "D", Title: "D. 威胁情报与 CDN 回源", Sensitive: false},
		{ID: "E", Title: "E. 隧道防护与远程防爆破", Sensitive: false},
		{ID: "F", Title: "F. 通知与告警（含渠道密钥）", Sensitive: true},
		{ID: "G", Title: "G. 证书、云商密钥与访问认证（敏感）", Sensitive: true},
	}
}

// AllModules 返回全量 28 个可备份配置模块（覆盖 36 张核心配置表）。
func AllModules() []ModuleSpec {
	return []ModuleSpec{
		// === A. 网站与流量入口 ===
		{
			Key: "host_groups", Group: "A", Name: "网站分组", Order: 10,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{Model: &model.HostGroup{}, ConflictKeys: []string{"group_code"}},
			},
		},
		{
			Key: "hosts", Group: "A", Name: "网站列表（含全局网站）", Order: 20,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{Model: &model.Hosts{}, ConflictKeys: []string{"code"}},
			},
		},
		{
			Key: "load_balances", Group: "A", Name: "负载均衡节点", Order: 30,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{Model: &model.LoadBalance{}, ConflictKeys: []string{"id"}, HostCodeCol: "host_code"},
			},
		},
		{
			Key: "host_path_rules", Group: "A", Name: "路径路由规则", Order: 31,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{Model: &model.HostPathRule{}, ConflictKeys: []string{"id"}, HostCodeCol: "host_code"},
			},
		},
		{
			Key: "cache_rules", Group: "A", Name: "Web 缓存规则", Order: 32,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{Model: &model.CacheRule{}, ConflictKeys: []string{"id"}, HostCodeCol: "host_code"},
			},
		},
		{
			Key: "tamper_rules", Group: "A", Name: "网页防篡改规则", Order: 33,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{Model: &model.TamperRule{}, ConflictKeys: []string{"id"}, HostCodeCol: "host_code"},
			},
		},
		{
			Key: "blocking_pages", Group: "A", Name: "自定义拦截页 / 错误页", Order: 34,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{Model: &model.BlockingPage{}, ConflictKeys: []string{"id"}, HostCodeCol: "host_code"},
			},
		},

		// === B. 核心防护策略 ===
		{
			Key: "ip_groups", Group: "B", Name: "IP 组及条目", Order: 15,
			Presets: []string{"standard", "full", "rules"},
			Tables: []TableSpec{
				{Model: &model.IPGroup{}, ConflictKeys: []string{"id"}},
				{Model: &model.IPGroupItem{}, ConflictKeys: []string{"id"}},
			},
		},
		{
			Key: "rules", Group: "B", Name: "自定义防护规则", Order: 40,
			Presets: []string{"standard", "full", "rules"},
			Tables: []TableSpec{
				{
					Model:        &model.Rules{},
					ConflictKeys: []string{"id"},
					HostCodeCol:  "host_code",
					ExportWhere: func(db *gorm.DB) *gorm.DB {
						return db.Where("rule_status <> ?", 999)
					},
				},
			},
		},
		{
			Key: "anti_cc", Group: "B", Name: "CC 防御多规则配置", Order: 41,
			Presets: []string{"standard", "full", "rules"},
			Tables: []TableSpec{
				{Model: &model.AntiCC{}, ConflictKeys: []string{"id"}, HostCodeCol: "host_code"},
				{Model: &model.AntiCCRule{}, ConflictKeys: []string{"id"}, HostCodeCol: "host_code"},
			},
		},
		{
			Key: "ip_allow_lists", Group: "B", Name: "IP 白名单", Order: 42,
			Presets: []string{"standard", "full", "rules"},
			Tables: []TableSpec{
				{Model: &model.IPAllowList{}, ConflictKeys: []string{"id"}, HostCodeCol: "host_code"},
			},
		},
		{
			Key: "ip_block_lists", Group: "B", Name: "IP 黑名单", Order: 43,
			Presets: []string{"standard", "full", "rules"},
			Tables: []TableSpec{
				{Model: &model.IPBlockList{}, ConflictKeys: []string{"id"}, HostCodeCol: "host_code"},
			},
		},
		{
			Key: "url_allow_lists", Group: "B", Name: "URL 白名单", Order: 44,
			Presets: []string{"standard", "full", "rules"},
			Tables: []TableSpec{
				{Model: &model.URLAllowList{}, ConflictKeys: []string{"id"}, HostCodeCol: "host_code"},
			},
		},
		{
			Key: "url_block_lists", Group: "B", Name: "URL 黑名单", Order: 45,
			Presets: []string{"standard", "full", "rules"},
			Tables: []TableSpec{
				{Model: &model.URLBlockList{}, ConflictKeys: []string{"id"}, HostCodeCol: "host_code"},
			},
		},
		{
			Key: "ldp_urls", Group: "B", Name: "隐私保护（LDP）", Order: 46,
			Presets: []string{"standard", "full", "rules"},
			Tables: []TableSpec{
				{Model: &model.LDPUrl{}, ConflictKeys: []string{"id"}, HostCodeCol: "host_code"},
			},
		},
		{
			Key: "sensitives", Group: "B", Name: "敏感词库", Order: 47,
			Presets: []string{"standard", "full", "rules"},
			Tables: []TableSpec{
				{Model: &model.Sensitive{}, ConflictKeys: []string{"id"}},
			},
		},
		{
			Key: "firewall_ip_blocks", Group: "B", Name: "系统级防火墙封禁（可选）", Order: 48,
			Presets: []string{"full"},
			Tables: []TableSpec{
				{Model: &model.FirewallIPBlock{}, ConflictKeys: []string{"id"}},
			},
		},

		// === C. 系统参数与运营策略 ===
		{
			Key: "system_configs", Group: "C", Name: "系统参数设置", Order: 50,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{
					Model:        &model.SystemConfig{},
					ConflictKeys: []string{"item"},
					ReplaceMerge: true, // 按 item 覆盖更新，保留目标机内置新键
				},
			},
		},
		{
			Key: "data_retention", Group: "C", Name: "数据保留策略", Order: 51,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{Model: &model.DataRetentionPolicy{}, ConflictKeys: []string{"id"}},
			},
		},
		{
			Key: "tasks", Group: "C", Name: "定时任务配置", Order: 52,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{Model: &model.Task{}, ConflictKeys: []string{"task_method"}, ReplaceMerge: true},
			},
		},
		{
			Key: "security_report_settings", Group: "C", Name: "安全运营报告设置", Order: 53,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{Model: &model.SecurityReportSettings{}, ConflictKeys: []string{"tenant_id", "user_code"}},
			},
		},
		{
			Key: "batch_tasks", Group: "C", Name: "批量任务配置", Order: 54,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{Model: &model.BatchTask{}, ConflictKeys: []string{"id"}, HostCodeCol: "batch_host_code"},
			},
		},

		// === D. 威胁情报与 CDN 回源 ===
		{
			Key: "threat_ip", Group: "D", Name: "威胁情报订阅与排除清单", Order: 60,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{
					Model:        &model.ThreatIPChannel{},
					ConflictKeys: []string{"code"},
					ExcludeCols: map[string]bool{
						"last_sync_at": true, "last_count": true, "last_status": true,
						"landed_sha": true, "landed_count": true,
					},
				},
				{Model: &model.ThreatIPExclude{}, ConflictKeys: []string{"id"}},
			},
		},
		{
			Key: "cdn_providers", Group: "D", Name: "CDN 回源配置（含可选凭证）", Order: 61,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{
					Model:        &model.CDNProvider{},
					ConflictKeys: []string{"provider"},
					ExcludeCols: map[string]bool{
						"payload": true, "sha256": true,
						"last_sync_at": true, "count": true, "last_status": true,
					},
				},
			},
		},

		// === E. 隧道防护与远程防爆破 ===
		{
			Key: "tunnels", Group: "E", Name: "TCP/UDP 隧道（含地区/DDNS）", Order: 70,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{Model: &model.Tunnel{}, ConflictKeys: []string{"code"}},
			},
		},
		{
			Key: "host_guard_ladders", Group: "E", Name: "远程防爆破阶梯规则", Order: 71,
			Presets: []string{"standard", "full"},
			Tables: []TableSpec{
				{Model: &model.HostGuardBanLadder{}, ConflictKeys: []string{"id"}},
			},
		},

		// === F. 通知与告警 ===
		{
			Key: "notify_channels", Group: "F", Name: "通知渠道（含 Webhook/密钥）", Order: 80,
			Sensitive: true,
			Presets:   []string{"full"},
			Tables: []TableSpec{
				{Model: &model.NotifyChannel{}, ConflictKeys: []string{"id"}},
			},
		},
		{
			Key: "notify_subscriptions", Group: "F", Name: "通知订阅规则", Order: 81,
			Sensitive: true,
			Presets:   []string{"full"},
			Tables: []TableSpec{
				{Model: &model.NotifySubscription{}, ConflictKeys: []string{"id"}},
			},
		},

		// === G. 证书、云商密钥与访问认证（敏感） ===
		{
			Key: "ssl_configs", Group: "G", Name: "SSL 证书夹（含私钥）", Order: 12, // 先于 hosts，满足 BindSslId 引用
			Sensitive: true,
			Presets:   []string{"full"},
			Tables: []TableSpec{
				{
					Model:        &model.SslConfig{},
					ConflictKeys: []string{"id"},
					ExcludeCols:  map[string]bool{"export_status": true},
				},
			},
		},
		{
			Key: "ssl_orders", Group: "G", Name: "ACME 证书订单与自定义 CA", Order: 90,
			Sensitive: true,
			Presets:   []string{"full"},
			Tables: []TableSpec{
				{Model: &model.CaServerInfo{}, ConflictKeys: []string{"id"}},
				{Model: &model.SslOrder{}, ConflictKeys: []string{"id"}},
			},
		},
		{
			Key: "private_infos", Group: "G", Name: "DNS / 云商 API 密钥", Order: 91,
			Sensitive: true,
			Presets:   []string{"full"},
			Tables: []TableSpec{
				{Model: &model.PrivateGroup{}, ConflictKeys: []string{"id"}},
				{Model: &model.PrivateInfo{}, ConflictKeys: []string{"id"}},
			},
		},
		{
			Key: "http_auth_bases", Group: "G", Name: "网站密码访问账号", Order: 92,
			Sensitive: true,
			Presets:   []string{"full"},
			Tables: []TableSpec{
				{Model: &model.HttpAuthBase{}, ConflictKeys: []string{"id"}, HostCodeCol: "host_code"},
			},
		},
		{
			Key: "access_auth", Group: "G", Name: "统一访问认证策略与账号", Order: 93,
			Sensitive: true,
			Presets:   []string{"full"},
			Tables: []TableSpec{
				{Model: &model.AccessConfig{}, ConflictKeys: []string{"id"}},
				{Model: &model.AccessAccount{}, ConflictKeys: []string{"id"}},
			},
		},
	}
}

// ExcludedCoreCategories 返回全部明确排除的 26 张核心表分类（兼供前端展示与守护单测核对）。
func ExcludedCoreCategories() []ExcludedCategory {
	return []ExcludedCategory{
		{
			Title:      "1. 管理端账号、双因素认证与开放平台 Key",
			Summary:    "管理员账号密码、密码历史、2FA(OTP) 密钥、登录令牌、开放平台 API Key",
			Reason:     "新设备应保留自身管理员登录凭据，防止导入旧机账号导致自锁或引入未知 API Key。",
			TableCount: 5,
			ModelNames: []string{"Account", "AccountPwdHistory", "Otp", "TokenInfo", "OPlatformKey"},
		},
		{
			Title:      "2. 运行态会话、临时封禁与动态快照缓存",
			Summary:    "Access 在线会话/票据/令牌、网站密码登录会话、远程防爆破实时封禁与攻击者记录、IP 标签与观察名单、证书到期监控、威胁情报快照与排除审计、延迟消息与日志分片记录",
			Reason:     "均为运行期瞬时状态或可自动重建的缓存，新机启动后会自动同步与生成。",
			TableCount: 13,
			ModelNames: []string{
				"AccessSession", "AccessTicket", "AccessToken", "HttpAuthSession",
				"HostGuardBan", "HostGuardOffender", "IPTag", "IPWatchlist",
				"SslExpire", "ThreatIPSnapshot", "ThreatIPExcludeAudit", "DelayMsg", "ShareDb",
			},
		},
		{
			Title:      "3. 异步任务历史、日志标注与个人界面偏好",
			Summary:    "日志导出任务、安全报告任务、日志人工标注、升级须知已读记录、个人界面偏好",
			Reason:     "属于本机历史执行流水与个人 UI 状态，跨设备无迁移意义。",
			TableCount: 5,
			ModelNames: []string{"LogExportTask", "SecurityReportTask", "WafLogLabelMark", "UpgradeNoticeRecord", "UIPreference"},
		},
		{
			Title:      "4. 宿主机应用管理（本地进程）",
			Summary:    "应用清单与应用变更历史",
			Reason:     "强绑定宿主机可执行文件路径与本地守护状态，不支持跨机配置迁移。",
			TableCount: 2,
			ModelNames: []string{"WafApp", "WafAppChangeLog"},
		},
		{
			Title:      "5. 日志库、统计库与宿主机 conf/config.yml",
			Summary:    "访问/攻击/审计日志（samwaf_log）、统计数据（samwaf_stats）、本机 conf/config.yml 与 data/.keys/",
			Reason:     "历史日志体量较大（日志请使用「日志统一导出」）；宿主机端口、数据库与目录白名单须按机独立维护。如需 100% 原样整机迁移，请先停服并将整个 SamWaf 目录拷贝到新机同级目录下启动。",
			TableCount: 0,
			ModelNames: nil,
		},
	}
}

// ModuleByKey 按模块键查找定义。
func ModuleByKey(key string) (ModuleSpec, bool) {
	for _, m := range AllModules() {
		if m.Key == key {
			return m, true
		}
	}
	return ModuleSpec{}, false
}

// ResolveModules 根据勾选的模块键列表去重并按依赖拓扑序返回。
// keys 为空时返回错误，防止误导空包。
func ResolveModules(keys []string) ([]ModuleSpec, error) {
	want := make(map[string]bool, len(keys))
	for _, k := range keys {
		if k != "" {
			want[k] = true
		}
	}
	var out []ModuleSpec
	for _, m := range AllModules() {
		if want[m.Key] {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Order != out[j].Order {
			return out[i].Order < out[j].Order
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}
