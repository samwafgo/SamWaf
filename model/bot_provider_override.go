package model

import "SamWaf/model/baseorm"

// BotProviderOverride 搜索引擎爬虫库的本地覆盖与自定义爬虫表。
//
// 官方只读底座由 data/samwafbotpack/builtin.yaml 提供，升级官方包时不会覆盖本表记录：
//   - IsCustom=0：覆盖内置爬虫（如 bing/google/baidu）的启用状态、手动补充 CIDR 与 UA；
//   - IsCustom=1：用户新增的自定义爬虫（必须配置 CIDR 或 PTR 后缀至少其一，禁止纯 UA 放行）。
type BotProviderOverride struct {
	baseorm.BaseOrm
	Code        string `gorm:"size:64;uniqueIndex" json:"code"`
	Name        string `gorm:"size:128" json:"name"`
	IsCustom    int    `json:"is_custom"` // 0 内置覆盖 | 1 用户自定义（不加 default 标签，显式赋值）
	Enabled     int    `json:"enabled"`   // 1 启用 | 0 停用（不加 default 标签，显式赋值）
	UAKeywords  string `gorm:"type:text" json:"ua_keywords"`
	PTRSuffixes string `gorm:"type:text" json:"ptr_suffixes"`
	ExtraCIDRs  string `gorm:"column:extra_cidrs;type:text" json:"extra_cidrs"`
	Remarks     string `gorm:"size:500" json:"remarks"`
}

func (BotProviderOverride) TableName() string {
	return "bot_provider_override"
}
