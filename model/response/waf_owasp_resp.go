package response

import "SamWaf/wafowasp"

// WafOwaspRuleListItem 前端展示用的规则条目。
// RuleMeta 中的 message/tags/raw 属于 CRS 或用户数据，不翻译；severity_label/status_label 为系统视图标签。
type WafOwaspRuleListItem struct {
	wafowasp.RuleMeta
	Disabled      bool   `json:"disabled"`
	Modified      bool   `json:"modified"`
	Custom        bool   `json:"custom"`
	SeverityLabel string `json:"severity_label,omitempty"`
	Status        string `json:"status"`
	StatusLabel   string `json:"status_label,omitempty"`
	Localized     bool   `json:"localized"`
}

// WafOwaspRuleDetail 单条 OWASP 规则详情视图（保留 RuleMeta 原字段并补充本地化标签）。
type WafOwaspRuleDetail struct {
	wafowasp.RuleMeta
	SeverityLabel string `json:"severity_label,omitempty"`
	Status        string `json:"status"`
	StatusLabel   string `json:"status_label,omitempty"`
	Localized     bool   `json:"localized"`
}

// WafOwaspAuditLogItem 审计日志条目视图：note/action_label 按请求语言本地化，原字段保持稳定。
type WafOwaspAuditLogItem struct {
	Time        string               `json:"time"`
	RuleID      int                  `json:"rule_id,omitempty"`
	Action      wafowasp.AuditAction `json:"action"`
	SourceFile  string               `json:"source_file,omitempty"`
	Note        string               `json:"note,omitempty"`
	ActionLabel string               `json:"action_label,omitempty"`
	Localized   bool                 `json:"localized"`
}

// WafOwaspDryRunHit 单条规则命中记录。
type WafOwaspDryRunHit struct {
	ID       int      `json:"id"`
	Message  string   `json:"message"`
	Severity string   `json:"severity"`
	Phase    int      `json:"phase"`
	File     string   `json:"file"`
	Tags     []string `json:"tags"`
	Paranoia int      `json:"paranoia"` // 从 tag:paranoia-level/N 提取，0 表示未标记（任意 PL 生效）
}

// WafOwaspDryRunResp 沙盒测试响应。
type WafOwaspDryRunResp struct {
	Interrupted       bool                `json:"interrupted"`
	InterruptID       int                 `json:"interrupt_rule_id"`
	InterruptData     string              `json:"interrupt_data"`
	AnomalyScore      int                 `json:"anomaly_score"`      // = blocking_inbound_anomaly_score
	DetectionScore    int                 `json:"detection_score"`    // = detection_inbound_anomaly_score
	BlockingThreshold int                 `json:"blocking_threshold"` // 当前配置的入站拦截阈值
	BlockingParanoia  int                 `json:"blocking_paranoia"`  // 当前拦截 PL
	DetectionParanoia int                 `json:"detection_paranoia"` // 当前检测 PL
	Hits              []WafOwaspDryRunHit `json:"hits"`
}
