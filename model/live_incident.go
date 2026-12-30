package model

import "SamWaf/model/baseorm"

// LiveIncident 实时安全动态 / 态势事件记录（存储在 stats 库）
type LiveIncident struct {
	baseorm.BaseOrm
	EventKey            string  `gorm:"size:255" json:"event_key"`                       // 同源聚合键（如 attack:<host_code>:<ip> / spike:<host_code>）
	Category            string  `gorm:"size:32" json:"category"`                         // attack / traffic
	EventType           string  `gorm:"size:64" json:"event_type"`                       // sustained_attack / high_risk_attack / traffic_spike
	Severity            string  `gorm:"size:16" json:"severity"`                         // danger / warn / info
	Status              string  `gorm:"size:16" json:"status"`                           // active / recovered / muted
	HostCode            string  `gorm:"size:128" json:"host_code"`                       // 网站唯一码
	Host                string  `gorm:"size:255" json:"host"`                            // 站点域名
	ClientIP            string  `gorm:"size:64" json:"client_ip"`                        // 来源IP（流量突增类可为空）
	Geo                 string  `gorm:"size:128" json:"geo"`                             // IP归属地
	RuleSummary         string  `gorm:"size:500" json:"rule_summary"`                    // 主攻类型或规则摘要
	StartedAt           int64   `json:"started_at"`                                      // 事件开始时间（Unix 秒）
	LastSeenAt          int64   `json:"last_seen_at"`                                    // 最近活跃时间（Unix 秒）
	RecoveredAt         int64   `json:"recovered_at"`                                    // 恢复时间（Unix 秒，进行中为0）
	DurationSec         int64   `json:"duration_sec"`                                    // 持续总时长（秒）
	HitCount            int64   `json:"hit_count"`                                       // 累计拦截次数
	CurrentRate         float64 `json:"current_rate"`                                    // 当前拦截速率（req/s）
	PeakRate            float64 `json:"peak_rate"`                                       // 峰值拦截速率（req/s）
	QPSCurrent          float64 `json:"qps_current"`                                     // 当前站点 QPS
	QPSBaseline         float64 `json:"qps_baseline"`                                    // 站点 QPS 基线
	QPSPeak             float64 `json:"qps_peak"`                                        // 站点 QPS 峰值
	BWCurrentMBps       float64 `gorm:"column:bw_current_mbps" json:"bw_current_mbps"`   // 当前站点带宽（MB/s）
	BWBaselineMBps      float64 `gorm:"column:bw_baseline_mbps" json:"bw_baseline_mbps"` // 站点带宽基线（MB/s）
	BWPeakMBps          float64 `gorm:"column:bw_peak_mbps" json:"bw_peak_mbps"`         // 站点带宽峰值（MB/s）
	NormalPct           int     `json:"normal_pct"`                                      // 正常请求占比（0-100）
	AttackPct           int     `json:"attack_pct"`                                      // 拦截请求占比（0-100）
	NotifyStartStatus   string  `gorm:"size:255" json:"notify_start_status"`             // 开始通知回执
	NotifyRecoverStatus string  `gorm:"size:255" json:"notify_recover_status"`           // 恢复通知回执
	TopIPsJSON          string  `gorm:"type:text" json:"top_ips_json"`                   // 分布式攻击 Top 来源IP明细 JSON（含 ip/geo/hits）
	Summary             string  `gorm:"type:text" json:"summary"`                        // 事件摘要
}

func (LiveIncident) TableName() string {
	return "live_incidents"
}

const (
	LiveIncidentCategoryAttack  = "attack"
	LiveIncidentCategoryTraffic = "traffic"

	LiveIncidentTypeSustainedAttack   = "sustained_attack"
	LiveIncidentTypeHighRiskAttack    = "high_risk_attack"
	LiveIncidentTypeDistributedAttack = "distributed_attack"
	LiveIncidentTypeTrafficSpike      = "traffic_spike"

	LiveIncidentSeverityDanger = "danger"
	LiveIncidentSeverityWarn   = "warn"
	LiveIncidentSeverityInfo   = "info"

	LiveIncidentStatusActive    = "active"
	LiveIncidentStatusRecovered = "recovered"
	LiveIncidentStatusMuted     = "muted"
)
