package model

import "SamWaf/model/baseorm"

// LiveIncidentPolicy 实时安全动态监测与通知联动策略（存储在 core 库）
// 注意：开关类整型字段不加 GORM default 标签，避免显式写入 0 被覆盖。
type LiveIncidentPolicy struct {
	baseorm.BaseOrm
	Preset                string  `gorm:"size:32" json:"preset"`                         // sensitive / standard / relaxed / custom
	EnableSustainedAttack int     `json:"enable_sustained_attack"`                       // 1启用 0禁用
	EnableHighRiskAttack  int     `json:"enable_high_risk_attack"`                       // 1启用 0禁用
	EnableQPSSpike        int     `json:"enable_qps_spike"`                              // 1启用 0禁用
	EnableBWSpike         int     `json:"enable_bw_spike"`                               // 1启用 0禁用
	AttackMinHits         int     `json:"attack_min_hits"`                               // 单IP 1分钟内最少拦截次数
	AttackCooldownMin     int     `json:"attack_cooldown_min"`                           // 静默多少分钟标记已平息
	HighRiskMinHits       int     `json:"high_risk_min_hits"`                            // 高危规则短窗触发阈值
	QPSMultiplier         float64 `json:"qps_multiplier"`                                // QPS 突增相对基线倍数
	QPSMinAbs             float64 `json:"qps_min_abs"`                                   // QPS 最小绝对阈值（req/s）
	BWMultiplier          float64 `json:"bw_multiplier"`                                 // 带宽突增相对基线倍数
	BWMinAbsMBps          float64 `gorm:"column:bw_min_abs_mbps" json:"bw_min_abs_mbps"` // 带宽最小绝对阈值（MB/s）
	RecoverMultiplier     float64 `json:"recover_multiplier"`                            // 滞回恢复倍数（回落到此倍数内）
	RecoverHoldMin        int     `json:"recover_hold_min"`                              // 连续回落多少分钟才标记恢复
	BaselineWindowMin     int     `json:"baseline_window_min"`                           // 基线滑动窗口（分钟）
	NotifyOnStart         int     `json:"notify_on_start"`                               // 事件发生时推送通知 1/0
	NotifyOnRecover       int     `json:"notify_on_recover"`                             // 事件恢复时推送汇总 1/0
	NotifyChannelIDs      string  `gorm:"type:text" json:"notify_channel_ids"`           // 选中的通知渠道ID列表（JSON数组）
}

func (LiveIncidentPolicy) TableName() string {
	return "live_incident_policies"
}

// DefaultLiveIncidentPolicy 返回开箱即用的「标准模式」默认策略
func DefaultLiveIncidentPolicy() LiveIncidentPolicy {
	return LiveIncidentPolicy{
		Preset:                "standard",
		EnableSustainedAttack: 1,
		EnableHighRiskAttack:  1,
		EnableQPSSpike:        1,
		EnableBWSpike:         1,
		AttackMinHits:         20,
		AttackCooldownMin:     3,
		HighRiskMinHits:       5,
		QPSMultiplier:         3.0,
		QPSMinAbs:             20.0,
		BWMultiplier:          3.0,
		BWMinAbsMBps:          2.0,
		RecoverMultiplier:     1.5,
		RecoverHoldMin:        3,
		BaselineWindowMin:     60,
		NotifyOnStart:         1,
		NotifyOnRecover:       1,
		NotifyChannelIDs:      "[]",
	}
}
