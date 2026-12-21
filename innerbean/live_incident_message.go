package innerbean

import "SamWaf/model"

// LiveIncidentMessageInfo 实时安全动态状态变更消息（用于队列投递 WebSocket 与开始/恢复通知）
type LiveIncidentMessageInfo struct {
	BaseMessageInfo
	Action           string             `json:"action"`                 // start / update / recover / mute / dock_toggle
	Incident         model.LiveIncident `json:"incident"`               // 事件快照
	ActiveCount      int                `json:"active_count"`           // 当前全站进行中事件总数
	DockEnabled      *bool              `json:"dock_enabled,omitempty"` // 右边缘常驻入口开关变更推送
	NotifyEnabled    bool               `json:"notify_enabled"`         // 本次状态变更是否触发外部渠道通知
	NotifyChannelIDs []string           `json:"notify_channel_ids"`     // 策略选定的通知渠道ID（为空时仅走订阅）
}
