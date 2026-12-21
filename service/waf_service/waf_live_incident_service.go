package waf_service

import (
	"SamWaf/common/uuid"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/waflive"
	"encoding/json"
	"strings"
	"time"
)

type WafLiveIncidentService struct{}

var WafLiveIncidentServiceApp = new(WafLiveIncidentService)

type LiveIncidentListReq struct {
	PageIndex int    `json:"pageIndex" form:"pageIndex"`
	PageSize  int    `json:"pageSize" form:"pageSize"`
	HostCode  string `json:"host_code" form:"host_code"`
	Status    string `json:"status" form:"status"`
	Category  string `json:"category" form:"category"`
	EventType string `json:"event_type" form:"event_type"`
	Keyword   string `json:"keyword" form:"keyword"`
}

type LiveIncidentActiveResp struct {
	Active      []model.LiveIncident `json:"active"`
	Recent      []model.LiveIncident `json:"recent"`
	ActiveCount int                  `json:"active_count"`
	DockEnabled bool                 `json:"dock_enabled"`
}

// GetActiveAndRecent 返回当前进行中事件 + 最近 24 小时已恢复/静默事件
func (s *WafLiveIncidentService) GetActiveAndRecent(hours int) LiveIncidentActiveResp {
	if hours <= 0 || hours > 168 {
		hours = 24
	}
	active := waflive.DefaultEngine.GetActiveSnapshot()
	var recent []model.LiveIncident
	if global.GWAF_LOCAL_STATS_DB != nil {
		since := time.Now().Add(-time.Duration(hours) * time.Hour).Unix()
		_ = global.GWAF_LOCAL_STATS_DB.
			Where("tenant_id = ? AND user_code = ? AND status <> ? AND started_at >= ?",
				global.GWAF_TENANT_ID, global.GWAF_USER_CODE, model.LiveIncidentStatusActive, since).
			Order("started_at DESC").
			Limit(50).
			Find(&recent).Error
	}
	if recent == nil {
		recent = []model.LiveIncident{}
	}
	return LiveIncidentActiveResp{
		Active:      active,
		Recent:      recent,
		ActiveCount: len(active),
		DockEnabled: global.GCONFIG_LIVE_INCIDENT_DOCK_ENABLE == 1,
	}
}

// ListIncidents 分页查询历史动态归档
func (s *WafLiveIncidentService) ListIncidents(req LiveIncidentListReq) ([]model.LiveIncident, int64, error) {
	if req.PageIndex <= 0 {
		req.PageIndex = 1
	}
	if req.PageSize <= 0 {
		req.PageSize = 20
	}
	if req.PageSize > 200 {
		req.PageSize = 200
	}
	if global.GWAF_LOCAL_STATS_DB == nil {
		return []model.LiveIncident{}, 0, nil
	}

	q := global.GWAF_LOCAL_STATS_DB.Model(&model.LiveIncident{}).
		Where("tenant_id = ? AND user_code = ?", global.GWAF_TENANT_ID, global.GWAF_USER_CODE)

	if hc := strings.TrimSpace(req.HostCode); hc != "" && hc != "all" {
		q = q.Where("host_code = ?", hc)
	}
	if st := strings.TrimSpace(req.Status); st != "" && st != "all" {
		q = q.Where("status = ?", st)
	}
	if cat := strings.TrimSpace(req.Category); cat != "" && cat != "all" {
		q = q.Where("category = ?", cat)
	}
	if et := strings.TrimSpace(req.EventType); et != "" && et != "all" {
		q = q.Where("event_type = ?", et)
	}
	if kw := strings.TrimSpace(req.Keyword); kw != "" {
		like := "%" + kw + "%"
		q = q.Where("host LIKE ? OR client_ip LIKE ? OR rule_summary LIKE ? OR summary LIKE ?", like, like, like, like)
	}

	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var list []model.LiveIncident
	err := q.Order("started_at DESC").
		Limit(req.PageSize).
		Offset((req.PageIndex - 1) * req.PageSize).
		Find(&list).Error
	if list == nil {
		list = []model.LiveIncident{}
	}
	return list, total, err
}

// MuteIncident 静默一条进行中的事件
func (s *WafLiveIncidentService) MuteIncident(id string) (*model.LiveIncident, bool) {
	if inc, ok := waflive.DefaultEngine.Mute(id); ok {
		return inc, true
	}
	if global.GWAF_LOCAL_STATS_DB == nil || strings.TrimSpace(id) == "" {
		return nil, false
	}
	nowUnix := time.Now().Unix()
	res := global.GWAF_LOCAL_STATS_DB.Model(&model.LiveIncident{}).
		Where("id = ? AND tenant_id = ? AND user_code = ? AND status = ?",
			id, global.GWAF_TENANT_ID, global.GWAF_USER_CODE, model.LiveIncidentStatusActive).
		Updates(map[string]interface{}{
			"status":       model.LiveIncidentStatusMuted,
			"recovered_at": nowUnix,
			"update_time":  customtype.JsonTime(time.Unix(nowUnix, 0)),
		})
	return nil, res.Error == nil && res.RowsAffected > 0
}

// GetPolicy 获取实时动态策略（不存在时返回默认标准策略）
func (s *WafLiveIncidentService) GetPolicy() model.LiveIncidentPolicy {
	if global.GWAF_LOCAL_DB == nil {
		return waflive.DefaultEngine.GetPolicy()
	}
	var p model.LiveIncidentPolicy
	err := global.GWAF_LOCAL_DB.
		Where("tenant_id = ? AND user_code = ?", global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
		First(&p).Error
	if err != nil || p.Id == "" {
		return model.DefaultLiveIncidentPolicy()
	}
	return p
}

// SavePolicy 保存实时动态策略并热生效
func (s *WafLiveIncidentService) SavePolicy(in model.LiveIncidentPolicy) (model.LiveIncidentPolicy, error) {
	if in.Preset == "" {
		in.Preset = "custom"
	}
	if in.AttackMinHits < 1 {
		in.AttackMinHits = 20
	}
	if in.AttackCooldownMin < 1 {
		in.AttackCooldownMin = 3
	}
	if in.HighRiskMinHits < 1 {
		in.HighRiskMinHits = 5
	}
	if in.QPSMultiplier < 1.2 {
		in.QPSMultiplier = 3.0
	}
	if in.QPSMinAbs < 1 {
		in.QPSMinAbs = 20
	}
	if in.BWMultiplier < 1.2 {
		in.BWMultiplier = 3.0
	}
	if in.BWMinAbsMBps < 0.1 {
		in.BWMinAbsMBps = 2.0
	}
	if in.RecoverMultiplier < 1.0 {
		in.RecoverMultiplier = 1.5
	}
	if in.RecoverHoldMin < 1 {
		in.RecoverHoldMin = 3
	}
	if in.BaselineWindowMin < 5 {
		in.BaselineWindowMin = 60
	}
	// 规范化 channel_ids JSON
	var ids []string
	if err := json.Unmarshal([]byte(strings.TrimSpace(in.NotifyChannelIDs)), &ids); err != nil {
		ids = []string{}
	}
	rawIDs, _ := json.Marshal(ids)
	in.NotifyChannelIDs = string(rawIDs)

	// 归一化开关值为 0/1
	norm01 := func(v int) int {
		if v != 0 {
			return 1
		}
		return 0
	}
	in.EnableSustainedAttack = norm01(in.EnableSustainedAttack)
	in.EnableHighRiskAttack = norm01(in.EnableHighRiskAttack)
	in.EnableQPSSpike = norm01(in.EnableQPSSpike)
	in.EnableBWSpike = norm01(in.EnableBWSpike)
	in.NotifyOnStart = norm01(in.NotifyOnStart)
	in.NotifyOnRecover = norm01(in.NotifyOnRecover)

	now := customtype.JsonTime(time.Now())
	if global.GWAF_LOCAL_DB != nil {
		var existing model.LiveIncidentPolicy
		err := global.GWAF_LOCAL_DB.
			Where("tenant_id = ? AND user_code = ?", global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
			First(&existing).Error
		if err != nil || existing.Id == "" {
			in.BaseOrm = baseorm.BaseOrm{
				Id:          uuid.GenUUID(),
				USER_CODE:   global.GWAF_USER_CODE,
				Tenant_ID:   global.GWAF_TENANT_ID,
				CREATE_TIME: now,
				UPDATE_TIME: now,
			}
			if err := global.GWAF_LOCAL_DB.Create(&in).Error; err != nil {
				return in, err
			}
		} else {
			in.Id = existing.Id
			in.USER_CODE = existing.USER_CODE
			in.Tenant_ID = existing.Tenant_ID
			in.CREATE_TIME = existing.CREATE_TIME
			in.UPDATE_TIME = now
			updates := map[string]interface{}{
				"preset":                  in.Preset,
				"enable_sustained_attack": in.EnableSustainedAttack,
				"enable_high_risk_attack": in.EnableHighRiskAttack,
				"enable_qps_spike":        in.EnableQPSSpike,
				"enable_bw_spike":         in.EnableBWSpike,
				"attack_min_hits":         in.AttackMinHits,
				"attack_cooldown_min":     in.AttackCooldownMin,
				"high_risk_min_hits":      in.HighRiskMinHits,
				"qps_multiplier":          in.QPSMultiplier,
				"qps_min_abs":             in.QPSMinAbs,
				"bw_multiplier":           in.BWMultiplier,
				"bw_min_abs_mbps":         in.BWMinAbsMBps,
				"recover_multiplier":      in.RecoverMultiplier,
				"recover_hold_min":        in.RecoverHoldMin,
				"baseline_window_min":     in.BaselineWindowMin,
				"notify_on_start":         in.NotifyOnStart,
				"notify_on_recover":       in.NotifyOnRecover,
				"notify_channel_ids":      in.NotifyChannelIDs,
				"update_time":             now,
			}
			if err := global.GWAF_LOCAL_DB.Model(&model.LiveIncidentPolicy{}).
				Where("id = ? AND tenant_id = ? AND user_code = ?", existing.Id, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
				Updates(updates).Error; err != nil {
				return in, err
			}
		}
	}

	waflive.DefaultEngine.UpdatePolicy(in)
	return in, nil
}
