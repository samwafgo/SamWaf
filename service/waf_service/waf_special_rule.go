package waf_service

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/wafspecial"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type WafSpecialRuleService struct{}

var WafSpecialRuleServiceApp = new(WafSpecialRuleService)

type SpecialRuleListResp struct {
	PackVersion   string                `json:"pack_version"`
	UpgradePolicy string                `json:"upgrade_policy"`
	HostCode      string                `json:"host_code"`
	IsSite        bool                  `json:"is_site"`
	Locked        bool                  `json:"locked"`
	Rules         []wafspecial.RuleView `json:"rules"`
}

func normalizeSpecialHostCode(hostCode string) (string, *model.Hosts, error) {
	hostCode = strings.TrimSpace(hostCode)
	if hostCode == "" || hostCode == global.GWAF_GLOBAL_HOST_CODE {
		return "", nil, nil
	}
	var h model.Hosts
	global.GWAF_LOCAL_DB.Where("code = ? and tenant_id = ? and user_code = ?",
		hostCode, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).First(&h)
	if h.Code == "" {
		return "", nil, errors.New("站点不存在")
	}
	// 全局占位站点（GLOBAL_HOST == 1）统一归一化到全局策略，避免出现两套“全局”
	if h.GLOBAL_HOST == 1 {
		return "", nil, nil
	}
	return hostCode, &h, nil
}

func (s *WafSpecialRuleService) ListRules(hostCode string, lang ...string) (SpecialRuleListResp, error) {
	normCode, h, err := normalizeSpecialHostCode(hostCode)
	if err != nil {
		return SpecialRuleListResp{}, err
	}
	isSite := normCode != "" && h != nil
	var siteOverrides map[string]string
	if isSite && h.DEFENSE_JSON != "" {
		var def model.HostsDefense
		if err := json.Unmarshal([]byte(h.DEFENSE_JSON), &def); err == nil {
			siteOverrides = def.SPECIAL_RULES
		}
	}
	ver, upPolicy, views := wafspecial.ListRuleViews(siteOverrides, isSite, lang...)
	return SpecialRuleListResp{
		PackVersion:   ver,
		UpgradePolicy: upPolicy,
		HostCode:      normCode,
		IsSite:        isSite,
		Locked:        wafspecial.IsLocked(""),
		Rules:         views,
	}, nil
}

func (s *WafSpecialRuleService) SaveRules(hostCode string, actions map[string]string, upgradePolicy string) error {
	normCode, h, err := normalizeSpecialHostCode(hostCode)
	if err != nil {
		return err
	}
	snap := wafspecial.CurrentSnapshot()
	if normCode == "" || h == nil {
		// 保存全局策略
		clean := make(map[string]string, len(actions))
		for id, act := range actions {
			if _, ok := snap.RuleByID[id]; !ok {
				continue
			}
			if !wafspecial.IsValidAction(act, false) {
				return errors.New("非法的动作值: " + act)
			}
			clean[id] = act
		}
		if upgradePolicy == "" {
			upgradePolicy = snap.UpgradePolicy
		}
		if !wafspecial.IsValidUpgradePolicy(upgradePolicy) {
			return errors.New("非法的升级接管策略: " + upgradePolicy)
		}
		rawBytes, err := json.Marshal(clean)
		if err != nil {
			return err
		}
		rawStr := string(rawBytes)
		if err := upsertSystemConfigValue("special_rule_global_policy", rawStr); err != nil {
			return err
		}
		if err := upsertSystemConfigValue("special_rule_upgrade_policy", upgradePolicy); err != nil {
			return err
		}
		global.GCONFIG_SPECIAL_RULE_GLOBAL_POLICY = rawStr
		global.GCONFIG_SPECIAL_RULE_UPGRADE_POLICY = upgradePolicy
		wafspecial.SetGlobalPolicy(clean, upgradePolicy)
		return nil
	}

	// 保存单站点覆写（只存非 inherit 项）
	var def model.HostsDefense
	if h.DEFENSE_JSON != "" {
		_ = json.Unmarshal([]byte(h.DEFENSE_JSON), &def)
	}
	cleanOv := make(map[string]string)
	for id, act := range actions {
		if _, ok := snap.RuleByID[id]; !ok {
			continue
		}
		if !wafspecial.IsValidAction(act, true) {
			return errors.New("非法的动作值: " + act)
		}
		if act != wafspecial.ActionInherit {
			cleanOv[id] = act
		}
	}
	if len(cleanOv) == 0 {
		def.SPECIAL_RULES = nil
	} else {
		def.SPECIAL_RULES = cleanOv
	}
	newDefenseBytes, err := json.Marshal(def)
	if err != nil {
		return err
	}
	newDefenseJSON := string(newDefenseBytes)
	res := global.GWAF_LOCAL_DB.Model(&model.Hosts{}).
		Where("code = ? and tenant_id = ? and user_code = ?", normCode, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
		Update("defense_json", newDefenseJSON)
	if res.Error != nil {
		return res.Error
	}
	h.DEFENSE_JSON = newDefenseJSON
	// 通知引擎热重载单站配置（非阻塞防测试环境下无消费者死锁）
	select {
	case global.GWAF_CHAN_HOST <- *h:
	default:
	}
	return nil
}

func (s *WafSpecialRuleService) ResetRules(hostCode string) error {
	normCode, _, err := normalizeSpecialHostCode(hostCode)
	if err != nil {
		return err
	}
	if normCode == "" {
		// 全局恢复官方推荐
		return s.SaveRules("", map[string]string{}, wafspecial.UpgradePolicyRecommended)
	}
	// 单站点清除全部覆写，恢复跟随全局
	return s.SaveRules(normCode, map[string]string{}, "")
}

// sanitizeDefenseSpecialRules 清洗 defense_json 中显式传入的 special_rules 字段：
// 仅保留当前规则库中已登记的规则 ID 且动作值合法（非 inherit）的条目，防止 OpenAPI 或异常请求写入非法键或垃圾数据。
func sanitizeDefenseSpecialRules(defenseJSON string) string {
	if strings.TrimSpace(defenseJSON) == "" {
		return defenseJSON
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(defenseJSON), &m); err != nil || m == nil {
		return defenseJSON
	}
	rawSpec, hasExplicit := m["special_rules"]
	if !hasExplicit {
		return defenseJSON
	}
	snap := wafspecial.CurrentSnapshot()
	clean := make(map[string]string)
	if rawMap, ok := rawSpec.(map[string]interface{}); ok {
		for id, v := range rawMap {
			if _, exists := snap.RuleByID[id]; !exists {
				continue
			}
			act, ok := v.(string)
			if !ok || !wafspecial.IsValidAction(act, true) || act == wafspecial.ActionInherit {
				continue
			}
			clean[id] = act
		}
	}
	if len(clean) == 0 {
		delete(m, "special_rules")
	} else {
		m["special_rules"] = clean
	}
	out, err := json.Marshal(m)
	if err != nil {
		return defenseJSON
	}
	return string(out)
}

// preserveDefenseSpecialRules 编辑站点保存 DEFENSE_JSON 时，若请求体未显式携带 "special_rules" 键
// （常规站点编辑页、旧版前端或开放平台只改基础开关的场景），自动保留原站点的 special_rules 覆写；
// 若调用方显式传了 "special_rules" 键（哪怕为空对象），则清洗合法项后尊重调用方意图。
func preserveDefenseSpecialRules(oldDefenseJSON, newDefenseJSON string) string {
	if strings.TrimSpace(newDefenseJSON) == "" {
		return newDefenseJSON
	}
	var newMap map[string]interface{}
	if err := json.Unmarshal([]byte(newDefenseJSON), &newMap); err != nil || newMap == nil {
		return newDefenseJSON
	}
	if _, hasExplicit := newMap["special_rules"]; hasExplicit {
		return sanitizeDefenseSpecialRules(newDefenseJSON)
	}
	if strings.TrimSpace(oldDefenseJSON) == "" {
		return newDefenseJSON
	}
	var oldMap map[string]interface{}
	if err := json.Unmarshal([]byte(oldDefenseJSON), &oldMap); err != nil || oldMap == nil {
		return newDefenseJSON
	}
	oldSpecial, ok := oldMap["special_rules"]
	if !ok || oldSpecial == nil {
		return newDefenseJSON
	}
	newMap["special_rules"] = oldSpecial
	merged, err := json.Marshal(newMap)
	if err != nil {
		return newDefenseJSON
	}
	return string(merged)
}

func upsertSystemConfigValue(item, value string) error {
	var existing model.SystemConfig
	global.GWAF_LOCAL_DB.Where("item = ? and tenant_id = ? and user_code = ?",
		item, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).First(&existing)
	if existing.Id != "" {
		return global.GWAF_LOCAL_DB.Model(&model.SystemConfig{}).
			Where("item = ? and tenant_id = ? and user_code = ?", item, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
			Updates(map[string]interface{}{
				"value":       value,
				"update_time": time.Now(),
			}).Error
	}
	cfg := model.SystemConfig{
		BaseOrm: baseorm.BaseOrm{
			Id:        item,
			USER_CODE: global.GWAF_USER_CODE,
			Tenant_ID: global.GWAF_TENANT_ID,
		},
		ItemClass: "system",
		Item:      item,
		Value:     value,
		ItemType:  "string",
	}
	return global.GWAF_LOCAL_DB.Create(&cfg).Error
}
