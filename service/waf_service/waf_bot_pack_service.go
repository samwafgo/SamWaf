package waf_service

import (
	"SamWaf/common/uuid"
	"SamWaf/common/zlog"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/wafbot"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var reBotOverrideCode = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

type WafBotPackService struct{}

var WafBotPackServiceApp = new(WafBotPackService)

type BotPackListResp struct {
	PackVersion               string           `json:"pack_version"`
	UpdatedAt                 string           `json:"updated_at"`
	Locked                    bool             `json:"locked"`
	ThreatExcludeVerifiedBots bool             `json:"threat_exclude_verified_bots"`
	ActiveOfficialCIDRCount   int              `json:"active_official_cidr_count"`
	EnabledBotCount           int              `json:"enabled_bot_count"`
	TotalBotCount             int              `json:"total_bot_count"`
	Bots                      []wafbot.BotView `json:"bots"`
}

type BotPackSaveReq struct {
	Code        string `json:"code"`
	Name        string `json:"name"`
	IsCustom    bool   `json:"is_custom"`
	Enabled     bool   `json:"enabled"`
	UAKeywords  string `json:"ua_keywords"`
	PTRSuffixes string `json:"ptr_suffixes"`
	ExtraCIDRs  string `json:"extra_cidrs"`
	Remarks     string `json:"remarks"`
}

// ReloadOverridesFromDB 从核心库加载全部用户覆盖与自定义爬虫并同步到 wafbot 内存快照。
func (s *WafBotPackService) ReloadOverridesFromDB() error {
	if global.GWAF_LOCAL_DB == nil {
		return nil
	}
	var rows []model.BotProviderOverride
	if err := global.GWAF_LOCAL_DB.Where("tenant_id = ? AND user_code = ?", global.GWAF_TENANT_ID, global.GWAF_USER_CODE).Find(&rows).Error; err != nil {
		zlog.Warn("wafbot: 加载爬虫库覆盖配置失败", "err", err.Error())
		return err
	}
	overrides := make([]wafbot.BotOverride, 0, len(rows))
	for _, r := range rows {
		overrides = append(overrides, wafbot.BotOverride{
			Code:        r.Code,
			Name:        r.Name,
			IsCustom:    r.IsCustom == 1,
			Enabled:     r.Enabled == 1,
			UAKeywords:  wafbot.SplitCleanList(r.UAKeywords),
			PTRSuffixes: wafbot.SplitCleanList(r.PTRSuffixes),
			ExtraCIDRs:  wafbot.SplitCleanList(r.ExtraCIDRs),
			Remarks:     r.Remarks,
		})
	}
	wafbot.SetOverrides(overrides)
	return nil
}

// List 获取爬虫库全量视图与运行状态
func (s *WafBotPackService) List() *BotPackListResp {
	ver, updatedAt, views := wafbot.ListBotViews()
	enabledCnt := 0
	for _, v := range views {
		if v.Enabled {
			enabledCnt++
		}
	}
	return &BotPackListResp{
		PackVersion:               ver,
		UpdatedAt:                 updatedAt,
		Locked:                    wafbot.IsLocked(""),
		ThreatExcludeVerifiedBots: global.GCONFIG_THREAT_EXCLUDE_VERIFIED_BOTS == 1,
		ActiveOfficialCIDRCount:   len(wafbot.ActiveOfficialCIDRs()),
		EnabledBotCount:           enabledCnt,
		TotalBotCount:             len(views),
		Bots:                      views,
	}
}

// Save 保存内置覆盖或新增/修改自定义爬虫（强校验 CIDR 与防纯 UA 放行）
func (s *WafBotPackService) Save(req BotPackSaveReq) error {
	if global.GWAF_LOCAL_DB == nil {
		return errors.New("数据库未初始化")
	}
	code := strings.ToLower(strings.TrimSpace(req.Code))
	if req.IsCustom && code == "" {
		code = "custom_" + strings.ReplaceAll(uuid.GenUUID(), "-", "")[:12]
	}
	if !reBotOverrideCode.MatchString(code) {
		return fmt.Errorf("爬虫标识格式非法（仅支持小写字母、数字、下划线和短横线）: %q", code)
	}

	snap := wafbot.CurrentSnapshot()
	existingBot := (*wafbot.CompiledBot)(nil)
	if snap != nil {
		existingBot = snap.BotByCode[code]
	}
	isBuiltin := existingBot != nil && !existingBot.IsCustom
	if req.IsCustom && isBuiltin {
		return fmt.Errorf("标识 %q 已被内置爬虫占用，请更换标识", code)
	}
	if !req.IsCustom && !isBuiltin {
		return fmt.Errorf("未找到内置爬虫 %q", code)
	}

	extraCIDRs := wafbot.SplitCleanList(req.ExtraCIDRs)
	if _, err := wafbot.ParseAndValidateCIDRs(extraCIDRs); err != nil {
		return err
	}
	uaList := wafbot.SplitCleanList(req.UAKeywords)
	ptrList := wafbot.SplitCleanList(req.PTRSuffixes)
	for _, p := range ptrList {
		if !strings.HasPrefix(p, ".") || !strings.HasSuffix(p, ".") {
			return fmt.Errorf("PTR 域名后缀必须以 '.' 开头和结尾（如 .example.com.）: %q", p)
		}
	}

	if req.IsCustom {
		if strings.TrimSpace(req.Name) == "" {
			return errors.New("自定义爬虫名称不能为空")
		}
		if len(uaList) == 0 {
			return errors.New("自定义爬虫至少需要配置一个 UA 关键字")
		}
		if len(extraCIDRs) == 0 && len(ptrList) == 0 {
			return errors.New("安全限制：禁止纯 UA 放行，自定义爬虫必须至少配置手动 CIDR 或 PTR 后缀之一")
		}
	}

	enabledInt := 0
	if req.Enabled {
		enabledInt = 1
	}
	isCustomInt := 0
	if req.IsCustom {
		isCustomInt = 1
	}

	now := customtype.JsonTime(time.Now())
	var cur model.BotProviderOverride
	err := global.GWAF_LOCAL_DB.Where("code = ? AND tenant_id = ? AND user_code = ?", code, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).First(&cur).Error
	if err != nil {
		row := model.BotProviderOverride{
			BaseOrm: baseorm.BaseOrm{
				Id:          uuid.GenUUID(),
				USER_CODE:   global.GWAF_USER_CODE,
				Tenant_ID:   global.GWAF_TENANT_ID,
				CREATE_TIME: now,
				UPDATE_TIME: now,
			},
			Code:        code,
			Name:        strings.TrimSpace(req.Name),
			IsCustom:    isCustomInt,
			Enabled:     enabledInt,
			UAKeywords:  strings.Join(uaList, "\n"),
			PTRSuffixes: strings.Join(ptrList, "\n"),
			ExtraCIDRs:  strings.Join(extraCIDRs, "\n"),
			Remarks:     strings.TrimSpace(req.Remarks),
		}
		if err := global.GWAF_LOCAL_DB.Create(&row).Error; err != nil {
			return fmt.Errorf("保存爬虫配置失败: %w", err)
		}
	} else {
		updates := map[string]interface{}{
			"name":         strings.TrimSpace(req.Name),
			"is_custom":    isCustomInt,
			"enabled":      enabledInt,
			"ua_keywords":  strings.Join(uaList, "\n"),
			"ptr_suffixes": strings.Join(ptrList, "\n"),
			"extra_cidrs":  strings.Join(extraCIDRs, "\n"),
			"remarks":      strings.TrimSpace(req.Remarks),
			"update_time":  now,
		}
		if err := global.GWAF_LOCAL_DB.Model(&model.BotProviderOverride{}).
			Where("id = ? AND tenant_id = ? AND user_code = ?", cur.Id, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
			Updates(updates).Error; err != nil {
			return fmt.Errorf("更新爬虫配置失败: %w", err)
		}
	}

	return s.ReloadOverridesFromDB()
}

// Toggle 快捷启用/停用爬虫
func (s *WafBotPackService) Toggle(code string, enabled bool) error {
	code = strings.ToLower(strings.TrimSpace(code))
	snap := wafbot.CurrentSnapshot()
	if snap == nil || snap.BotByCode[code] == nil {
		return fmt.Errorf("未找到爬虫 %q", code)
	}
	b := snap.BotByCode[code]
	return s.Save(BotPackSaveReq{
		Code:        b.Code,
		Name:        b.Name,
		IsCustom:    b.IsCustom,
		Enabled:     enabled,
		UAKeywords:  strings.Join(b.ExtraUA, "\n"),
		PTRSuffixes: strings.Join(b.ExtraPTR, "\n"),
		ExtraCIDRs:  strings.Join(b.ExtraCIDRs, "\n"),
		Remarks:     b.Remarks,
	})
}

// Delete 删除自定义爬虫（内置爬虫不可删除）
func (s *WafBotPackService) Delete(code string) error {
	if global.GWAF_LOCAL_DB == nil {
		return errors.New("数据库未初始化")
	}
	code = strings.ToLower(strings.TrimSpace(code))
	snap := wafbot.CurrentSnapshot()
	if snap != nil {
		if b := snap.BotByCode[code]; b != nil && !b.IsCustom {
			return errors.New("内置搜索引擎爬虫不可删除，如需关闭请停用开关")
		}
	}
	if err := global.GWAF_LOCAL_DB.
		Where("code = ? AND is_custom = 1 AND tenant_id = ? AND user_code = ?", code, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
		Delete(&model.BotProviderOverride{}).Error; err != nil {
		return fmt.Errorf("删除自定义爬虫失败: %w", err)
	}
	return s.ReloadOverridesFromDB()
}

// SetThreatExcludeVerifiedBots 切换「威胁情报自动排除主流搜索引擎官方段」开关并立即联动重算对账
func (s *WafBotPackService) SetThreatExcludeVerifiedBots(enabled bool) error {
	val := int64(0)
	valStr := "0"
	if enabled {
		val = 1
		valStr = "1"
	}
	if global.GWAF_LOCAL_DB != nil {
		var cur model.SystemConfig
		err := global.GWAF_LOCAL_DB.Where("item = ? AND tenant_id = ? AND user_code = ?", "threat_exclude_verified_bots", global.GWAF_TENANT_ID, global.GWAF_USER_CODE).First(&cur).Error
		if err == nil {
			_ = global.GWAF_LOCAL_DB.Model(&model.SystemConfig{}).
				Where("id = ? AND tenant_id = ? AND user_code = ?", cur.Id, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
				Updates(map[string]interface{}{"value": valStr, "update_time": customtype.JsonTime(time.Now())}).Error
		}
	}
	global.GCONFIG_THREAT_EXCLUDE_VERIFIED_BOTS = val
	WafThreatIPExcludeServiceApp.NotifySourceChanged()
	return nil
}
