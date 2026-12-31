package waf_service

import (
	"SamWaf/common/uuid"
	"SamWaf/common/zlog"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/request"
	"SamWaf/utils"
	"errors"
	"strings"
	"time"
)

type WafRuleService struct{}

var WafRuleServiceApp = new(WafRuleService)

// ErrRuleNameAlreadyExists 同站点下已存在同名有效规则
var ErrRuleNameAlreadyExists = errors.New("当前规则名称已经存在")

func (receiver *WafRuleService) AddApi(wafRuleAddReq request.WafRuleAddReq, ruleCode string, chsName string, hostCode string, ruleContent string) error {
	// 如果没有传入规则状态，默认为开启（1）
	ruleStatus := wafRuleAddReq.RuleStatus
	if ruleStatus != 0 && ruleStatus != 1 {
		ruleStatus = 1
	}
	exemptSafeBot := 0
	if wafRuleAddReq.ExemptSafeBot == 1 {
		exemptSafeBot = 1
	}

	var wafRule = &model.Rules{
		BaseOrm: baseorm.BaseOrm{
			Id:          uuid.GenUUID(),
			USER_CODE:   global.GWAF_USER_CODE,
			Tenant_ID:   global.GWAF_TENANT_ID,
			CREATE_TIME: customtype.JsonTime(time.Now()),
			UPDATE_TIME: customtype.JsonTime(time.Now()),
		},
		HostCode:        hostCode, //网站CODE
		RuleCode:        ruleCode,
		RuleName:        chsName,
		RuleContent:     ruleContent,
		RuleContentJSON: wafRuleAddReq.RuleJson, //TODO 后续考虑是否应该再从结构转一次
		RuleVersionName: "初版",
		RuleVersion:     1,
		IsPublicRule:    0,
		IsManualRule:    wafRuleAddReq.IsManualRule,
		RuleStatus:      ruleStatus,
		ExemptSafeBot:   exemptSafeBot,
	}
	global.GWAF_LOCAL_DB.Create(wafRule)
	return nil
}

/*
*

	false表明 不存在
*/
func (receiver *WafRuleService) CheckIsExistApi(ruleName string, hostCode string) int64 {
	var count int64 = 0
	err := global.GWAF_LOCAL_DB.Model(&model.Rules{}).Where("rule_name = ? and host_code = ? and rule_status<> 999", ruleName, hostCode).Count(&count).Error
	if err != nil {
		zlog.Error("检查是否存在错误", err)
	}
	return count
}

func (receiver *WafRuleService) ModifyApi(wafRuleEditReq request.WafRuleEditReq, chsName string, hostCode string, ruleContent string) error {
	var rule model.Rules

	global.GWAF_LOCAL_DB.Where("rule_name = ? and host_code= ? and rule_status <> 999",
		chsName, hostCode).Find(&rule)

	if rule.Id != "" && rule.RuleCode != wafRuleEditReq.CODE {

		return ErrRuleNameAlreadyExists
	}

	global.GWAF_LOCAL_DB.Where("rule_code=?", wafRuleEditReq.CODE).Find(&rule)

	// 如果没有传入规则状态，保持原有状态
	ruleStatus := wafRuleEditReq.RuleStatus
	if ruleStatus != 0 && ruleStatus != 1 {
		ruleStatus = rule.RuleStatus
	}
	exemptSafeBot := 0
	if wafRuleEditReq.ExemptSafeBot == 1 {
		exemptSafeBot = 1
	}

	ruleMap := map[string]interface{}{
		"HostCode":        hostCode,
		"RuleName":        chsName,
		"RuleContent":     ruleContent,
		"RuleContentJSON": wafRuleEditReq.RuleJson,
		"RuleVersionName": "初版",
		"RuleVersion":     rule.RuleVersion + 1,
		"user_code":       global.GWAF_USER_CODE,
		"IsPublicRule":    0,
		"IsManualRule":    wafRuleEditReq.IsManualRule,
		"RuleStatus":      ruleStatus,
		"exempt_safe_bot": exemptSafeBot,
		"UPDATE_TIME":     customtype.JsonTime(time.Now()),
	}
	err := global.GWAF_LOCAL_DB.Model(model.Rules{}).Where("rule_code = ? AND user_code = ? AND tenant_id = ?", wafRuleEditReq.CODE, global.GWAF_USER_CODE, global.GWAF_TENANT_ID).Updates(ruleMap).Error

	return err
}
func (receiver *WafRuleService) GetDetailApi(wafRuleDetailReq request.WafRuleDetailReq) model.Rules {
	var rules model.Rules
	global.GWAF_LOCAL_DB.Where("RULE_CODE=?  and rule_status<> 999", wafRuleDetailReq.CODE).Find(&rules)
	return rules
}
func (receiver *WafRuleService) GetDetailByCodeApi(ruleCode string) model.Rules {
	var webRule model.Rules
	global.GWAF_LOCAL_DB.Where("rule_code=?  and rule_status<> 999 ", ruleCode).Find(&webRule)
	return webRule
}

// CheckRuleCodeExistsNormalizedApi 按去横杠、忽略大小写归一化检查规则编码是否已存在，
// 防止手工代码编排复制旧规则（无横杠 R<uuid>）时绕过带横杠 UUID 的查重导致同站点 GRL 标识撞名。
func (receiver *WafRuleService) CheckRuleCodeExistsNormalizedApi(ruleCode string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(ruleCode), "-", ""))
	if norm == "" {
		return false
	}
	var count int64
	err := global.GWAF_LOCAL_DB.Model(&model.Rules{}).
		Where("LOWER(REPLACE(rule_code, '-', '')) = ? AND rule_status <> 999", norm).
		Count(&count).Error
	if err != nil {
		zlog.Error("检查规则编码是否存在错误", err)
		return false
	}
	return count > 0
}
func (receiver *WafRuleService) GetListApi(wafRuleSearchReq request.WafRuleSearchReq) ([]model.Rules, int64, error) {
	var total int64 = 0
	var rules []model.Rules
	/*where条件*/
	var whereField = ""
	var whereValues []interface{}
	//where字段
	whereField = "rule_status<>? "
	if len(wafRuleSearchReq.HostCode) > 0 {
		if len(whereField) > 0 {
			whereField = whereField + " and "
		}
		whereField = whereField + " host_code=? "
	}
	if len(wafRuleSearchReq.RuleName) > 0 {
		if len(whereField) > 0 {
			whereField = whereField + " and "
		}
		whereField = whereField + " rule_name=? "
	}
	if len(wafRuleSearchReq.RuleCode) > 0 {
		if len(whereField) > 0 {
			whereField = whereField + " and "
		}
		whereField = whereField + " rule_code=? "
	}
	//where字段赋值
	whereValues = append(whereValues, 999)
	if len(wafRuleSearchReq.HostCode) > 0 {
		whereValues = append(whereValues, wafRuleSearchReq.HostCode)
	}
	if len(wafRuleSearchReq.RuleName) > 0 {
		whereValues = append(whereValues, wafRuleSearchReq.RuleName)
	}
	if len(wafRuleSearchReq.RuleCode) > 0 {
		whereValues = append(whereValues, wafRuleSearchReq.RuleCode)
	}

	global.GWAF_LOCAL_DB.Model(&model.Rules{}).Where(whereField, whereValues...).Limit(wafRuleSearchReq.PageSize).Offset(wafRuleSearchReq.PageSize * (wafRuleSearchReq.PageIndex - 1)).Find(&rules)
	global.GWAF_LOCAL_DB.Model(&model.Rules{}).Where(whereField, whereValues...).Count(&total)

	fillRuleSalience(rules)
	return rules, total, nil
}

// fillRuleSalience 给列表数据补上优先级、动作类型及地区规则标记
// 优先级/动作/地区标记均从规则文本(GRL)骨架解析，避免冗余存储并保持手工与界面模式一致
func fillRuleSalience(rules []model.Rules) {
	for i := range rules {
		rules[i].Salience = utils.ExtractRuleSalience(rules[i].RuleContent)
		rules[i].RuleAction = utils.ExtractRulePrimaryAction(rules[i].RuleContent)
		if utils.IsGeoRuleText(rules[i].RuleContent) {
			rules[i].IsGeoRule = 1
		} else {
			rules[i].IsGeoRule = 0
		}
	}
}

func (receiver *WafRuleService) GetListByHostCodeApi(wafRuleSearchReq request.WafRuleSearchReq) ([]model.Rules, int64, error) {
	var total int64 = 0
	var rules []model.Rules
	// tenant/user 由 before_query 自动追加，这里只传 host_code（占位符与参数数须一致，避免参数顺移）
	global.GWAF_LOCAL_DB.Where("host_code = ? and rule_status <> 999 ",
		wafRuleSearchReq.HostCode).Limit(wafRuleSearchReq.PageSize).Offset(wafRuleSearchReq.PageSize * (wafRuleSearchReq.PageIndex - 1)).Find(&rules)
	global.GWAF_LOCAL_DB.Where("host_code = ? and rule_status <> 999",
		wafRuleSearchReq.HostCode).Model(&model.Rules{}).Count(&total)

	fillRuleSalience(rules)
	return rules, total, nil
}

func (receiver *WafRuleService) DelRuleApi(req request.WafRuleDelReq) error {
	var rule model.Rules
	err := global.GWAF_LOCAL_DB.Where("rule_code = ?", req.CODE).First(&rule).Error
	if err != nil {

		return errors.New("要删除的规则信息未找到")
	}
	ruleMap := map[string]interface{}{
		"RuleStatus":  "999",
		"RuleVersion": 999999,
	}
	err = global.GWAF_LOCAL_DB.Model(model.Rules{}).Where("rule_code = ?", req.CODE).Updates(ruleMap).Error
	if err != nil {

		return errors.New("删除失败")
	}
	return nil
}

// BatchDelApi 批量删除指定编码的规则
func (receiver *WafRuleService) BatchDelApi(req request.WafRuleBatchDelReq) error {
	if len(req.Codes) == 0 {
		return errors.New("删除编码列表不能为空")
	}

	// 先检查所有编码是否存在
	var count int64
	err := global.GWAF_LOCAL_DB.Model(&model.Rules{}).Where("rule_code IN ? AND user_code = ? AND tenant_id = ? AND rule_status <> 999", req.Codes, global.GWAF_USER_CODE, global.GWAF_TENANT_ID).Count(&count).Error
	if err != nil {
		return err
	}

	if count != int64(len(req.Codes)) {
		return errors.New("部分规则编码不存在")
	}

	// 执行批量删除（软删除）
	ruleMap := map[string]interface{}{
		"RuleStatus":  "999",
		"RuleVersion": 999999,
		"UPDATE_TIME": customtype.JsonTime(time.Now()),
	}
	err = global.GWAF_LOCAL_DB.Model(&model.Rules{}).Where("rule_code IN ? AND user_code = ? AND tenant_id = ?", req.Codes, global.GWAF_USER_CODE, global.GWAF_TENANT_ID).Updates(ruleMap).Error
	return err
}

// DelAllApi 删除指定网站的所有规则
func (receiver *WafRuleService) DelAllApi(req request.WafRuleDelAllReq) error {
	var whereCondition string
	var whereValues []interface{}

	if len(req.HostCode) > 0 {
		whereCondition = "host_code = ? AND user_code = ? AND tenant_id = ? AND rule_status <> 999"
		whereValues = append(whereValues, req.HostCode, global.GWAF_USER_CODE, global.GWAF_TENANT_ID)
	} else {
		whereCondition = "user_code = ? AND tenant_id = ? AND rule_status <> 999"
		whereValues = append(whereValues, global.GWAF_USER_CODE, global.GWAF_TENANT_ID)
	}

	// 先检查是否存在记录
	var count int64
	err := global.GWAF_LOCAL_DB.Model(&model.Rules{}).Where(whereCondition, whereValues...).Count(&count).Error
	if err != nil {
		return err
	}

	if count == 0 {
		return errors.New("没有规则记录")
	}

	// 执行删除（软删除）
	ruleMap := map[string]interface{}{
		"RuleStatus":  "999",
		"RuleVersion": 999999,
		"UPDATE_TIME": customtype.JsonTime(time.Now()),
	}
	err = global.GWAF_LOCAL_DB.Model(&model.Rules{}).Where(whereCondition, whereValues...).Updates(ruleMap).Error
	return err
}

// GetHostCodesByCodes 根据规则编码列表获取HostCode列表
func (receiver *WafRuleService) GetHostCodesByCodes(codes []string) ([]string, error) {
	var hostCodes []string
	err := global.GWAF_LOCAL_DB.Model(&model.Rules{}).Where("rule_code IN ? AND rule_status <> 999", codes).Pluck("host_code", &hostCodes).Error
	return hostCodes, err
}

// GetHostCodes 获取所有HostCode列表
func (receiver *WafRuleService) GetHostCodes() ([]string, error) {
	var hostCodes []string
	err := global.GWAF_LOCAL_DB.Model(&model.Rules{}).Where("rule_status <> 999").Pluck("host_code", &hostCodes).Error
	return hostCodes, err
}

// ModifyRuleStatusApi 修改规则状态
func (receiver *WafRuleService) ModifyRuleStatusApi(req request.WafRuleStatusReq) error {
	ruleMap := map[string]interface{}{
		"RuleStatus":  req.RULE_STATUS,
		"UPDATE_TIME": customtype.JsonTime(time.Now()),
	}

	err := global.GWAF_LOCAL_DB.Model(model.Rules{}).Where("rule_code=?", req.CODE).Updates(ruleMap).Error
	return err
}

// BatchSetExemptSafeBotApi 单条或批量设置规则的「自动放行已验证安全蜘蛛」开关，返回受影响的去重 host_code 列表与更新条数
func (receiver *WafRuleService) BatchSetExemptSafeBotApi(req request.WafRuleExemptSafeBotReq) ([]string, int64, error) {
	if len(req.Codes) == 0 {
		return nil, 0, errors.New("规则编码列表不能为空")
	}
	val := 0
	if req.ExemptSafeBot == 1 {
		val = 1
	}
	var matched []model.Rules
	err := global.GWAF_LOCAL_DB.Where("rule_code IN ? AND user_code = ? AND tenant_id = ? AND rule_status <> 999",
		req.Codes, global.GWAF_USER_CODE, global.GWAF_TENANT_ID).Find(&matched).Error
	if err != nil {
		return nil, 0, err
	}
	if len(matched) == 0 {
		return nil, 0, errors.New("未找到匹配的规则")
	}

	// 仅对拦截类规则写入（放行/仅记录规则跳过不修改）
	targetCodes := make([]string, 0, len(matched))
	hostSet := make(map[string]struct{})
	hostCodes := make([]string, 0)
	for _, r := range matched {
		if !utils.IsBlockRuleAction(utils.ExtractRulePrimaryAction(r.RuleContent)) {
			continue
		}
		targetCodes = append(targetCodes, r.RuleCode)
		if _, ok := hostSet[r.HostCode]; !ok {
			hostSet[r.HostCode] = struct{}{}
			hostCodes = append(hostCodes, r.HostCode)
		}
	}
	if len(targetCodes) == 0 {
		return nil, 0, nil
	}

	ruleMap := map[string]interface{}{
		"exempt_safe_bot": val,
		"UPDATE_TIME":     customtype.JsonTime(time.Now()),
	}
	tx := global.GWAF_LOCAL_DB.Model(&model.Rules{}).Where("rule_code IN ? AND user_code = ? AND tenant_id = ? AND rule_status <> 999",
		targetCodes, global.GWAF_USER_CODE, global.GWAF_TENANT_ID).Updates(ruleMap)
	if tx.Error != nil {
		return nil, 0, tx.Error
	}
	return hostCodes, int64(len(targetCodes)), nil
}

// listUnprotectedGeoRules 查询未开启安全蜘蛛保护的存量地区拦截规则
func (receiver *WafRuleService) listUnprotectedGeoRules(hostCode string) ([]model.Rules, error) {
	var all []model.Rules
	q := global.GWAF_LOCAL_DB.Where("user_code = ? AND tenant_id = ? AND rule_status <> 999 AND exempt_safe_bot = 0",
		global.GWAF_USER_CODE, global.GWAF_TENANT_ID)
	if hostCode != "" {
		q = q.Where("host_code = ?", hostCode)
	}
	if err := q.Find(&all).Error; err != nil {
		return nil, err
	}
	out := make([]model.Rules, 0)
	for _, r := range all {
		if utils.IsGeoRuleText(r.RuleContent) && utils.IsBlockRuleAction(utils.ExtractRulePrimaryAction(r.RuleContent)) {
			out = append(out, r)
		}
	}
	return out, nil
}

// GetUnprotectedGeoCountApi 统计未开启安全蜘蛛保护的存量地区拦截规则数量
func (receiver *WafRuleService) GetUnprotectedGeoCountApi(hostCode string) (int64, error) {
	list, err := receiver.listUnprotectedGeoRules(hostCode)
	if err != nil {
		return 0, err
	}
	return int64(len(list)), nil
}

// EnableAllGeoExemptSafeBotApi 一键为所有存量未保护的地区拦截规则开启安全蜘蛛保护
func (receiver *WafRuleService) EnableAllGeoExemptSafeBotApi(hostCode string) ([]string, int64, error) {
	list, err := receiver.listUnprotectedGeoRules(hostCode)
	if err != nil {
		return nil, 0, err
	}
	if len(list) == 0 {
		return nil, 0, nil
	}
	codes := make([]string, 0, len(list))
	hostSet := make(map[string]struct{})
	hostCodes := make([]string, 0)
	for _, r := range list {
		codes = append(codes, r.RuleCode)
		if _, ok := hostSet[r.HostCode]; !ok {
			hostSet[r.HostCode] = struct{}{}
			hostCodes = append(hostCodes, r.HostCode)
		}
	}
	ruleMap := map[string]interface{}{
		"exempt_safe_bot": 1,
		"UPDATE_TIME":     customtype.JsonTime(time.Now()),
	}
	if err := global.GWAF_LOCAL_DB.Model(&model.Rules{}).Where("rule_code IN ? AND user_code = ? AND tenant_id = ? AND rule_status <> 999",
		codes, global.GWAF_USER_CODE, global.GWAF_TENANT_ID).Updates(ruleMap).Error; err != nil {
		return nil, 0, err
	}
	return hostCodes, int64(len(codes)), nil
}
