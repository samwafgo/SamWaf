package waf_service

import (
	"SamWaf/common/uuid"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/request"
	"SamWaf/utils"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	QuickAllowModeCreate = "create"
	QuickAllowModeMerge  = "merge"
	QuickAllowModeNoop   = "noop"

	maxQuickAllowInputFields = 20
	maxQuickAllowRuleFields  = 50
	maxQuickAllowPathLen     = 512
	maxQuickAllowFieldLen    = 128
	maxQuickAllowRuleNameLen = 100
)

// WafQuickAllowFieldResp 一键按路径+字段豁免的预览/执行结果
type WafQuickAllowFieldResp struct {
	Mode                  string   `json:"mode"`                     // create / merge / noop
	RuleCode              string   `json:"rule_code"`                // 目标规则码
	RuleName              string   `json:"rule_name"`                // 目标规则名称
	ExistingFields        []string `json:"existing_fields"`          // 合并前已有字段
	MergedFields          []string `json:"merged_fields"`            // 合并后全部字段
	GrlPreview            string   `json:"grl_preview"`              // 最终 GRL 文本
	AlreadyCovered        bool     `json:"already_covered"`          // 是否已被已有规则完全覆盖
	RuleChainMode         int64    `json:"rule_chain_mode"`          // 当前 rule_chain_mode（0默认 1规则优先）
	SwitchedRuleChainMode bool     `json:"switched_rule_chain_mode"` // 本次提交是否同步将 rule_chain_mode 切为 1
}

var (
	reQuickWhenClause    = regexp.MustCompile(`(?is)\bwhen\b([\s\S]*?)\bthen\b`)
	reQuickAllowFieldArg = regexp.MustCompile(`(?is)RF\s*\.\s*AllowField\s*\(([^)]*)\)`)
)

// QuickAllowField 根据日志归因生成或合并一条「按站点+路径+模块+字段」的 RF.AllowField 规则。
// DryRun=true 时仅做校验、合并判定与 GRL 预览，不写库。
func (receiver *WafRuleService) QuickAllowField(req request.WafQuickAllowFieldReq) (*WafQuickAllowFieldResp, error) {
	hostCode := strings.TrimSpace(req.HostCode)
	if hostCode == "" || hostCode == "0" || hostCode == global.GWAF_GLOBAL_HOST_CODE {
		return nil, errors.New("必须指定具体的生效站点，不支持全局一键字段加白")
	}
	var hostCnt int64
	if err := global.GWAF_LOCAL_DB.Model(&model.Hosts{}).
		Where("code = ? and tenant_id = ? and user_code = ?", hostCode, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
		Count(&hostCnt).Error; err != nil {
		return nil, fmt.Errorf("校验站点归属失败: %w", err)
	}
	if hostCnt == 0 {
		return nil, errors.New("目标站点不存在或无权操作")
	}

	matchMode := strings.ToLower(strings.TrimSpace(req.MatchMode))
	if matchMode == "" {
		matchMode = "exact"
	}
	if matchMode != "exact" && matchMode != "prefix" {
		return nil, errors.New("路径匹配模式仅支持 exact 或 prefix")
	}

	urlPath := strings.TrimSpace(req.URLPath)
	if err := validateQuickAllowPath(urlPath); err != nil {
		return nil, err
	}

	module := strings.ToUpper(strings.TrimSpace(req.Module))
	if !isAllowedFieldSkipModule(module) {
		return nil, fmt.Errorf("不支持的豁免模块: %s", req.Module)
	}

	inputFields, err := sanitizeQuickAllowFields(req.Fields)
	if err != nil {
		return nil, err
	}

	salience := req.Salience
	if salience <= 0 {
		salience = 10
	}
	if salience > 10000 {
		salience = 10000
	}

	whenExpr := buildQuickAllowWhenExpr(matchMode, urlPath)
	normTargetWhen := normalizeWhenExpr(whenExpr)

	// 查找同站点、同路径条件、同模块的已有启用 AllowField 手工规则
	var hostRules []model.Rules
	if err := global.GWAF_LOCAL_DB.
		Where("host_code = ? and tenant_id = ? and user_code = ? and rule_status = 1 and is_manual_rule = 1",
			hostCode, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
		Order("create_time asc").
		Find(&hostRules).Error; err != nil {
		return nil, fmt.Errorf("查询站点已有规则失败: %w", err)
	}

	var matchedRule *model.Rules
	var existingFields []string
	for i := range hostRules {
		r := &hostRules[i]
		act, actErr := utils.ExtractRuleActionForCheck(r.RuleContent)
		if actErr != nil || act.Action != utils.RuleActionAllow || act.SkipAll() || len(act.SkipModules) > 0 {
			continue
		}
		if len(act.SkipFields) != 1 {
			continue
		}
		if _, ok := act.SkipFields[module]; !ok {
			continue
		}
		if normalizeWhenExpr(extractWhenClause(r.RuleContent)) != normTargetWhen {
			continue
		}
		matchedRule = r
		existingFields = extractOriginalAllowFields(r.RuleContent)
		if len(existingFields) == 0 {
			existingFields = append(existingFields, act.SkipFields[module]...)
		}
		break
	}

	if matchedRule != nil {
		merged, added := mergeQuickAllowFields(existingFields, inputFields)
		if len(merged) > maxQuickAllowRuleFields {
			return nil, fmt.Errorf("单条规则豁免字段数不能超过 %d 个", maxQuickAllowRuleFields)
		}
		existSalience := utils.ExtractRuleSalience(matchedRule.RuleContent)
		if existSalience <= 0 {
			existSalience = salience
		}
		grl, err := buildAndVerifyQuickAllowGRL(matchedRule.RuleCode, matchedRule.RuleName, existSalience, whenExpr, module, merged)
		if err != nil {
			return nil, err
		}
		if added == 0 {
			switched, err := maybeEnableRuleChainPriority(req.DryRun, req.EnableRulePriority)
			if err != nil {
				return nil, err
			}
			return &WafQuickAllowFieldResp{
				Mode:                  QuickAllowModeNoop,
				RuleCode:              matchedRule.RuleCode,
				RuleName:              matchedRule.RuleName,
				ExistingFields:        existingFields,
				MergedFields:          merged,
				GrlPreview:            grl,
				AlreadyCovered:        true,
				RuleChainMode:         global.GCONFIG_RULE_CHAIN_MODE,
				SwitchedRuleChainMode: switched,
			}, nil
		}
		resp := &WafQuickAllowFieldResp{
			Mode:           QuickAllowModeMerge,
			RuleCode:       matchedRule.RuleCode,
			RuleName:       matchedRule.RuleName,
			ExistingFields: existingFields,
			MergedFields:   merged,
			GrlPreview:     grl,
			AlreadyCovered: false,
			RuleChainMode:  global.GCONFIG_RULE_CHAIN_MODE,
		}
		if req.DryRun {
			return resp, nil
		}
		ruleJSON := buildQuickAllowRuleJSON(hostCode, matchedRule.RuleName, existSalience, grl)
		updateMap := map[string]interface{}{
			"RuleContent":     grl,
			"RuleContentJSON": ruleJSON,
			"RuleVersion":     matchedRule.RuleVersion + 1,
			"UPDATE_TIME":     customtype.JsonTime(time.Now()),
		}
		// 租户插件不拦截 UPDATE，显式带 tenant_id 与 user_code
		if err := global.GWAF_LOCAL_DB.Model(&model.Rules{}).
			Where("rule_code = ? and host_code = ? and tenant_id = ? and user_code = ? and rule_status <> 999",
				matchedRule.RuleCode, hostCode, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
			Updates(updateMap).Error; err != nil {
			return nil, fmt.Errorf("更新合并规则失败: %w", err)
		}
		switched, err := maybeEnableRuleChainPriority(false, req.EnableRulePriority)
		if err != nil {
			return nil, err
		}
		resp.RuleChainMode = global.GCONFIG_RULE_CHAIN_MODE
		resp.SwitchedRuleChainMode = switched
		return resp, nil
	}

	// 新建规则
	ruleCode := uuid.GenUUID()
	ruleName := sanitizeQuickAllowRuleName(req.RuleName, module, urlPath)
	ruleName = receiver.ensureUniqueRuleName(hostCode, ruleName)

	grl, err := buildAndVerifyQuickAllowGRL(ruleCode, ruleName, salience, whenExpr, module, inputFields)
	if err != nil {
		return nil, err
	}
	resp := &WafQuickAllowFieldResp{
		Mode:           QuickAllowModeCreate,
		RuleCode:       ruleCode,
		RuleName:       ruleName,
		ExistingFields: []string{},
		MergedFields:   inputFields,
		GrlPreview:     grl,
		AlreadyCovered: false,
		RuleChainMode:  global.GCONFIG_RULE_CHAIN_MODE,
	}
	if req.DryRun {
		return resp, nil
	}
	ruleJSON := buildQuickAllowRuleJSON(hostCode, ruleName, salience, grl)
	newRule := &model.Rules{
		BaseOrm: baseorm.BaseOrm{
			Id:          uuid.GenUUID(),
			USER_CODE:   global.GWAF_USER_CODE,
			Tenant_ID:   global.GWAF_TENANT_ID,
			CREATE_TIME: customtype.JsonTime(time.Now()),
			UPDATE_TIME: customtype.JsonTime(time.Now()),
		},
		HostCode:        hostCode,
		RuleCode:        ruleCode,
		RuleName:        ruleName,
		RuleContent:     grl,
		RuleContentJSON: ruleJSON,
		RuleVersionName: "初版",
		RuleVersion:     1,
		IsPublicRule:    0,
		IsManualRule:    1,
		RuleStatus:      1,
	}
	if err := global.GWAF_LOCAL_DB.Create(newRule).Error; err != nil {
		return nil, fmt.Errorf("创建豁免规则失败: %w", err)
	}
	switched, err := maybeEnableRuleChainPriority(false, req.EnableRulePriority)
	if err != nil {
		return nil, err
	}
	resp.RuleChainMode = global.GCONFIG_RULE_CHAIN_MODE
	resp.SwitchedRuleChainMode = switched
	return resp, nil
}

// maybeEnableRuleChainPriority 当用户显式勾选且当前 rule_chain_mode != 1 时，落库并同步切换为规则优先模式（1）。
func maybeEnableRuleChainPriority(dryRun, enable bool) (bool, error) {
	if dryRun || !enable || global.GCONFIG_RULE_CHAIN_MODE == 1 {
		return false, nil
	}
	if err := global.GWAF_LOCAL_DB.Model(&model.SystemConfig{}).
		Where("item = ? and tenant_id = ? and user_code = ?", "rule_chain_mode", global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
		Updates(map[string]interface{}{
			"value":       "1",
			"update_time": customtype.JsonTime(time.Now()),
		}).Error; err != nil {
		return false, fmt.Errorf("切换 rule_chain_mode 失败: %w", err)
	}
	global.GCONFIG_RULE_CHAIN_MODE = 1
	return true, nil
}

func validateQuickAllowPath(urlPath string) error {
	if urlPath == "" || !strings.HasPrefix(urlPath, "/") {
		return errors.New("目标路径必须以 / 开头")
	}
	if urlPath == "/" {
		return errors.New("禁止对根路径 / 进行全站字段豁免，请精确到具体业务路径")
	}
	if len(urlPath) > maxQuickAllowPathLen {
		return fmt.Errorf("目标路径长度不能超过 %d 字符", maxQuickAllowPathLen)
	}
	if strings.ContainsAny(urlPath, "?#\r\n") {
		return errors.New("目标路径不能包含查询串(?)、锚点(#)或换行符")
	}
	for _, r := range urlPath {
		if r < 0x20 || r == 0x7f {
			return errors.New("目标路径包含非法控制字符")
		}
	}
	return nil
}

func isAllowedFieldSkipModule(mod string) bool {
	for _, allowed := range utils.RuleFieldSkipModules() {
		if mod == allowed {
			return true
		}
	}
	return false
}

func sanitizeQuickAllowFields(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("至少需要指定 1 个豁免字段")
	}
	if len(raw) > maxQuickAllowInputFields {
		return nil, fmt.Errorf("单次最多指定 %d 个豁免字段", maxQuickAllowInputFields)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, f := range raw {
		f = strings.TrimSpace(f)
		if f == "" {
			return nil, errors.New("豁免字段名不能为空")
		}
		if len(f) > maxQuickAllowFieldLen {
			return nil, fmt.Errorf("豁免字段名长度不能超过 %d 字符", maxQuickAllowFieldLen)
		}
		for _, r := range f {
			if r < 0x20 || r == 0x7f {
				return nil, errors.New("豁免字段名包含非法控制字符")
			}
		}
		low := strings.ToLower(f)
		if _, dup := seen[low]; dup {
			continue
		}
		seen[low] = struct{}{}
		out = append(out, f)
	}
	if len(out) == 0 {
		return nil, errors.New("至少需要指定 1 个有效豁免字段")
	}
	return out, nil
}

func buildQuickAllowWhenExpr(matchMode, urlPath string) string {
	esc := model.EscapeGrlString(urlPath)
	if matchMode == "prefix" {
		return fmt.Sprintf(`MF.URL.HasPrefix("%s") == true`, esc)
	}
	return fmt.Sprintf(`(MF.URL == "%s" || MF.URL.HasPrefix("%s?"))`, esc, esc)
}

func extractWhenClause(grl string) string {
	m := reQuickWhenClause.FindStringSubmatch(grl)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

func normalizeWhenExpr(expr string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(expr)), " ")
}

func extractOriginalAllowFields(grl string) []string {
	m := reQuickAllowFieldArg.FindStringSubmatch(grl)
	if len(m) < 2 {
		return nil
	}
	var args []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for i := 0; i < len(m[1]); i++ {
		c := m[1][i]
		if !inQuote {
			if c == '"' {
				inQuote = true
				cur.Reset()
			}
			continue
		}
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = false
			args = append(args, cur.String())
			continue
		}
		cur.WriteByte(c)
	}
	if len(args) < 2 {
		return nil
	}
	return args[1:]
}

func mergeQuickAllowFields(existing, incoming []string) ([]string, int) {
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	merged := make([]string, 0, len(existing)+len(incoming))
	for _, f := range existing {
		low := strings.ToLower(strings.TrimSpace(f))
		if low == "" {
			continue
		}
		if _, ok := seen[low]; !ok {
			seen[low] = struct{}{}
			merged = append(merged, strings.TrimSpace(f))
		}
	}
	added := 0
	for _, f := range incoming {
		low := strings.ToLower(strings.TrimSpace(f))
		if _, ok := seen[low]; ok {
			continue
		}
		seen[low] = struct{}{}
		merged = append(merged, strings.TrimSpace(f))
		added++
	}
	return merged, added
}

func sanitizeQuickAllowRuleName(customName, module, urlPath string) string {
	name := strings.TrimSpace(customName)
	if name == "" {
		name = fmt.Sprintf("误报加白-%s-%s", module, urlPath)
	}
	name = strings.ReplaceAll(name, "\r", " ")
	name = strings.ReplaceAll(name, "\n", " ")
	runes := []rune(name)
	if len(runes) > maxQuickAllowRuleNameLen {
		name = string(runes[:maxQuickAllowRuleNameLen])
	}
	return name
}

func (receiver *WafRuleService) ensureUniqueRuleName(hostCode, baseName string) string {
	if receiver.CheckIsExistApi(baseName, hostCode) == 0 {
		return baseName
	}
	for i := 2; i <= 99; i++ {
		candidate := fmt.Sprintf("%s-%d", baseName, i)
		if receiver.CheckIsExistApi(candidate, hostCode) == 0 {
			return candidate
		}
	}
	return fmt.Sprintf("%s-%d", baseName, time.Now().Unix()%10000)
}

func buildAndVerifyQuickAllowGRL(ruleCode, ruleName string, salience int, whenExpr, module string, fields []string) (string, error) {
	ident := "R" + strings.ReplaceAll(ruleCode, "-", "")
	quotedFields := make([]string, 0, len(fields))
	for _, f := range fields {
		quotedFields = append(quotedFields, `"`+model.EscapeGrlString(f)+`"`)
	}
	grl := fmt.Sprintf("rule %s \"%s\" salience %d {\n    when\n        %s\n    then\n        RF.AllowField(\"%s\", %s);\n}",
		ident,
		model.EscapeGrlString(ruleName),
		salience,
		whenExpr,
		module,
		strings.Join(quotedFields, ", "),
	)

	ruleHelper := &utils.RuleHelper{}
	if err := ruleHelper.CheckRuleAvailable(grl); err != nil {
		return "", fmt.Errorf("生成的规则未通过语法校验: %w", err)
	}
	names := utils.ExtractRuleNamesFromText(grl)
	if len(names) != 1 || !strings.EqualFold(names[0], ident) {
		return "", errors.New("生成的规则标识校验失败")
	}
	act, err := utils.ExtractRuleActionForCheck(grl)
	if err != nil {
		return "", fmt.Errorf("生成的规则动作校验失败: %w", err)
	}
	if act.Action != utils.RuleActionAllow || act.SkipAll() || len(act.SkipModules) > 0 || len(act.SkipFields) != 1 || len(act.SkipFields[module]) != len(fields) {
		return "", errors.New("生成的规则动作超出预期范围，已拒绝保存")
	}
	return grl, nil
}

func buildQuickAllowRuleJSON(hostCode, ruleName string, salience int, grl string) string {
	info := model.RuleInfo{
		IsManualRule: "1",
		RuleContent:  grl,
		RuleBase: model.RuleBase{
			Salience:       salience,
			RuleName:       ruleName,
			RuleDomainCode: hostCode,
		},
	}
	b, _ := json.Marshal(info)
	return string(b)
}
