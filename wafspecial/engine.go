package wafspecial

import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"fmt"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"
)

//go:embed rules/builtin.yaml
var builtinYAML []byte

type compiledCond struct {
	anyOf         []*compiledCond
	allOf         []*compiledCond
	target        string
	headerName    string
	equalsLower   string
	hasEquals     bool
	containsLower []string
	hexBytes      [][]byte
	op            string
}

type compiledRule struct {
	spec      RuleSpec
	prefilter *compiledCond
	match     *compiledCond
}

// GlobalSnapshot 不可变全局策略快照，请求热路径无锁读取
type GlobalSnapshot struct {
	PackVersion   string
	UpgradePolicy string
	GlobalPolicy  map[string]string
	AllRules      []*compiledRule
	ReqRules      []*compiledRule
	RespRules     []*compiledRule
	RuleByID      map[string]*compiledRule
}

var (
	basePack       RulePack
	baseCompiled   []*compiledRule
	globalSnapshot atomic.Pointer[GlobalSnapshot]
)

func init() {
	pack, compiled, err := loadRulePack(builtinYAML)
	if err != nil {
		panic("wafspecial: load builtin.yaml failed: " + err.Error())
	}
	basePack = pack
	baseCompiled = compiled
	SetGlobalPolicy(nil, UpgradePolicyRecommended)
}

func loadRulePack(raw []byte) (RulePack, []*compiledRule, error) {
	var pack RulePack
	if err := yaml.Unmarshal(raw, &pack); err != nil {
		return pack, nil, err
	}
	out := make([]*compiledRule, 0, len(pack.Rules))
	for _, spec := range pack.Rules {
		if spec.Deprecated {
			continue
		}
		if spec.Match == nil {
			return pack, nil, fmt.Errorf("rule %s missing match", spec.ID)
		}
		mc, err := compileCondition(spec.Match)
		if err != nil {
			return pack, nil, fmt.Errorf("rule %s compile match: %w", spec.ID, err)
		}
		var pc *compiledCond
		if spec.Prefilter != nil {
			pc, err = compileCondition(spec.Prefilter)
			if err != nil {
				return pack, nil, fmt.Errorf("rule %s compile prefilter: %w", spec.ID, err)
			}
		}
		if spec.CVEs == nil {
			spec.CVEs = []string{}
		}
		out = append(out, &compiledRule{
			spec:      spec,
			prefilter: pc,
			match:     mc,
		})
	}
	return pack, out, nil
}

func compileCondition(c *ConditionSpec) (*compiledCond, error) {
	cc := &compiledCond{
		target: strings.TrimSpace(c.Target),
		op:     strings.TrimSpace(c.Op),
	}
	if strings.HasPrefix(cc.target, "header:") {
		cc.headerName = strings.TrimSpace(strings.TrimPrefix(cc.target, "header:"))
		cc.target = "header"
	}
	if c.Equals != "" {
		cc.hasEquals = true
		cc.equalsLower = strings.ToLower(c.Equals)
	}
	for _, kw := range c.ContainsAnyICase {
		if kw != "" {
			cc.containsLower = append(cc.containsLower, strings.ToLower(kw))
		}
	}
	for _, hx := range c.HexContains {
		b, err := hex.DecodeString(strings.TrimSpace(hx))
		if err != nil {
			return nil, fmt.Errorf("invalid hex %q: %w", hx, err)
		}
		cc.hexBytes = append(cc.hexBytes, b)
	}
	for i := range c.AnyOf {
		sub, err := compileCondition(&c.AnyOf[i])
		if err != nil {
			return nil, err
		}
		cc.anyOf = append(cc.anyOf, sub)
	}
	for i := range c.AllOf {
		sub, err := compileCondition(&c.AllOf[i])
		if err != nil {
			return nil, err
		}
		cc.allOf = append(cc.allOf, sub)
	}
	return cc, nil
}

// SetGlobalPolicy 原子更新全局专项防护策略快照（并发安全、零锁热路径）
func SetGlobalPolicy(policy map[string]string, upgradePolicy string) {
	if !IsValidUpgradePolicy(upgradePolicy) {
		upgradePolicy = UpgradePolicyRecommended
	}
	cleanPolicy := make(map[string]string, len(policy))
	for k, v := range policy {
		if IsValidAction(v, false) {
			cleanPolicy[k] = v
		}
	}
	snap := &GlobalSnapshot{
		PackVersion:   basePack.Version,
		UpgradePolicy: upgradePolicy,
		GlobalPolicy:  cleanPolicy,
		AllRules:      make([]*compiledRule, 0, len(baseCompiled)),
		ReqRules:      make([]*compiledRule, 0, len(baseCompiled)),
		RespRules:     make([]*compiledRule, 0, len(baseCompiled)),
		RuleByID:      make(map[string]*compiledRule, len(baseCompiled)),
	}
	for _, r := range baseCompiled {
		snap.AllRules = append(snap.AllRules, r)
		snap.RuleByID[r.spec.ID] = r
		if r.spec.Phase == PhaseResponse {
			snap.RespRules = append(snap.RespRules, r)
		} else {
			snap.ReqRules = append(snap.ReqRules, r)
		}
	}
	globalSnapshot.Store(snap)
}

// CurrentSnapshot 获取当前只读全局快照
func CurrentSnapshot() *GlobalSnapshot {
	return globalSnapshot.Load()
}

// ResolveGlobalAction 计算某条规则在全局视角下的生效动作
func (s *GlobalSnapshot) ResolveGlobalAction(spec RuleSpec) string {
	if act, ok := s.GlobalPolicy[spec.ID]; ok && IsValidAction(act, false) {
		return act
	}
	switch s.UpgradePolicy {
	case UpgradePolicyObserve:
		return ActionObserve
	case UpgradePolicyOff:
		return ActionOff
	default:
		if IsValidAction(spec.DefaultAction, false) {
			return spec.DefaultAction
		}
		return ActionObserve
	}
}

// ResolveEffectiveAction 计算某条规则在给定站点覆写下的最终生效动作
func (s *GlobalSnapshot) ResolveEffectiveAction(spec RuleSpec, siteOverrides map[string]string) string {
	if len(siteOverrides) > 0 {
		if act, ok := siteOverrides[spec.ID]; ok && IsValidAction(act, false) {
			return act
		}
	}
	return s.ResolveGlobalAction(spec)
}

// HasActiveResponseRules 判断当前站点是否启用了至少 1 条响应类专项规则（用于热路径 O(1) 剪枝）
func HasActiveResponseRules(siteOverrides map[string]string) bool {
	snap := CurrentSnapshot()
	if snap == nil || len(snap.RespRules) == 0 {
		return false
	}
	for _, r := range snap.RespRules {
		if snap.ResolveEffectiveAction(r.spec, siteOverrides) != ActionOff {
			return true
		}
	}
	return false
}

func pickNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func langBaseCode(lang string) string {
	s := strings.TrimSpace(lang)
	if s == "" {
		return "zh"
	}
	if idx := strings.IndexByte(s, ','); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if idx := strings.IndexByte(s, ';'); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	s = strings.ReplaceAll(strings.ToLower(s), "-", "_")
	if idx := strings.IndexByte(s, '_'); idx > 0 {
		return s[:idx]
	}
	return s
}

// Localized 按请求语言返回裁剪后的展示文案：targetLang -> en；有 i18n 的规则绝不回退到顶层中文。
// 无 i18n 的旧规则保持兼容：任何语言都返回顶层默认中文。
func (sp RuleSpec) Localized(lang string) RuleTextI18n {
	base := langBaseCode(lang)
	def := RuleTextI18n{
		ShortName:    sp.ShortName,
		Name:         sp.Name,
		CategoryName: sp.CategoryName,
		PhaseLabel:   sp.PhaseLabel,
		Summary:      sp.Summary,
		Detail:       sp.Detail,
		FPTip:        sp.FPTip,
	}
	if base == "zh" || len(sp.I18n) == 0 {
		return def
	}
	en := sp.I18n["en"]
	var target RuleTextI18n
	if base != "en" {
		if v, ok := sp.I18n[base]; ok {
			target = v
		}
	}
	return RuleTextI18n{
		ShortName:    pickNonEmpty(target.ShortName, en.ShortName),
		Name:         pickNonEmpty(target.Name, en.Name),
		CategoryName: pickNonEmpty(target.CategoryName, en.CategoryName),
		PhaseLabel:   pickNonEmpty(target.PhaseLabel, en.PhaseLabel),
		Summary:      pickNonEmpty(target.Summary, en.Summary),
		Detail:       pickNonEmpty(target.Detail, en.Detail),
		FPTip:        pickNonEmpty(target.FPTip, en.FPTip),
	}
}

// ListRuleViews 返回供管理端展示的规则视图列表（isSite=false 为全局视角，isSite=true 为单站点视角）
func ListRuleViews(siteOverrides map[string]string, isSite bool, lang ...string) (string, string, []RuleView) {
	reqLang := ""
	if len(lang) > 0 {
		reqLang = lang[0]
	}
	localized := langBaseCode(reqLang) != "zh"
	snap := CurrentSnapshot()
	views := make([]RuleView, 0, len(snap.AllRules))
	for _, r := range snap.AllRules {
		sp := r.spec
		gAct := snap.ResolveGlobalAction(sp)
		sAct := ""
		effAct := gAct
		if isSite {
			sAct = ActionInherit
			if len(siteOverrides) > 0 {
				if ov, ok := siteOverrides[sp.ID]; ok && IsValidAction(ov, false) {
					sAct = ov
					effAct = ov
				}
			}
		}
		cves := make([]string, len(sp.CVEs))
		copy(cves, sp.CVEs)
		loc := sp.Localized(reqLang)
		views = append(views, RuleView{
			ID:                 sp.ID,
			ShortName:          loc.ShortName,
			Name:               loc.Name,
			Category:           sp.Category,
			CategoryName:       loc.CategoryName,
			CVEs:               cves,
			Phase:              sp.Phase,
			PhaseLabel:         loc.PhaseLabel,
			RiskLevel:          sp.RiskLevel,
			DefaultAction:      sp.DefaultAction,
			Since:              sp.Since,
			Source:             sp.Source,
			ResponseActionMode: sp.ResponseActionMode,
			Summary:            loc.Summary,
			Detail:             loc.Detail,
			FPTip:              loc.FPTip,
			GlobalAction:       gAct,
			SiteAction:         sAct,
			EffectiveAction:    effAct,
			Localized:          localized,
		})
	}
	return snap.PackVersion, snap.UpgradePolicy, views
}

// EvalRequest 请求阶段专项防护检测：优先返回 block 命中；若仅有 observe 命中则返回首条观察记录。
func EvalRequest(in RequestInput, siteOverrides map[string]string) MatchResult {
	snap := CurrentSnapshot()
	if snap == nil || len(snap.ReqRules) == 0 {
		return MatchResult{}
	}
	var firstObserve MatchResult
	for _, r := range snap.ReqRules {
		act := snap.ResolveEffectiveAction(r.spec, siteOverrides)
		if act == ActionOff {
			continue
		}
		if r.prefilter != nil && !evalReqCond(r.prefilter, in) {
			continue
		}
		if !evalReqCond(r.match, in) {
			continue
		}
		res := MatchResult{
			Hit:       true,
			Action:    act,
			RuleID:    r.spec.ID,
			ShortName: r.spec.ShortName,
			RuleName:  r.spec.Name,
			RiskLevel: r.spec.RiskLevel,
			LogLabel:  FormatLogLabel(r.spec.ID, r.spec.ShortName, act, PhaseRequest),
		}
		if act == ActionBlock {
			return res
		}
		if !firstObserve.Hit {
			firstObserve = res
		}
	}
	return firstObserve
}

// EvalResponse 响应阶段专项防护检测（严格限定文本/JSON 且 <= 256KB）
func EvalResponse(in ResponseInput, siteOverrides map[string]string) MatchResult {
	if len(in.Body) == 0 || len(in.Body) > MaxResponseInspectBytes {
		return MatchResult{}
	}
	if !IsInspectableResponseType(in.ContentType) {
		return MatchResult{}
	}
	snap := CurrentSnapshot()
	if snap == nil || len(snap.RespRules) == 0 {
		return MatchResult{}
	}
	bodyStr := string(in.Body)
	bodyLower := strings.ToLower(bodyStr)
	var firstObserve MatchResult
	for _, r := range snap.RespRules {
		act := snap.ResolveEffectiveAction(r.spec, siteOverrides)
		if act == ActionOff {
			continue
		}
		if !evalRespCond(r.match, in.Body, bodyStr, bodyLower) {
			continue
		}
		res := MatchResult{
			Hit:       true,
			Action:    act,
			RuleID:    r.spec.ID,
			ShortName: r.spec.ShortName,
			RuleName:  r.spec.Name,
			RiskLevel: r.spec.RiskLevel,
			LogLabel:  FormatLogLabel(r.spec.ID, r.spec.ShortName, act, PhaseResponse),
		}
		if act == ActionBlock {
			res.MaskedBody = SafeMaskResponse(in.ContentType, in.Body)
			return res
		}
		if !firstObserve.Hit {
			firstObserve = res
		}
	}
	return firstObserve
}

func evalReqCond(c *compiledCond, in RequestInput) bool {
	if len(c.anyOf) > 0 {
		for _, sub := range c.anyOf {
			if evalReqCond(sub, in) {
				return true
			}
		}
		return false
	}
	if len(c.allOf) > 0 {
		for _, sub := range c.allOf {
			if !evalReqCond(sub, in) {
				return false
			}
		}
		return true
	}
	vals := resolveReqTarget(c.target, c.headerName, in)
	for _, val := range vals {
		if val == "" {
			continue
		}
		if matchLeafValue(c, val) {
			return true
		}
	}
	return false
}

func resolveReqTarget(target, headerName string, in RequestInput) []string {
	switch target {
	case "method":
		return []string{in.Method}
	case "url_path_decoded":
		return []string{in.URLPathDecoded}
	case "raw_url":
		return []string{in.RawURL}
	case "raw_header":
		return []string{in.RawHeader}
	case "header":
		if in.GetHeader != nil {
			return []string{in.GetHeader(headerName)}
		}
		return nil
	case "body_decoded":
		if in.IsBinaryBody || in.IsMultipart {
			return nil
		}
		return []string{in.BodyDecoded}
	case "multipart_fields":
		if in.MultipartFields != "" {
			return []string{in.MultipartFields}
		}
		if in.IsMultipart && !in.IsBinaryBody {
			return []string{in.BodyDecoded}
		}
		return nil
	case "url_or_body":
		out := []string{in.RawURL, in.URLPathDecoded, in.RawQueryDecoded}
		if !in.IsBinaryBody && !in.IsMultipart && in.BodyDecoded != "" {
			out = append(out, in.BodyDecoded)
		}
		return out
	case "any_request_text":
		out := []string{in.RawURL, in.URLPathDecoded, in.RawQueryDecoded, in.RawHeader}
		if !in.IsBinaryBody && !in.IsMultipart && in.BodyDecoded != "" {
			out = append(out, in.BodyDecoded)
		}
		if in.MultipartFields != "" {
			out = append(out, in.MultipartFields)
		}
		return out
	default:
		return nil
	}
}

func evalRespCond(c *compiledCond, raw []byte, bodyStr, bodyLower string) bool {
	if len(c.anyOf) > 0 {
		for _, sub := range c.anyOf {
			if evalRespCond(sub, raw, bodyStr, bodyLower) {
				return true
			}
		}
		return false
	}
	if len(c.allOf) > 0 {
		for _, sub := range c.allOf {
			if !evalRespCond(sub, raw, bodyStr, bodyLower) {
				return false
			}
		}
		return true
	}
	if c.hasEquals && bodyLower == c.equalsLower {
		return true
	}
	for _, kw := range c.containsLower {
		if strings.Contains(bodyLower, kw) {
			return true
		}
	}
	for _, hx := range c.hexBytes {
		if bytes.Contains(raw, hx) {
			return true
		}
	}
	if c.op != "" && EvalBuiltinOp(c.op, bodyStr) {
		return true
	}
	return false
}

func matchLeafValue(c *compiledCond, val string) bool {
	if c.hasEquals {
		return strings.EqualFold(val, c.equalsLower)
	}
	if len(c.containsLower) > 0 {
		lower := strings.ToLower(val)
		for _, kw := range c.containsLower {
			if strings.Contains(lower, kw) {
				return true
			}
		}
	}
	if len(c.hexBytes) > 0 {
		raw := []byte(val)
		for _, hx := range c.hexBytes {
			if bytes.Contains(raw, hx) {
				return true
			}
		}
	}
	if c.op != "" {
		return EvalBuiltinOp(c.op, val)
	}
	return false
}
