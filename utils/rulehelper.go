package utils

import (
	"SamWaf/common/zlog"
	"SamWaf/innerbean"
	"SamWaf/model"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/hyperjumptech/grule-rule-engine/ast"
	"github.com/hyperjumptech/grule-rule-engine/builder"
	"github.com/hyperjumptech/grule-rule-engine/engine"
	"github.com/hyperjumptech/grule-rule-engine/pkg"
)

// 规则帮助类
type RuleHelper struct {
	engine           *engine.GruleEngine
	KnowledgeBase    *ast.KnowledgeBase
	knowledgeLibrary *ast.KnowledgeLibrary
	ruleBuilder      *builder.RuleBuilder
	// 规则动作表 key为规则名(含R前缀，与 ast.RuleEntry.RuleName 一致)
	// 只在规则加载阶段写入，加载完成后只读；规则变更走 copy-on-write 整体换掉 RuleHelper，因此无需加锁
	ruleActions map[string]RuleActionInfo
	// grule 的 KnowledgeBase 含可变 WorkingMemory，并发复用会产生求值串值与竞态；
	// kbPool 为在途请求按需提供独立克隆实例，cloneMu 仅在池未命中时保护蓝图克隆。
	kbPool      *sync.Pool
	cloneMu     sync.Mutex
	ruleCount   int
	usesBotInfo bool // 当前已加载的启用规则中，是否有规则开启安全蜘蛛豁免或引用了爬虫条件
}

func (rulehelper *RuleHelper) InitRuleEngine() {
	rulehelper.knowledgeLibrary = ast.NewKnowledgeLibrary()
	rulehelper.ruleBuilder = builder.NewRuleBuilder(rulehelper.knowledgeLibrary)
	rulehelper.engine = engine.NewGruleEngine()
	rulehelper.ruleActions = make(map[string]RuleActionInfo)
	rulehelper.KnowledgeBase = nil
	rulehelper.kbPool = nil
	rulehelper.ruleCount = 0
	rulehelper.usesBotInfo = false
}

// UsesBotInfo 返回当前规则集是否依赖爬虫身份识别信息（O(1) 只读）
func (rulehelper *RuleHelper) UsesBotInfo() bool {
	return rulehelper != nil && rulehelper.usesBotInfo
}

// resetKnowledgePool 重建并发复用的 KnowledgeBase 池，并同步有效规则计数。
func (rulehelper *RuleHelper) resetKnowledgePool(kb *ast.KnowledgeBase) {
	rulehelper.KnowledgeBase = kb
	count := 0
	if kb != nil {
		for _, entry := range kb.RuleEntries {
			if entry != nil && !entry.Deleted {
				count++
			}
		}
	}
	rulehelper.ruleCount = count
	if kb == nil || count == 0 {
		rulehelper.kbPool = nil
		return
	}

	lib := rulehelper.knowledgeLibrary
	pool := &sync.Pool{
		New: func() interface{} {
			rulehelper.cloneMu.Lock()
			cloned, err := lib.NewKnowledgeBaseInstance("Region", "0.0.1")
			rulehelper.cloneMu.Unlock()
			if err != nil {
				zlog.Error("RuleHelper 克隆规则实例失败", err)
				return nil
			}
			return cloned
		},
	}
	pool.Put(kb)
	rulehelper.kbPool = pool
}

func (rulehelper *RuleHelper) acquireKnowledgeBase() (*ast.KnowledgeBase, *sync.Pool) {
	pool := rulehelper.kbPool
	if pool == nil {
		return nil, nil
	}
	raw := pool.Get()
	if raw == nil {
		return nil, pool
	}
	kb, ok := raw.(*ast.KnowledgeBase)
	if !ok || kb == nil {
		return nil, pool
	}
	return kb, pool
}

// GetRuleAction 获取规则的动作，没有声明动作的规则默认为拦截
func (rulehelper *RuleHelper) GetRuleAction(ruleName string) RuleActionInfo {
	if rulehelper.ruleActions != nil {
		if info, ok := rulehelper.ruleActions[ruleName]; ok && info.Action != "" {
			return info
		}
	}
	return RuleActionInfo{Action: RuleActionDeny}
}

// mergeRuleActions 把规则文本里解析出的动作并入动作表
func (rulehelper *RuleHelper) mergeRuleActions(ruleContent string, exemptSafeBot bool) {
	if rulehelper.ruleActions == nil {
		rulehelper.ruleActions = make(map[string]RuleActionInfo)
	}
	if exemptSafeBot || UsesBotCondition(ruleContent) {
		rulehelper.usesBotInfo = true
	}
	for name, info := range ExtractRuleActions(ruleContent) {
		if exemptSafeBot && info.IsBlockAction() {
			info.ExemptSafeBot = true
		}
		rulehelper.ruleActions[name] = info
	}
}

func (rulehelper *RuleHelper) LoadRuleString(ruleContent string) error {
	rulehelper.knowledgeLibrary = ast.NewKnowledgeLibrary()
	rulehelper.ruleBuilder = builder.NewRuleBuilder(rulehelper.knowledgeLibrary)
	rulehelper.ruleActions = make(map[string]RuleActionInfo)
	rulehelper.usesBotInfo = false
	byteArr := pkg.NewBytesResource([]byte(ruleContent))
	err := rulehelper.ruleBuilder.BuildRuleFromResource("Region", "0.0.1", byteArr)
	if err != nil {
		zlog.Error("LoadRule", err)
	}
	rulehelper.mergeRuleActions(ruleContent, false)
	kb, err := rulehelper.knowledgeLibrary.NewKnowledgeBaseInstance("Region", "0.0.1")
	rulehelper.resetKnowledgePool(kb)
	return err
}
func (rulehelper *RuleHelper) LoadRule(ruleconfig model.Rules) error {
	rulehelper.knowledgeLibrary = ast.NewKnowledgeLibrary()
	rulehelper.ruleBuilder = builder.NewRuleBuilder(rulehelper.knowledgeLibrary)
	rulehelper.ruleActions = make(map[string]RuleActionInfo)
	rulehelper.usesBotInfo = false
	byteArr := pkg.NewBytesResource([]byte(ruleconfig.RuleContent))
	err := rulehelper.ruleBuilder.BuildRuleFromResource("Region", "0.0.1", byteArr)
	if err != nil {
		zlog.Error("LoadRule", err)
	}
	rulehelper.mergeRuleActions(ruleconfig.RuleContent, ruleconfig.ExemptSafeBot == 1)
	kb, err := rulehelper.knowledgeLibrary.NewKnowledgeBaseInstance("Region", "0.0.1")
	rulehelper.resetKnowledgePool(kb)
	return err
}

// validateSingleRuleCompile 在独立沙箱中预编译并克隆单条规则，
// 防止语法错误或异常表达式在报错前残留进主 KnowledgeLibrary 的 WorkingMemory，
// 进而导致整站 NewKnowledgeBaseInstance 克隆失败（全部规则归零）。
func validateSingleRuleCompile(ruleContent string) error {
	lib := ast.NewKnowledgeLibrary()
	rb := builder.NewRuleBuilder(lib)
	if err := rb.BuildRuleFromResource("Sandbox", "0.0.1", pkg.NewBytesResource([]byte(ruleContent))); err != nil {
		return err
	}
	_, err := lib.NewKnowledgeBaseInstance("Sandbox", "0.0.1")
	return err
}

func (rulehelper *RuleHelper) LoadRules(ruleconfig []model.Rules) (string, error) {

	defer func() {
		e := recover()
		if e != nil { // 捕获该协程的panic 111111
			zlog.Error("LoadRules error ", e)
		}
	}()
	// 重建规则库，避免重复加载残留 Deleted 规则项
	rulehelper.knowledgeLibrary = ast.NewKnowledgeLibrary()
	rulehelper.ruleBuilder = builder.NewRuleBuilder(rulehelper.knowledgeLibrary)
	rulehelper.ruleActions = make(map[string]RuleActionInfo)
	rulehelper.usesBotInfo = false

	//先建一个空的资源，保证即使一条规则都没有(或全部编译失败)，KnowledgeBase 依然存在
	if err := rulehelper.ruleBuilder.BuildRuleFromResource("Region", "0.0.1", pkg.NewBytesResource([]byte(""))); err != nil {
		zlog.Error("LoadRules 初始化规则库失败", err)
	}

	rulestr := ""
	seenRuleNames := make(map[string]string, len(ruleconfig))
	//逐条编译：单条规则重名或语法有问题只跳过这一条，绝不能污染主 WorkingMemory 把整个网站的规则带崩
	for _, v := range ruleconfig {
		if v.RuleStatus != 1 {
			continue
		}
		names := ExtractRuleNamesFromText(v.RuleContent)
		dupName := ""
		for _, name := range names {
			norm := strings.ToLower(strings.TrimSpace(name))
			if norm == "" {
				continue
			}
			if _, exists := seenRuleNames[norm]; exists {
				dupName = name
				break
			}
		}
		if dupName != "" {
			zlog.Error("LoadRules 规则标识重复，已跳过该条规则", "ruleCode", v.RuleCode, "ruleName", v.RuleName, "dupRuleId", dupName)
			continue
		}
		if err := validateSingleRuleCompile(v.RuleContent); err != nil {
			//不打印规则内容，规则里可能带着攻击载荷或敏感值
			zlog.Error("LoadRules 规则编译失败，已跳过该条规则", "ruleCode", v.RuleCode, "ruleName", v.RuleName, "err", err.Error())
			continue
		}
		byteArr := pkg.NewBytesResource([]byte(v.RuleContent))
		if err := rulehelper.ruleBuilder.BuildRuleFromResource("Region", "0.0.1", byteArr); err != nil {
			zlog.Error("LoadRules 规则编译失败，已跳过该条规则", "ruleCode", v.RuleCode, "ruleName", v.RuleName, "err", err.Error())
			continue
		}
		for _, name := range names {
			norm := strings.ToLower(strings.TrimSpace(name))
			if norm != "" {
				seenRuleNames[norm] = v.RuleCode
			}
		}
		rulehelper.mergeRuleActions(v.RuleContent, v.ExemptSafeBot == 1)
		rulestr = rulestr + v.RuleContent + " \n"
	}

	knowledgeBase, err := rulehelper.knowledgeLibrary.NewKnowledgeBaseInstance("Region", "0.0.1")
	if err != nil {
		zlog.Error("LoadRules", err)
	}
	rulehelper.resetKnowledgePool(knowledgeBase)

	return rulestr, err
}
func (rulehelper *RuleHelper) Exec(key string, ruleinfo *innerbean.WAF_REQUEST_FULL) error {
	if rulehelper.KnowledgeBase == nil {
		return errors.New("没有规则数据")
	}
	if rulehelper.ruleCount == 0 {
		return nil
	}
	kb, pool := rulehelper.acquireKnowledgeBase()
	if kb == nil {
		return errors.New("没有规则数据")
	}
	dataCtx := ast.NewDataContext()
	dataCtx.Add(key, ruleinfo)
	dataCtx.Add("RF", innerbean.NewRuleFunc()) // 注册规则函数助手
	err := rulehelper.engine.Execute(dataCtx, kb)
	if err != nil {
		zlog.Error("Exec", err)
	}
	pool.Put(kb)
	return err
}

func (rulehelper *RuleHelper) Match(key string, ruleinfo *innerbean.WebLog) (matches []*ast.RuleEntry, err error) {

	defer func() {
		e := recover()
		if e != nil { // 捕获该协程的panic 111111
			zlog.Warn("RuleMatch", e)
		}
	}()
	if rulehelper.KnowledgeBase == nil {
		return nil, errors.New("没有规则数据")
	}
	if rulehelper.ruleCount == 0 {
		return nil, nil
	}
	kb, pool := rulehelper.acquireKnowledgeBase()
	if kb == nil {
		return nil, errors.New("没有规则数据")
	}

	dataCtx := ast.NewDataContext()
	dataCtx.Add(key, ruleinfo)
	dataCtx.Add("RF", innerbean.NewRuleFunc()) // 注册规则函数助手
	rawMatches, matchErr := rulehelper.engine.FetchMatchingRules(dataCtx, kb)
	if len(rawMatches) > 0 {
		// 拷贝只读元数据后立即归还 kb，避免调用方持有指向池内 KnowledgeBase 的引用
		matches = make([]*ast.RuleEntry, len(rawMatches))
		for i, entry := range rawMatches {
			matches[i] = &ast.RuleEntry{
				RuleName:        entry.RuleName,
				RuleDescription: entry.RuleDescription,
				Salience:        entry.Salience,
				GrlText:         entry.GrlText,
			}
		}
	}
	pool.Put(kb)
	return matches, matchErr
}
func (rulehelper *RuleHelper) CheckRuleAvailable(ruleText string) error {
	myFact := &innerbean.WebLog{
		SRC_IP: "127.0.0.1",
	}
	dataCtx := ast.NewDataContext()
	err := dataCtx.Add("MF", myFact)
	if err != nil {
		return err
	}
	err = dataCtx.Add("RF", innerbean.NewRuleFunc()) // 注册规则函数助手
	if err != nil {
		return err
	}
	knowledgeLibrary := ast.NewKnowledgeLibrary()
	ruleBuilder := builder.NewRuleBuilder(knowledgeLibrary)

	byteArr := pkg.NewBytesResource([]byte(ruleText))
	err = ruleBuilder.BuildRuleFromResource("CheckRule", "0.0.1", byteArr)
	if err != nil {
		return err
	}

	knowledgeBase, err := knowledgeLibrary.NewKnowledgeBaseInstance("CheckRule", "0.0.1")
	if err != nil {
		return err
	}
	myEngine := engine.NewGruleEngine()
	processType := "match"
	if processType == "match" {
		_, err := myEngine.FetchMatchingRules(dataCtx, knowledgeBase)
		if err != nil {
			return err
		}
	}
	return nil
}

// ExtractRuleName 提取规则名称
func (rulehelper *RuleHelper) ExtractRuleName(ruleText string) (string, error) {
	// 定义正则表达式
	re := regexp.MustCompile(`rule\s+R([^"\s]+)`)

	// 查找匹配项
	matches := re.FindStringSubmatch(ruleText)
	if len(matches) < 2 {
		return "", fmt.Errorf("未找到合法的规则标识，规则名需以 R 开头（例如 rule Rexample）")
	}

	return matches[1], nil
}
