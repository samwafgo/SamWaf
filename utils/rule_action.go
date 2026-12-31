package utils

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 规则动作
const (
	RuleActionDeny  = "deny"  // 拦截（默认）
	RuleActionDrop  = "drop"  // 直接断开连接（444）
	RuleActionAllow = "allow" // 放行
	RuleActionLog   = "log"   // 仅记录
	RuleActionBan   = "ban"   // 拦截并临时封禁（RF.Ban(分钟)）
)

// 可跳过的检测模块名（Allow 的参数只接受这些值，大小写不敏感）
const (
	RuleSkipAll = "ALL"
)

// ruleSkipModules 允许被跳过的检测模块白名单
// 注意：跳过只对"排在自定义规则之后"的检测环节生效，具体取决于规则编排模式
// Allow 和 AllowAll 都同样参与站点/全局的跨作用域仲裁（按 salience 比较），
// 两者的区别只在于放行之后跳过多大范围的后续检测
var ruleSkipModules = []string{
	"BOT",       // 爬虫检测
	"SQLI",      // SQL注入
	"XSS",       // XSS
	"SCAN",      // 扫描工具
	"RCE",       // 远程命令执行
	"DIR",       // 目录穿越
	"CC",        // CC防护
	"AI",        // AI智能检测
	"SENSITIVE", // 敏感词
	"OWASP",     // OWASP规则集
	"ANTILEECH", // 防盗链
	"CSRF",      // CSRF
	"UPLOAD",    // 文件上传检测
	"CAPTCHA",   // 验证码
	RuleSkipAll, // 全部
}

var ruleSkipModuleSet = func() map[string]bool {
	m := make(map[string]bool, len(ruleSkipModules))
	for _, v := range ruleSkipModules {
		m[v] = true
	}
	return m
}()

// RuleSkipModules 返回允许跳过的模块名列表（供接口/前端提示使用）
func RuleSkipModules() []string {
	out := make([]string, len(ruleSkipModules))
	copy(out, ruleSkipModules)
	return out
}

// ruleFieldSkipModules 允许按参数/字段级跳过（RF.AllowField）的检测模块白名单
var ruleFieldSkipModules = []string{
	"SQLI",
	"XSS",
	"RCE",
	"DIR",
}

var ruleFieldSkipModuleSet = func() map[string]bool {
	m := make(map[string]bool, len(ruleFieldSkipModules))
	for _, v := range ruleFieldSkipModules {
		m[v] = true
	}
	return m
}()

const maxRuleAllowFieldsPerCall = 50

// RuleFieldSkipModules 返回支持字段级放行的模块名列表（供接口/前端提示使用）
func RuleFieldSkipModules() []string {
	out := make([]string, len(ruleFieldSkipModules))
	copy(out, ruleFieldSkipModules)
	return out
}

// RuleActionInfo 一条规则的动作信息
type RuleActionInfo struct {
	Action        string              // deny / drop / allow / log / ban
	SkipModules   []string            // 仅 allow 有效，元素为大写模块名；含 "ALL" 表示跳过全部
	SkipFields    map[string][]string // 仅 allow 有效，key 为大写模块名，value 为小写去重排序的字段名列表
	BanMinutes    int64               // 仅 ban 有效，封禁时长（分钟）
	ExemptSafeBot bool                // 仅 deny/drop/ban 有效，命中时对强验证安全蜘蛛豁免本条拦截
}

// IsBlockAction 是否为拦截类动作（deny / drop / ban）
func (info RuleActionInfo) IsBlockAction() bool {
	return info.Action == RuleActionDeny || info.Action == RuleActionDrop || info.Action == RuleActionBan
}

// MergeSkipFields 把 src 中的按模块字段跳过集合并入 dst（返回排序去重后的新 map 或原地更新）。
func MergeSkipFields(dst, src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string][]string, len(src))
	}
	for mod, fields := range src {
		if len(fields) == 0 {
			continue
		}
		seen := make(map[string]struct{}, len(dst[mod])+len(fields))
		merged := make([]string, 0, len(dst[mod])+len(fields))
		for _, f := range dst[mod] {
			if _, ok := seen[f]; !ok {
				seen[f] = struct{}{}
				merged = append(merged, f)
			}
		}
		for _, f := range fields {
			if _, ok := seen[f]; !ok {
				seen[f] = struct{}{}
				merged = append(merged, f)
			}
		}
		sort.Strings(merged)
		dst[mod] = merged
	}
	return dst
}

// SkipAll 是否跳过后续所有检测
func (info RuleActionInfo) SkipAll() bool {
	for _, m := range info.SkipModules {
		if m == RuleSkipAll {
			return true
		}
	}
	return false
}

var (
	// 规则块起始：rule 规则名
	ruleBlockRegex = regexp.MustCompile(`(?m)\brule\s+([A-Za-z0-9_]+)`)
	// then 关键字
	ruleThenRegex = regexp.MustCompile(`\bthen\b`)
	// 动作标记：RF.AllowField(...) / RF.AllowAll() / RF.Allow(...) / RF.Deny() / RF.Drop() / RF.Log() / RF.Ban(分钟)
	ruleActionRegex = regexp.MustCompile(`RF\s*\.\s*(AllowField|AllowAll|Allow|Deny|Drop|Log|Ban)\s*\(([^)]*)\)`)
	// 优先级：rule Rxxx "描述" salience 10 {
	ruleSalienceRegex = regexp.MustCompile(`\bsalience\s+(\d+)`)
)

// BuildGrlSkeleton 生成规则文本的"骨架"：把字符串字面量和注释里的内容全部替换成空格，
// 其余字符原样保留，输出与输入等长（按字节），因此骨架上的位置可以直接对应到原文。
//
// 这是动作解析的安全基础。规则文本里混着用户可控内容（比如 MF.URL.Contains("...") 里的值
// 可能直接来自攻击者的请求），如果直接拿正则去原文里找 RF.Deny()，攻击者只要在值里写一段
// 假的动作标记就能骗过解析，出现"保存时看到的是拦截、运行时按放行执行"的认知差。
// 在骨架上定位就不会被字符串字面量和注释里的内容欺骗。
//
// 词法参照 grule 的 grulev3.g4：
//
//	DQUOTA_STRING : '"'  ( '\\'. | '""'   | ~('"' |'\\') )* '"'
//	SQUOTA_STRING : '\'' ( '\\'. | '\'\'' | ~('\''|'\\') )* '\''
func BuildGrlSkeleton(ruleText string) string {
	src := []byte(ruleText)
	out := make([]byte, len(src))

	const (
		stCode = iota
		stDQuote
		stSQuote
		stLineComment
		stBlockComment
	)
	state := stCode

	blank := func(i int) {
		// 保留换行，方便按行定位；其余一律变空格
		if src[i] == '\n' || src[i] == '\r' {
			out[i] = src[i]
		} else {
			out[i] = ' '
		}
	}

	for i := 0; i < len(src); i++ {
		c := src[i]
		switch state {
		case stCode:
			switch {
			case c == '"':
				out[i] = c // 引号本身保留，方便取参数时定位
				state = stDQuote
			case c == '\'':
				out[i] = c
				state = stSQuote
			case c == '/' && i+1 < len(src) && src[i+1] == '/':
				blank(i)
				state = stLineComment
			case c == '/' && i+1 < len(src) && src[i+1] == '*':
				blank(i)
				state = stBlockComment
			default:
				out[i] = c
			}
		case stDQuote:
			if c == '\\' && i+1 < len(src) {
				// 转义序列：两个字符都吃掉
				blank(i)
				i++
				blank(i)
				continue
			}
			if c == '"' {
				// 连续两个双引号是转义写法 ""，不是结束
				if i+1 < len(src) && src[i+1] == '"' {
					blank(i)
					i++
					blank(i)
					continue
				}
				out[i] = c
				state = stCode
				continue
			}
			blank(i)
		case stSQuote:
			if c == '\\' && i+1 < len(src) {
				blank(i)
				i++
				blank(i)
				continue
			}
			if c == '\'' {
				if i+1 < len(src) && src[i+1] == '\'' {
					blank(i)
					i++
					blank(i)
					continue
				}
				out[i] = c
				state = stCode
				continue
			}
			blank(i)
		case stLineComment:
			if c == '\n' {
				out[i] = c
				state = stCode
				continue
			}
			blank(i)
		case stBlockComment:
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				blank(i)
				i++
				blank(i)
				state = stCode
				continue
			}
			blank(i)
		}
	}
	return string(out)
}

// ruleBlock 规则块在文本中的位置
type ruleBlock struct {
	Name  string // 规则名（含 R 前缀），与 ast.RuleEntry.RuleName 一致
	Start int    // 在原文中的起始位置
	End   int    // 在原文中的结束位置（下一条规则的起点，或文本末尾）
}

// splitRuleBlocks 在骨架上按 rule 关键字切分规则块
func splitRuleBlocks(skeleton string) []ruleBlock {
	locs := ruleBlockRegex.FindAllStringSubmatchIndex(skeleton, -1)
	blocks := make([]ruleBlock, 0, len(locs))
	for i, loc := range locs {
		end := len(skeleton)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		blocks = append(blocks, ruleBlock{
			Name:  skeleton[loc[2]:loc[3]],
			Start: loc[0],
			End:   end,
		})
	}
	return blocks
}

// parseActionArgs 解析动作参数，返回大写去重后的模块名列表和非法模块名列表
// argsRaw 取自原文（骨架里字符串内容已被抹空），形如: "CC", "AI"
func parseActionArgs(argsRaw string) (modules []string, invalid []string) {
	seen := make(map[string]bool)
	for _, part := range strings.Split(argsRaw, ",") {
		v := strings.TrimSpace(part)
		if v == "" {
			continue
		}
		// 去掉包裹的引号
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		v = strings.ToUpper(strings.TrimSpace(v))
		if v == "" {
			continue
		}
		if !ruleSkipModuleSet[v] {
			invalid = append(invalid, v)
			continue
		}
		if !seen[v] {
			seen[v] = true
			modules = append(modules, v)
		}
	}
	sort.Strings(modules)
	return modules, invalid
}

// splitRuleStringArgs 按词法解析规则动作的字符串参数列表（支持双引号/单引号、转义与行内注释）。
// 严格要求每个参数都是完整的引号字符串字面量且以逗号分隔，防止字段名含逗号或行内注释导致错误切分。
func splitRuleStringArgs(argsRaw string) ([]string, error) {
	var args []string
	n := len(argsRaw)
	i := 0
	skipWSAndComments := func() error {
		for i < n {
			c := argsRaw[i]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				i++
				continue
			}
			if c == '/' && i+1 < n && argsRaw[i+1] == '/' {
				i += 2
				for i < n && argsRaw[i] != '\n' {
					i++
				}
				continue
			}
			if c == '/' && i+1 < n && argsRaw[i+1] == '*' {
				i += 2
				closed := false
				for i+1 < n {
					if argsRaw[i] == '*' && argsRaw[i+1] == '/' {
						i += 2
						closed = true
						break
					}
					i++
				}
				if !closed {
					return fmt.Errorf("RF.AllowField 参数存在未闭合注释")
				}
				continue
			}
			break
		}
		return nil
	}

	if err := skipWSAndComments(); err != nil {
		return nil, err
	}
	if i >= n {
		return nil, nil
	}
	for i < n {
		if err := skipWSAndComments(); err != nil {
			return nil, err
		}
		if i >= n {
			return nil, fmt.Errorf("RF.AllowField 末尾存在多余逗号")
		}
		quote := argsRaw[i]
		if quote != '"' && quote != '\'' {
			return nil, fmt.Errorf("RF.AllowField 所有参数必须使用引号包裹的字符串字面量")
		}
		i++
		var sb strings.Builder
		closed := false
		for i < n {
			c := argsRaw[i]
			if c == '\\' && i+1 < n {
				sb.WriteByte(argsRaw[i+1])
				i += 2
				continue
			}
			if c == quote {
				if i+1 < n && argsRaw[i+1] == quote {
					sb.WriteByte(quote)
					i += 2
					continue
				}
				i++
				closed = true
				break
			}
			sb.WriteByte(c)
			i++
		}
		if !closed {
			return nil, fmt.Errorf("RF.AllowField 字符串参数未闭合")
		}
		args = append(args, sb.String())
		if err := skipWSAndComments(); err != nil {
			return nil, err
		}
		if i < n {
			if argsRaw[i] != ',' {
				return nil, fmt.Errorf("RF.AllowField 参数之间必须以逗号分隔")
			}
			i++
		}
	}
	return args, nil
}

// parseAllowFieldArgs 解析 RF.AllowField("SQLI", "pass", ...) 的参数。
// 返回大写模块名、小写去重排序后的字段名列表、非法模块名以及字段参数错误信息。
func parseAllowFieldArgs(argsRaw string) (module string, fields []string, invalidMod string, fieldErr string) {
	parts, err := splitRuleStringArgs(argsRaw)
	if err != nil {
		return "", nil, "", err.Error()
	}
	if len(parts) < 2 {
		return "", nil, "", `RF.AllowField 至少需要 1 个模块名和 1 个字段名，例如 RF.AllowField("SQLI", "pass")`
	}
	mod := strings.ToUpper(strings.TrimSpace(parts[0]))
	if !ruleFieldSkipModuleSet[mod] {
		return "", nil, mod, ""
	}
	seen := make(map[string]struct{}, len(parts)-1)
	for _, raw := range parts[1:] {
		f := strings.ToLower(strings.TrimSpace(raw))
		if f == "" {
			return mod, nil, "", "RF.AllowField 不允许空字段名"
		}
		if f == "*" {
			return mod, nil, "", `RF.AllowField 不允许使用通配符 "*"，如需跳过整个模块请显式使用 RF.Allow("` + mod + `")`
		}
		for i := 0; i < len(f); i++ {
			if f[i] < 0x20 || f[i] == 0x7f {
				return mod, nil, "", "RF.AllowField 字段名包含非法控制字符"
			}
		}
		if _, ok := seen[f]; !ok {
			seen[f] = struct{}{}
			fields = append(fields, f)
			if len(fields) > maxRuleAllowFieldsPerCall {
				return mod, nil, "", fmt.Sprintf("RF.AllowField 单次最多指定 %d 个字段名", maxRuleAllowFieldsPerCall)
			}
		}
	}
	sort.Strings(fields)
	return mod, fields, "", ""
}

// extractBlockAction 解析单个规则块的动作
// 只扫描 then 之后的部分，避免 when 里的内容干扰
// banErr：Ban 的分钟数非法（非正整数）时为 true，由调用方决定宽容还是报错
// dropErr：Drop 传入了非空参数时为 true，由调用方决定宽容还是报错
func extractBlockAction(skeletonBlock, rawBlock string) (info RuleActionInfo, count int, invalid []string, invalidFieldMods []string, fieldErr string, banErr bool, dropErr bool, mixedActions bool) {
	info = RuleActionInfo{Action: RuleActionDeny}

	thenLoc := ruleThenRegex.FindStringIndex(skeletonBlock)
	if thenLoc == nil {
		return info, 0, nil, nil, "", false, false, false
	}
	offset := thenLoc[1]
	matches := ruleActionRegex.FindAllStringSubmatchIndex(skeletonBlock[offset:], -1)
	if len(matches) == 0 {
		return info, 0, nil, nil, "", false, false, false
	}

	skipModSet := make(map[string]bool)
	allAllow := true
	for i, m := range matches {
		fnName := skeletonBlock[offset+m[2] : offset+m[3]]
		// 参数从原文同位置取（骨架里字符串内容已被抹空；Ban 的分钟数是数字，骨架与原文一致）
		argsRaw := ""
		if m[4] >= 0 && offset+m[5] <= len(rawBlock) {
			argsRaw = rawBlock[offset+m[4] : offset+m[5]]
		}

		var cur RuleActionInfo
		switch fnName {
		case "Deny":
			allAllow = false
			cur = RuleActionInfo{Action: RuleActionDeny}
		case "Drop":
			allAllow = false
			if strings.TrimSpace(argsRaw) != "" {
				dropErr = true
			}
			cur = RuleActionInfo{Action: RuleActionDrop}
		case "Log":
			allAllow = false
			cur = RuleActionInfo{Action: RuleActionLog}
		case "AllowAll":
			cur = RuleActionInfo{Action: RuleActionAllow, SkipModules: []string{RuleSkipAll}}
			skipModSet[RuleSkipAll] = true
		case "Allow":
			mods, bad := parseActionArgs(argsRaw)
			invalid = append(invalid, bad...)
			cur = RuleActionInfo{Action: RuleActionAllow, SkipModules: mods}
			for _, mod := range mods {
				skipModSet[mod] = true
			}
		case "AllowField":
			mod, fields, badMod, fErr := parseAllowFieldArgs(argsRaw)
			if badMod != "" {
				invalidFieldMods = append(invalidFieldMods, badMod)
			}
			if fErr != "" && fieldErr == "" {
				fieldErr = fErr
			}
			cur = RuleActionInfo{Action: RuleActionAllow}
			if mod != "" && len(fields) > 0 {
				cur.SkipFields = map[string][]string{mod: fields}
			}
		case "Ban":
			allAllow = false
			minutes, err := strconv.ParseInt(strings.TrimSpace(argsRaw), 10, 64)
			if err != nil || minutes <= 0 || minutes > int64((1<<63-1)/time.Minute) {
				banErr = true
			}
			cur = RuleActionInfo{Action: RuleActionBan, BanMinutes: minutes}
		}
		if i == 0 {
			info = cur
		} else if allAllow && info.Action == RuleActionAllow && cur.Action == RuleActionAllow {
			// 同规则块内多条放行动作（如多条 RF.AllowField 或与 RF.Allow 组合）合并取并集
			info.SkipFields = MergeSkipFields(info.SkipFields, cur.SkipFields)
		} else {
			mixedActions = true
		}
	}
	if allAllow && info.Action == RuleActionAllow && len(skipModSet) > 0 {
		info.SkipModules = nil
		for m := range skipModSet {
			info.SkipModules = append(info.SkipModules, m)
		}
		sort.Strings(info.SkipModules)
	}
	return info, len(matches), invalid, invalidFieldMods, fieldErr, banErr, dropErr, mixedActions
}

// ExtractRuleActions 从规则文本中解析出每条规则的动作
// 支持一段文本包含多条规则。没有声明动作的规则不会出现在结果里（查不到即默认拦截）。
// 运行期使用：宽容处理，多个动作标记取第一个（多条 Allow/AllowField 合并），非法模块名忽略；
// Ban 分钟数非法时降级为普通拦截（不封禁），保证行为偏安全
func ExtractRuleActions(ruleText string) map[string]RuleActionInfo {
	result := make(map[string]RuleActionInfo)
	skeleton := BuildGrlSkeleton(ruleText)
	for _, block := range splitRuleBlocks(skeleton) {
		info, count, _, _, _, banErr, _, mixedActions := extractBlockAction(skeleton[block.Start:block.End], ruleText[block.Start:block.End])
		if count == 0 {
			continue
		}
		if mixedActions && info.Action == RuleActionAllow {
			// 同块混写放行与非放行动作时，运行期 Fail-Closed 降级为拦截
			info = RuleActionInfo{Action: RuleActionDeny}
		}
		if info.Action == RuleActionBan && (banErr || info.BanMinutes <= 0) {
			info = RuleActionInfo{Action: RuleActionDeny}
		}
		result[block.Name] = info
	}
	return result
}

// ExtractRuleActionForCheck 保存规则时的动作校验（严格模式）
// 返回该规则的动作；发现下列情况直接报错：
//   - 声明了多个不同的动作标记（多条 AllowField / Allow 组合除外）
//   - Allow / AllowField 的参数里有不认识的模块名或非法字段名
//   - Ban 的分钟数不是正整数
//   - Drop 传入了多余参数
func ExtractRuleActionForCheck(ruleText string) (RuleActionInfo, error) {
	skeleton := BuildGrlSkeleton(ruleText)
	blocks := splitRuleBlocks(skeleton)
	if len(blocks) == 0 {
		return RuleActionInfo{Action: RuleActionDeny}, fmt.Errorf("未找到规则定义")
	}

	info := RuleActionInfo{Action: RuleActionDeny}
	for _, block := range blocks {
		skeletonBlock := skeleton[block.Start:block.End]
		blockInfo, count, invalid, invalidFieldMods, fieldErr, banErr, dropErr, mixedActions := extractBlockAction(skeletonBlock, ruleText[block.Start:block.End])
		if len(invalid) > 0 {
			return info, fmt.Errorf("规则动作 RF.Allow 参数中存在无法识别的检测模块: %s，可用模块: %s",
				strings.Join(invalid, ", "), strings.Join(ruleSkipModules, ", "))
		}
		if len(invalidFieldMods) > 0 {
			return info, fmt.Errorf("规则动作 RF.AllowField 仅支持字段级检测模块，无法识别: %s，可用模块: %s",
				strings.Join(invalidFieldMods, ", "), strings.Join(ruleFieldSkipModules, ", "))
		}
		if fieldErr != "" {
			return info, fmt.Errorf("规则 %s 中 %s", block.Name, fieldErr)
		}
		if blockInfo.Action == RuleActionBan && banErr {
			return info, fmt.Errorf("规则 %s 中 RF.Ban 的封禁时长必须是正整数分钟且不超过 %d，例如 RF.Ban(10)", block.Name, int64((1<<63-1)/time.Minute))
		}
		if blockInfo.Action == RuleActionDrop && dropErr {
			return info, fmt.Errorf("规则 %s 中 RF.Drop() 不接受参数，请写为 RF.Drop()", block.Name)
		}
		if count > 1 && mixedActions {
			// 多个标记：只要动作语义不完全一致就报错
			if !hasSingleAction(skeletonBlock) {
				return info, fmt.Errorf("规则 %s 中声明了多个不同的动作，一条规则只能有一个动作(RF.Deny/RF.Drop/RF.Allow/RF.AllowField/RF.Log/RF.Ban)", block.Name)
			}
		}
		info = blockInfo
	}
	return info, nil
}

// hasSingleAction 判断规则块里的多个动作标记是否语义一致（完全相同的调用视为重复书写，允许）
func hasSingleAction(skeletonBlock string) bool {
	thenLoc := ruleThenRegex.FindStringIndex(skeletonBlock)
	if thenLoc == nil {
		return true
	}
	matches := ruleActionRegex.FindAllString(skeletonBlock[thenLoc[1]:], -1)
	if len(matches) <= 1 {
		return true
	}
	first := strings.Join(strings.Fields(matches[0]), "")
	for _, m := range matches[1:] {
		if strings.Join(strings.Fields(m), "") != first {
			return false
		}
	}
	return true
}

// CountRuleBlocks 统计规则文本里有几条规则（用于保存时限制"一条规则内容只能有一条规则"）
func CountRuleBlocks(ruleText string) int {
	return len(splitRuleBlocks(BuildGrlSkeleton(ruleText)))
}

// ExtractRuleSalience 提取规则文本里的优先级(salience)，用于列表展示
// 在骨架上匹配，避免把 MF.URL.Contains("salience 999") 这类字符串字面量里的内容当成真优先级。
// 一段文本含多条规则时取第一条；解析不出来返回 0。
func ExtractRuleSalience(ruleText string) int {
	m := ruleSalienceRegex.FindStringSubmatch(BuildGrlSkeleton(ruleText))
	if len(m) < 2 {
		return 0
	}
	v, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return v
}

// ExtractRuleNamesFromText 提取规则文本中所有规则名（含 R 前缀）
func ExtractRuleNamesFromText(ruleText string) []string {
	blocks := splitRuleBlocks(BuildGrlSkeleton(ruleText))
	names := make([]string, 0, len(blocks))
	for _, b := range blocks {
		names = append(names, b.Name)
	}
	return names
}

var (
	// ruleGeoFieldRegex 匹配规则骨架中对地区字段/函数的引用（不给 MF 加 \b，兼容 grule 去空白文本）
	ruleGeoFieldRegex = regexp.MustCompile(`(MF\s*\.\s*(COUNTRY|COUNTRY_CODE|PROVINCE|CITY)\b|RF\s*\.\s*(MatchCountry|MatchProvince)\s*\()`)
	// ruleBotFieldRegex 匹配规则骨架中对爬虫/安全蜘蛛字段或方法的引用
	ruleBotFieldRegex = regexp.MustCompile(`MF\s*\.\s*(IsSafeBot|IsStrongSafeBot|IsBot|GUEST_IDENTIFICATION)\b`)
)

// IsGeoRuleText 判断规则文本是否引用了地区字段/函数（在骨架上匹配，避免字面量误判）
func IsGeoRuleText(ruleText string) bool {
	return ruleGeoFieldRegex.MatchString(BuildGrlSkeleton(ruleText))
}

// UsesBotCondition 判断规则文本是否引用了安全蜘蛛/爬虫相关字段或方法
func UsesBotCondition(ruleText string) bool {
	return ruleBotFieldRegex.MatchString(BuildGrlSkeleton(ruleText))
}

// ExtractRulePrimaryAction 提取单条规则文本的主动作类型（deny/drop/ban/allow/log），缺省返回 deny
func ExtractRulePrimaryAction(ruleText string) string {
	actions := ExtractRuleActions(ruleText)
	for _, name := range ExtractRuleNamesFromText(ruleText) {
		if info, ok := actions[name]; ok && info.Action != "" {
			return info.Action
		}
	}
	for _, info := range actions {
		if info.Action != "" {
			return info.Action
		}
	}
	return RuleActionDeny
}

// IsBlockRuleAction 判断动作字符串是否为拦截类动作
func IsBlockRuleAction(action string) bool {
	return action == RuleActionDeny || action == RuleActionDrop || action == RuleActionBan
}
