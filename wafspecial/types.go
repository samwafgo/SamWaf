package wafspecial

const (
	ActionInherit = "inherit"
	ActionOff     = "off"
	ActionObserve = "observe"
	ActionBlock   = "block"

	UpgradePolicyRecommended = "recommended"
	UpgradePolicyObserve     = "observe"
	UpgradePolicyOff         = "off"

	PhaseRequest  = "request"
	PhaseResponse = "response"

	// MaxResponseInspectBytes 响应阶段最大扫描体积（256KB），防止大响应内存放大
	MaxResponseInspectBytes = 256 * 1024
)

// RulePack YAML 规则包顶层结构
type RulePack struct {
	Version string     `yaml:"version"`
	Rules   []RuleSpec `yaml:"rules"`
}

// RuleTextI18n 单条专项规则的可选多语言文案覆盖字段（向后兼容：未填字段回退至 en 再回退至顶层默认中文）
type RuleTextI18n struct {
	ShortName    string `yaml:"short_name,omitempty"`
	Name         string `yaml:"name,omitempty"`
	CategoryName string `yaml:"category_name,omitempty"`
	PhaseLabel   string `yaml:"phase_label,omitempty"`
	Summary      string `yaml:"summary,omitempty"`
	Detail       string `yaml:"detail,omitempty"`
	FPTip        string `yaml:"fp_tip,omitempty"`
}

// RuleSpec 单条内置专项规则声明
type RuleSpec struct {
	ID                 string                  `yaml:"id" json:"id"`
	ShortName          string                  `yaml:"short_name" json:"short_name"`
	Name               string                  `yaml:"name" json:"name"`
	Category           string                  `yaml:"category" json:"category"`
	CategoryName       string                  `yaml:"category_name" json:"category_name"`
	CVEs               []string                `yaml:"cves" json:"cves"`
	Phase              string                  `yaml:"phase" json:"phase"`
	PhaseLabel         string                  `yaml:"phase_label" json:"phase_label"`
	RiskLevel          int                     `yaml:"risk_level" json:"risk_level"`
	DefaultAction      string                  `yaml:"default_action" json:"default_action"`
	Since              string                  `yaml:"since" json:"since"`
	Source             string                  `yaml:"source" json:"source"`
	Deprecated         bool                    `yaml:"deprecated,omitempty" json:"deprecated"`
	ResponseActionMode string                  `yaml:"response_action_mode,omitempty" json:"response_action_mode"`
	Summary            string                  `yaml:"summary" json:"summary"`
	Detail             string                  `yaml:"detail" json:"detail"`
	FPTip              string                  `yaml:"fp_tip" json:"fp_tip"`
	I18n               map[string]RuleTextI18n `yaml:"i18n,omitempty" json:"-"`
	Prefilter          *ConditionSpec          `yaml:"prefilter,omitempty" json:"-"`
	Match              *ConditionSpec          `yaml:"match" json:"-"`
}

// ConditionSpec 声明式匹配条件（支持 any_of / all_of 组合与叶子匹配）
type ConditionSpec struct {
	AnyOf            []ConditionSpec `yaml:"any_of,omitempty"`
	AllOf            []ConditionSpec `yaml:"all_of,omitempty"`
	Target           string          `yaml:"target,omitempty"`
	Equals           string          `yaml:"equals,omitempty"`
	ContainsAnyICase []string        `yaml:"contains_any_icase,omitempty"`
	HexContains      []string        `yaml:"hex_contains,omitempty"`
	Op               string          `yaml:"op,omitempty"`
}

// RuleView 返回给管理端 API 的规则视图（合并全局态与单站点覆写态）
type RuleView struct {
	ID                 string   `json:"id"`
	ShortName          string   `json:"short_name"`
	Name               string   `json:"name"`
	Category           string   `json:"category"`
	CategoryName       string   `json:"category_name"`
	CVEs               []string `json:"cves"`
	Phase              string   `json:"phase"`
	PhaseLabel         string   `json:"phase_label"`
	RiskLevel          int      `json:"risk_level"`
	DefaultAction      string   `json:"default_action"`
	Since              string   `json:"since"`
	Source             string   `json:"source"`
	ResponseActionMode string   `json:"response_action_mode"`
	Summary            string   `json:"summary"`
	Detail             string   `json:"detail"`
	FPTip              string   `json:"fp_tip"`
	GlobalAction       string   `json:"global_action"`
	SiteAction         string   `json:"site_action"`      // inherit | off | observe | block（全局视角为空）
	EffectiveAction    string   `json:"effective_action"` // off | observe | block
	Localized          bool     `json:"localized"`        // true=文案已按请求语言本地化（非中文请求）
}

// RequestInput 请求阶段检测输入（复用 WafEngine 已解析字段，零重复读体/解码）
type RequestInput struct {
	Method          string
	URLPathDecoded  string
	RawQueryDecoded string
	RawURL          string
	RawHeader       string
	GetHeader       func(name string) string
	BodyDecoded     string
	IsBinaryBody    bool
	IsMultipart     bool
	MultipartFields string // 拼接后的 multipart 表单字段名与文本值（不含二进制文件内容）
}

// ResponseInput 响应阶段检测输入
type ResponseInput struct {
	ContentType string
	Body        []byte
}

// MatchResult 专项防护检测结果
type MatchResult struct {
	Hit        bool
	Action     string // observe | block
	RuleID     string
	ShortName  string
	RuleName   string
	RiskLevel  int
	LogLabel   string // 统一冒号前缀标签：专项防护:SAMWAF-xxxxxx（可带 (观察)/(脱敏) 后缀）
	MaskedBody []byte // 仅响应阶段 safe_mask 拦截时非空
}

// IsValidAction 校验动作合法性
func IsValidAction(action string, allowInherit bool) bool {
	switch action {
	case ActionOff, ActionObserve, ActionBlock:
		return true
	case ActionInherit:
		return allowInherit
	default:
		return false
	}
}

// IsValidUpgradePolicy 校验新版本新增规则接管策略合法性
func IsValidUpgradePolicy(policy string) bool {
	switch policy {
	case UpgradePolicyRecommended, UpgradePolicyObserve, UpgradePolicyOff:
		return true
	default:
		return false
	}
}

// FormatLogLabel 统一生成冒号前缀标签，便于风险日志自动归入「专项防护」分组。
// 写入格式与上游保持一致（含 shortName），保证 inferAttackType/攻击分类不变；
// 展示与过滤通过 i18n.RuleLabel / RuleFilterValues 按语言转换。
func FormatLogLabel(ruleID, shortName, action, phase string) string {
	base := "专项防护:" + ruleID + " " + shortName
	if action == ActionObserve {
		return base + "(观察)"
	}
	if phase == PhaseResponse && action == ActionBlock {
		return base + "(脱敏)"
	}
	return base
}
