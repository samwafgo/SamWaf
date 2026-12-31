package request

import "SamWaf/model/common/request"

type WafRuleAddReq struct {
	RuleCode      string `json:"rule_code"` //规则编号v4
	RuleJson      string `json:"rule_json"`
	IsManualRule  int    `json:"is_manual_rule"`  // 0 是界面  1是纯代码
	RuleContent   string `json:"rule_content"`    //规则内容
	RuleStatus    int    `json:"rule_status"`     //规则状态 1 是开启 0 是关闭
	ExemptSafeBot int    `json:"exempt_safe_bot"` //是否自动放行已验证的安全蜘蛛 1：开启 0：关闭
}
type WafRuleDelReq struct {
	CODE string `json:"code" form:"code" binding:"required"`
}
type WafRuleDetailReq struct {
	CODE string `json:"code" form:"code" binding:"required"`
}
type WafRuleEditReq struct {
	CODE          string `json:"code"`
	RuleJson      string `json:"rule_json"`
	IsManualRule  int    `json:"is_manual_rule"`
	RuleContent   string `json:"rule_content"`    //规则内容
	RuleStatus    int    `json:"rule_status"`     //规则状态 1 是开启 0 是关闭
	ExemptSafeBot int    `json:"exempt_safe_bot"` //是否自动放行已验证的安全蜘蛛 1：开启 0：关闭
}
type WafRuleSearchReq struct {
	HostCode string `json:"host_code" form:"host_code"` //主机码
	RuleName string `json:"rule_name" form:"rule_name"` //规则名
	RuleCode string `json:"rule_code" form:"rule_code"` //规则编号v4
	request.PageInfo
}
type WafRuleBatchDelReq struct {
	Codes []string `json:"codes" binding:"required"` //规则编码数组
}

type WafRuleDelAllReq struct {
	HostCode string `json:"host_code" form:"host_code"` //网站唯一码，为空则删除所有
}
type WafRulePreViewReq struct {
	RuleCode     string `json:"rule_code"`      //规则编号v4
	RuleJson     string `json:"rule_json"`      //规则json字符串
	IsManualRule int    `json:"is_manual_rule"` // 0 是界面  1是纯代码
	RuleContent  string `json:"rule_content"`   //规则内容
	FormSource   string `json:"form_source"`    //来源是 builder ？ 不校验 选择的站点
}

type WafRuleStatusReq struct {
	CODE        string `json:"code" form:"code" binding:"required"`
	RULE_STATUS int    `json:"rule_status" form:"rule_status"` //规则状态 1 是开启 0 是关闭
}

// WafRuleTestReq 规则测试请求
type WafRuleTestReq struct {
	RuleJson     string `json:"rule_json"`      // 规则JSON
	RuleContent  string `json:"rule_content"`   // 规则内容（手工模式）
	IsManualRule int    `json:"is_manual_rule"` // 是否手工模式
	RuleCode     string `json:"rule_code"`      // 规则代码
	// 模拟请求数据（与真实请求字段对应）
	TestSrcIP     string `json:"test_src_ip"`     // 模拟源IP（自动解析国家/省份/城市）
	TestHost      string `json:"test_host"`       // 模拟Host（如 example.com:80）
	TestURL       string `json:"test_url"`        // 模拟URL（如 /api/test?a=1）
	TestMethod    string `json:"test_method"`     // 模拟HTTP方法（GET/POST等）
	TestUserAgent string `json:"test_user_agent"` // 模拟User-Agent
	TestReferer   string `json:"test_referer"`    // 模拟Referer
	TestHeader    string `json:"test_header"`     // 模拟Header（key: value\r\n格式）
	TestCookies   string `json:"test_cookies"`    // 模拟Cookies
	TestBody      string `json:"test_body"`       // 模拟请求Body
}

// WafQuickAllowFieldReq 日志详情页一键按路径+字段豁免（创建或合并 RF.AllowField 规则）
type WafQuickAllowFieldReq struct {
	ReqUUID            string   `json:"req_uuid"`             // 可选：来源日志识别码（审计溯源）
	HostCode           string   `json:"host_code"`            // 生效站点唯一码
	MatchMode          string   `json:"match_mode"`           // 路径匹配模式：exact（默认，兼容 ?query） / prefix
	URLPath            string   `json:"url_path"`             // 目标路径（必须以 / 开头，禁止裸 /）
	Module             string   `json:"module"`               // 豁免检测模块：SQLI / XSS / RCE / DIR
	Fields             []string `json:"fields"`               // 豁免字段列表（1~20 个）
	RuleName           string   `json:"rule_name"`            // 可选：自定义规则名，留空自动生成
	Salience           int      `json:"salience"`             // 可选：优先级，默认 10
	DryRun             bool     `json:"dry_run"`              // true 仅返回预览与合并判定，不写库不重载
	EnableRulePriority bool     `json:"enable_rule_priority"` // 当 rule_chain_mode=0 时，是否同时切换为 1（规则优先）
}

// WafRuleExemptSafeBotReq 单条或批量设置规则的「自动放行已验证安全蜘蛛」开关
type WafRuleExemptSafeBotReq struct {
	Codes         []string `json:"codes" binding:"required"` // 规则编码列表
	ExemptSafeBot int      `json:"exempt_safe_bot"`          // 1 开启 / 0 关闭
}

// WafRuleExemptSafeBotGeoAllReq 一键为存量地区拦截规则开启「自动放行已验证安全蜘蛛」
type WafRuleExemptSafeBotGeoAllReq struct {
	HostCode string `json:"host_code"` // 可选：仅作用于指定站点；留空表示当前租户全部站点
}

// WafRuleUnprotectedGeoCountReq 查询未开启安全蜘蛛保护的存量地区拦截规则数量
type WafRuleUnprotectedGeoCountReq struct {
	HostCode string `json:"host_code" form:"host_code"` // 可选：按站点筛选
}
