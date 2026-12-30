package innerbean

import "strings"

type WebLog struct {
	WafInnerDFlag      string `gorm:"size:10" json:"waf_inner_dflag"` //日志队列处理方式
	HOST               string `gorm:"size:255" json:"host"`
	URL                string `gorm:"type:text" json:"url"`
	RawQuery           string `gorm:"type:text" json:"raw_query"` //原始URL查询
	REFERER            string `gorm:"type:text" json:"referer"`
	USER_AGENT         string `gorm:"size:500" json:"user_agent"`
	METHOD             string `gorm:"size:20" json:"method"`
	HEADER             string `gorm:"type:text" json:"header"`
	SRC_IP             string `gorm:"size:64" json:"src_ip"`
	SRC_PORT           string `gorm:"size:10" json:"src_port"`
	COUNTRY            string `gorm:"size:100" json:"country"`
	COUNTRY_CODE       string `gorm:"size:8" json:"country_code,omitempty"`
	PROVINCE           string `gorm:"size:100" json:"province"`
	CITY               string `gorm:"size:100" json:"city"`
	CREATE_TIME        string `gorm:"size:32;index:idx_weblog_time" json:"create_time"`
	CONTENT_LENGTH     int64  `json:"content_length"`
	RES_CONTENT_LENGTH int64  `json:"res_content_length"` //响应内容大小（字节）
	COOKIES            string `gorm:"type:text" json:"cookies"`
	BODY               string `gorm:"type:text" json:"body"`
	REQ_UUID           string `gorm:"size:64" json:"req_uuid"`
	USER_CODE          string `gorm:"size:64;index" json:"user_code"`
	TenantId           string `gorm:"size:64;index" json:"tenant_id"` //租户ID（主要键）
	HOST_CODE          string `gorm:"size:64" json:"host_code"`       //主机ID （主要键）
	Day                int    `json:"day"`                            //日 （主要键）
	ACTION             string `gorm:"size:100" json:"action"`
	ACTION_CODE        string `gorm:"size:16" json:"action_code,omitempty"`
	ACTION_RAW         string `gorm:"-" json:"action_raw,omitempty"`
	RULE               string `gorm:"type:text" json:"rule"`
	RULE_CODE          string `gorm:"size:64" json:"rule_code,omitempty"`
	RULE_RAW           string `gorm:"-" json:"rule_raw,omitempty"`
	STATUS             string `gorm:"size:50" json:"status"`      //状态
	STATUS_CODE        int    `json:"status_code"`                //状态编码
	RES_BODY           string `gorm:"type:text" json:"res_body"`  //返回信息
	POST_FORM          string `gorm:"type:text" json:"post_form"` //提交的表单数据
	// ── S1 检测归一化副本（gorm:"-" 不落库、json:"-" 不外传，仅供各 check 使用）──
	BodyClassified       bool                           `gorm:"-" json:"-"`                                                        //请求体是否已完成协议分流装配
	IsMultipart          bool                           `gorm:"-" json:"-"`                                                        //请求体为结构合法的 multipart/*（文本字段已入 formValues/BodyValues）
	IsBinaryBody         bool                           `gorm:"-" json:"-"`                                                        //请求体经 Content-Type 与字节分布双校验确认为二进制流
	IsUrlEncodedForm     bool                           `gorm:"-" json:"-"`                                                        //请求体为已完整解析入 formValues 的 x-www-form-urlencoded
	HasAmbiguousBodyType bool                           `gorm:"-" json:"-"`                                                        //多值 Content-Type 或畸形表单/multipart，强制保留第一阶段整串检测防降级绕过
	MultipartText        string                         `gorm:"-" json:"-"`                                                        //multipart 提取出的纯文本拼接副本（供 AI/敏感词只读检测，不含文件字节）
	MultipartPlainFiles  []string                       `gorm:"-" json:"-"`                                                        //multipart 文件 part 中的纯文本/脚本片段（供 RCE 检出，不含二进制图片）
	BodyDecoded          string                         `gorm:"-" json:"-"`                                                        //body 多轮URL解码（RCE 等按整串匹配用）
	CookiesDecoded       string                         `gorm:"-" json:"-"`                                                        //cookie 多轮URL解码
	BodyValues           []string                       `gorm:"-" json:"-"`                                                        //JSON 请求体逐值提取(已解码)，供 XSS/SQLi/RCE 逐值检测降误报
	BodyFields           []string                       `gorm:"-" json:"-"`                                                        //与 BodyValues 平行的直接父键名，供“按字段排除”(E)
	BodyJSONKeys         []string                       `gorm:"-" json:"-"`                                                        //JSON 请求体所有对象键名（不享受字段豁免，防键名注入）
	BodyJSONComplete     bool                           `gorm:"-" json:"-"`                                                        //JSON 逐值提取是否完整（未超体积/数量上限，false 时不得跳过整串兜底）
	RuleSkipFields       map[string]map[string]struct{} `gorm:"-" json:"-"`                                                        //自定义规则 RF.AllowField 命中的按模块字段跳过集（仅本次请求检测期使用）
	TASK_FLAG            int                            `json:"task_flag" gorm:"default:-1;index"`                                 //任务处理标记 -1 等待处理；1 可以进行处理；2 处理完毕
	UNIX_ADD_TIME        int64                          `json:"unix_add_time" gorm:"index"`                                        //添加日期unix
	RISK_LEVEL           int                            `json:"risk_level"`                                                        //危险等级 0:正常 1:轻微 2:有害 3:严重 4:特别严重
	GUEST_IDENTIFICATION string                         `gorm:"column:guest_id_entification;size:191" json:"guest_identification"` //访客身份识别
	IsBot                int                            `json:"is_bot"`                                                            //是否是机器人  0 不是机器人 1 机器人
	// BotVerifyStrong 爬虫身份是否走完完整验证闭环（正向确认的反向DNS / 厂商公布网段）。
	// 仅进程内使用，不落库也不出接口：它只影响运行期判定，存下来没有意义。
	BotVerifyStrong  int     `gorm:"-" json:"-"`
	BotIdentified    bool    `gorm:"-" json:"-"`                                        // 本次请求是否已执行过 IdentifyBot 只读身份识别
	BotFakeBlocked   bool    `gorm:"-" json:"-"`                                        // IdentifyBot 判定为伪造爬虫（交由 CheckBot 按策略决定是否阻断）
	BotFakeTitle     string  `gorm:"-" json:"-"`                                        // 伪造爬虫标题（供 CheckBot 阻断日志使用）
	TimeSpent        int64   `json:"time_spent"`                                        //用时
	NetSrcIp         string  `gorm:"size:64" json:"net_src_ip"`                         //获取的原始IP
	SrcByteBody      []byte  `json:"src_byte_body"`                                     //原始body信息
	SrcByteResBody   []byte  `json:"src_byte_res_body"`                                 //返回body bytes信息
	WebLogVersion    int     `json:"web_log_version"`                                   //日志版本信息早期的是空和0，后期实时增加
	Scheme           string  `gorm:"size:20" json:"scheme"`                             //HTTP 协议
	SrcURL           []byte  `json:"src_url"`                                           //原始url信息
	PreCheckCost     int64   `json:"pre_check_cost"`                                    // 前置检查耗时(ms)
	ForwardCost      int64   `json:"forward_cost"`                                      // 转发耗时(ms)
	BackendCheckCost int64   `json:"backend_check_cost"`                                // 后端处理耗时(ms)
	ResHeader        string  `gorm:"type:text" json:"res_header"`                       // 返回header情况
	BodyHash         string  `gorm:"size:100" json:"body_hash"`                         // body hash值
	LogOnlyMode      int     `json:"log_only_mode"`                                     //是否只记录日志 1 是 0 不是
	IsBalance        int     `json:"is_balance"`                                        //是否是负载均衡 1 是 0 不是
	BalanceInfo      string  `gorm:"size:255" json:"balance_info"`                      //负载均衡IP端口信息
	AI_SCORE         float64 `json:"ai_score"`                                          //AI检测得分[0,1]，0表示未经AI检测或未命中；命中(观察/拦截)时记录实际分数
	MatchDetail      string  `gorm:"column:match_detail;type:text" json:"match_detail"` //结构化检测命中归因摘要JSON
	// Truncated 报文列因超长被截断的标记：0 未截断，1 已截断。
	// 截断只发生在落库这一步，内存对象与 Kafka 出口始终是原文。
	Truncated int `json:"truncated"`

	SkipPayloadStore bool `gorm:"-" json:"-"` // 仅保存窄行

	// GeoUnresolved 本次请求的地区无法判定（没有可用的地区库，或查询失败），
	// 区别于"查出来是未知"。为 true 时规则引擎会跳过引用了 COUNTRY/PROVINCE/CITY 的规则，
	// 避免 `MF.COUNTRY != "中国"` 这类规则在 IPv6 地区库缺失时把访客整片误杀。
	// 仅运行期使用，不落库、不出接口。
	GeoUnresolved bool `gorm:"-" json:"-"`

	// CacheBodyIncomplete 请求体未能完整读取用于缓存键时置 true，禁止该请求读写 web 缓存。
	CacheBodyIncomplete bool `gorm:"-" json:"-"`

	// ShardName 这条记录是从哪个分区读出来的。**只在读侧回填**（列表扇出与详情定位时），
	// 不落库；引擎侧的对象恒为空，omitempty 保证它不会混进 Kafka 出口的报文里。
	// 界面靠它标注「这条在哪个分区」，详情链接也靠它直达而不必再逐个分区找。
	ShardName string `gorm:"-" json:"shard_name,omitempty"`
}

// GetHeaderValue 从HEADER字段中提取指定header的值
// headerName: 要查找的header名称（不区分大小写）
// 返回: header的值，如果不存在则返回空字符串
func (w *WebLog) GetHeaderValue(headerName string) string {
	if w.HEADER == "" || headerName == "" {
		return ""
	}

	// 将header名称转换为小写进行比较
	headerName = strings.ToLower(headerName)

	// 按行分割header字符串
	lines := strings.Split(w.HEADER, "\r\n")

	for _, line := range lines {
		// 跳过空行
		if strings.TrimSpace(line) == "" {
			continue
		}

		// 查找冒号分隔符
		colonIndex := strings.Index(line, ":")
		if colonIndex == -1 {
			continue
		}

		// 提取header名称和值
		key := strings.ToLower(strings.TrimSpace(line[:colonIndex]))
		value := strings.TrimSpace(line[colonIndex+1:])

		// 如果找到匹配的header，返回其值
		if key == headerName {
			return value
		}
	}

	// 未找到指定的header，返回空字符串
	return ""
}

// 在 GORM 的 Model 方法中定义复合索引
func (WebLog) TableName() string {
	return "web_logs"
}

// IsSafeBot 判断是否是安全bot
// 返回: true表示是安全bot（是bot且风险等级为0），false表示不是
func (w *WebLog) IsSafeBot() bool {
	return w.IsBot == 1 && w.RISK_LEVEL == 0
}

// IsStrongSafeBot 判断是否是通过强验证闭环（官方 CIDR 或 FCrDNS 正反双检）的安全爬虫
func (w *WebLog) IsStrongSafeBot() bool {
	return w.IsBot == 1 && w.RISK_LEVEL == 0 && w.BotVerifyStrong == 1
}

// IsSecurityEvent 判断这条请求算不算「安全事件」——命中了规则、被拦了、或处于仅记录模式。
// 判定与引擎侧 weblog_record.go 的 abnormal 分支同一条规则，落库分层（security_event /
// access_log 双写窄行）与记录类型开关都靠它，改一处要同步另一处。
func (w *WebLog) IsSecurityEvent() bool {
	return w.ACTION != "放行" || w.RULE != "" || w.LogOnlyMode == 1
}

// GetIPFailureCount 获取IP在指定时间窗口内的失败次数（用于规则引擎）
// minutes: 时间窗口（分钟）
// 返回: 失败次数
func (w *WebLog) GetIPFailureCount(minutes int64) int64 {
	if w.SRC_IP == "" {
		return 0
	}

	// 如果是bot且危险程度是0，不统计失败次数
	if w.IsSafeBot() {
		return 0
	}

	// 如果是证书申请路径，不统计失败次数
	if getSSLChallengePath != nil {
		sslPath := getSSLChallengePath()
		if sslPath != "" && strings.HasPrefix(w.URL, sslPath) {
			return 0
		}
	}

	// 直接调用IP失败管理器（延迟导入避免编译时循环依赖）
	return getIPFailureCount(w.SRC_IP, minutes)
}

// RecordIPFailureThreshold 记录IP失败封禁的阈值信息（当规则匹配时调用）
// minutes: 触发封禁的时间窗口（分钟）
// count: 触发封禁的失败次数阈值
func (w *WebLog) RecordIPFailureThreshold(minutes int64, count int64) {
	if w.SRC_IP == "" {
		return
	}

	// 如果是bot且危险程度是0，不记录阈值
	if w.IsSafeBot() {
		return
	}

	// 如果是证书申请路径，不记录阈值
	if getSSLChallengePath != nil {
		sslPath := getSSLChallengePath()
		if sslPath != "" && strings.HasPrefix(w.URL, sslPath) {
			return
		}
	}

	// 调用IP失败管理器记录阈值（延迟导入避免编译时循环依赖）
	if recordIPFailureThreshold != nil {
		recordIPFailureThreshold(w.SRC_IP, minutes, count)
	}
}

// getSSLChallengePath 获取SSL证书验证路径（延迟导入避免循环依赖）
var getSSLChallengePath func() string

// SetSSLChallengePathGetter 设置SSL证书验证路径获取函数
func SetSSLChallengePathGetter(fn func() string) {
	getSSLChallengePath = fn
}

// getIPFailureCount 获取IP失败次数（通过函数变量实现延迟导入）
var getIPFailureCount func(string, int64) int64

// SetIPFailureCountGetter 设置IP失败次数获取函数
func SetIPFailureCountGetter(fn func(string, int64) int64) {
	getIPFailureCount = fn
}

// recordIPFailureThreshold 记录IP失败封禁阈值（通过函数变量实现延迟导入）
var recordIPFailureThreshold func(string, int64, int64)

// SetIPFailureThresholdRecorder 设置IP失败封禁阈值记录函数
func SetIPFailureThresholdRecorder(fn func(string, int64, int64)) {
	recordIPFailureThreshold = fn
}

type WAFLog struct {
	REQ_UUID    string `json:"req_uuid"`
	ACTION      string `json:"action"`
	RULE        string `json:"rule"`
	CREATE_TIME string `json:"create_time"`
	USER_CODE   string `json:"user_code"`
}
