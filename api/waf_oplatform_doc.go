package api

import (
	"SamWaf/global"
	"SamWaf/model/common/response"
	"fmt"
	"github.com/gin-gonic/gin"
	"sort"
	"strings"
)

// GinEngineRef 保存 gin.Engine 引用，在 localserver 初始化路由后设置
var GinEngineRef *gin.Engine

type WafOPlatformDocApi struct{}

// apiRouteInfo API路由文档信息
type apiRouteInfo struct {
	Method          string `json:"method"`
	Path            string `json:"path"`
	Module          string `json:"module"`
	Description     string `json:"description"`
	ParamExample    string `json:"param_example"`
	ResponseExample string `json:"response_example"`
	CurlExample     string `json:"curl_example"`
}

// routeDetail 静态路由注释信息
type routeDetail struct {
	Description     string
	ParamExample    string
	ResponseExample string
}

// apiDocResponse API文档响应结构
type apiDocResponse struct {
	AuthInfo    authInfo                  `json:"auth_info"`
	VersionInfo versionInfo               `json:"version_info"`
	BaseURL     string                    `json:"base_url"`
	TotalCount  int                       `json:"total_count"`
	Modules     map[string][]apiRouteInfo `json:"modules"`
}

// versionInfo 说明日期化 API 版本的用法，随文档一起返回，调用方不必另找说明。
// 本字段存在即代表服务端支持版本声明，旧版本服务端不会返回它。
type versionInfo struct {
	HeaderName     string `json:"header_name"`
	LatestVersion  string `json:"latest_version"`
	Description    string `json:"description"`
	Example        string `json:"example"`
	ResponseHeader string `json:"response_header"`
}

type authInfo struct {
	HeaderName  string `json:"header_name"`
	Description string `json:"description"`
	Example     string `json:"example"`
}

// routeDetailMap 各接口的静态参数说明注册表，key 格式为 "METHOD /path"
var routeDetailMap = map[string]routeDetail{
	// ======== 网站防护-主机管理 ========
	"POST /api/v1/wafhost/host/list": {
		Description:     "获取网站防护主机列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10,"code":"","remarks":""}`,
		ResponseExample: `{"code":0,"data":{"list":[{"code":"abc123","host":"example.com","port":80,"remote_host":"127.0.0.1","remote_port":8080,"start_status":1}],"total":1},"msg":"查询成功"}`,
	},
	"POST /api/v1/wafhost/host/add": {
		Description:     "新增网站防护主机（transport_json 可选支持 enable_grpc: 0/1 与 grpc_backend_mode: auto/h2c/tls_h2，缺省为关闭）",
		ParamExample:    `{"host":"example.com","port":80,"ssl":0,"remote_host":"127.0.0.1","remote_port":8080,"transport_json":"{\"enable_grpc\":0,\"grpc_backend_mode\":\"auto\"}","remarks":"备注说明","start_status":1}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"POST /api/v1/wafhost/host/edit": {
		Description:     "编辑网站防护主机配置（transport_json 可选支持 enable_grpc 与 grpc_backend_mode，向下兼容旧版 JSON）",
		ParamExample:    `{"code":"abc123","host":"example.com","port":80,"ssl":0,"remote_host":"127.0.0.1","remote_port":8080,"remarks":"新备注","start_status":1}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/wafhost/host/detail": {
		Description:     "获取网站防护主机详情",
		ParamExample:    `?code=abc123`,
		ResponseExample: `{"code":0,"data":{"code":"abc123","host":"example.com","port":80},"msg":"查询成功"}`,
	},
	"GET /api/v1/wafhost/host/del": {
		Description:     "删除网站防护主机",
		ParamExample:    `?code=abc123`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/wafhost/host/guardstatus": {
		Description:     "修改主机防御状态（开启/关闭防御）",
		ParamExample:    `?code=abc123&guard_status=1`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/wafhost/host/startstatus": {
		Description:     "修改主机启动状态（启动/停止）",
		ParamExample:    `?code=abc123&start_status=1`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 网站防护-规则管理 ========
	"POST /api/v1/wafhost/rule/list": {
		Description:     "获取WAF规则列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10,"host_code":"abc123","rule_name":""}`,
		ResponseExample: `{"code":0,"data":{"list":[{"code":"rule001","rule_code":"v4-xxx","rule_status":1}],"total":1},"msg":"查询成功"}`,
	},
	"POST /api/v1/wafhost/rule/add": {
		Description:     "新增WAF规则",
		ParamExample:    `{"rule_code":"v4-xxx","rule_json":"{...}","is_manual_rule":0,"rule_content":"","rule_status":1}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"POST /api/v1/wafhost/rule/edit": {
		Description:     "编辑WAF规则",
		ParamExample:    `{"code":"rule001","rule_json":"{...}","is_manual_rule":0,"rule_status":1}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/wafhost/rule/del": {
		Description:     "删除WAF规则",
		ParamExample:    `?code=rule001`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/wafhost/rule/detail": {
		Description:     "获取WAF规则详情",
		ParamExample:    `?code=rule001`,
		ResponseExample: `{"code":0,"data":{"code":"rule001","rule_json":"{...}","rule_status":1},"msg":"查询成功"}`,
	},
	"GET /api/v1/wafhost/rule/rulestatus": {
		Description:     "修改WAF规则启用/禁用状态",
		ParamExample:    `?code=rule001&rule_status=1`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 网站防护-IP黑名单 ========
	"POST /api/v1/wafhost/ipblock/list": {
		Description:     "获取IP黑名单列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10,"host_code":"abc123","ip":""}`,
		ResponseExample: `{"code":0,"data":{"list":[{"id":"xxx","ip":"1.2.3.4","host_code":"abc123"}],"total":1},"msg":"查询成功"}`,
	},
	"POST /api/v1/wafhost/ipblock/add": {
		Description:     "新增IP黑名单",
		ParamExample:    `{"host_code":"abc123","ip":"1.2.3.4","remarks":"恶意IP"}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"POST /api/v1/wafhost/ipblock/edit": {
		Description:     "编辑IP黑名单",
		ParamExample:    `{"id":"xxx","host_code":"abc123","ip":"1.2.3.5","remarks":"更新备注"}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/wafhost/ipblock/del": {
		Description:     "删除IP黑名单",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 网站防护-IP白名单 ========
	"POST /api/v1/wafhost/ipwhite/list": {
		Description:     "获取IP白名单列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10,"host_code":"abc123","ip":""}`,
		ResponseExample: `{"code":0,"data":{"list":[{"id":"xxx","ip":"192.168.1.1","host_code":"abc123"}],"total":1},"msg":"查询成功"}`,
	},
	"POST /api/v1/wafhost/ipwhite/add": {
		Description:     "新增IP白名单",
		ParamExample:    `{"host_code":"abc123","ip":"192.168.1.100","remarks":"办公室IP"}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"POST /api/v1/wafhost/ipwhite/edit": {
		Description:     "编辑IP白名单",
		ParamExample:    `{"id":"xxx","host_code":"abc123","ip":"192.168.1.101","remarks":"更新"}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/wafhost/ipwhite/del": {
		Description:     "删除IP白名单",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 网站防护-URL黑名单 ========
	"POST /api/v1/wafhost/urlblock/list": {
		Description:     "获取URL黑名单列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10,"host_code":"abc123"}`,
		ResponseExample: `{"code":0,"data":{"list":[],"total":0},"msg":"查询成功"}`,
	},
	"POST /api/v1/wafhost/urlblock/add": {
		Description:     "新增URL黑名单",
		ParamExample:    `{"host_code":"abc123","url":"/admin/","remarks":"禁止访问后台"}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/wafhost/urlblock/del": {
		Description:     "删除URL黑名单",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 网站防护-URL白名单 ========
	"POST /api/v1/wafhost/urlwhite/list": {
		Description:     "获取URL白名单列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10,"host_code":"abc123"}`,
		ResponseExample: `{"code":0,"data":{"list":[],"total":0},"msg":"查询成功"}`,
	},
	"POST /api/v1/wafhost/urlwhite/add": {
		Description:     "新增URL白名单（绕过WAF检测）",
		ParamExample:    `{"host_code":"abc123","url":"/api/upload","remarks":"上传接口"}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/wafhost/urlwhite/del": {
		Description:     "删除URL白名单",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 网站防护-CC防护 ========
	"POST /api/v1/wafhost/anticc/list": {
		Description:     "获取CC防护规则列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10,"host_code":"abc123"}`,
		ResponseExample: `{"code":0,"data":{"list":[],"total":0},"msg":"查询成功"}`,
	},
	"POST /api/v1/wafhost/anticc/add": {
		Description:     "新增CC防护规则",
		ParamExample:    `{"host_code":"abc123","url":"/login","threshold":100,"time_window":60,"action":"block"}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/wafhost/anticc/del": {
		Description:     "删除CC防护规则",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 日志-攻击日志 ========
	"POST /api/v1/waflog/attack/list": {
		Description:     "获取攻击日志列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10,"host_code":"","src_ip":"","action":"","unix_add_time_begin":"2026-01-01 00:00:00","unix_add_time_end":"2026-12-31 23:59:59"}`,
		ResponseExample: `{"code":0,"data":{"list":[{"req_uuid":"xxx","src_ip":"1.2.3.4","rule":"SQL注入","action":"block","time_str":"2026-03-06 10:00:00"}],"total":100},"msg":"查询成功"}`,
	},
	"GET /api/v1/waflog/attack/detail": {
		Description:     "获取攻击日志详情",
		ParamExample:    `?req_uuid=xxx-yyy-zzz&current_db_name=local_log`,
		ResponseExample: `{"code":0,"data":{"req_uuid":"xxx","src_ip":"1.2.3.4","method":"POST","url":"/login","body":"..."},"msg":"查询成功"}`,
	},

	// ======== 统计-数据统计 ========
	"GET /api/v1/wafstatsumdayrange": {
		Description:     "按日期范围统计访问量/拦截量",
		ParamExample:    `?start_day=2026-01-01&end_day=2026-03-06`,
		ResponseExample: `{"code":0,"data":{"list":[{"date":"2026-03-06","total":1000,"block":50}]},"msg":"查询成功"}`,
	},
	"GET /api/v1/wafstatsumdaytopiprange": {
		Description:     "统计攻击IP排行",
		ParamExample:    `?start_day=2026-01-01&end_day=2026-03-06`,
		ResponseExample: `{"code":0,"data":{"list":[{"src_ip":"1.2.3.4","count":500}]},"msg":"查询成功"}`,
	},

	// ======== 系统日志 ========
	"GET /api/v1/sys_log/list": {
		Description:     "获取系统操作日志列表（分页）",
		ParamExample:    `?pageIndex=1&pageSize=10&op_type=&op_content=`,
		ResponseExample: `{"code":0,"data":{"list":[{"op_type":"login","op_content":"用户登录","time_str":"2026-03-06 10:00:00"}],"total":50},"msg":"查询成功"}`,
	},

	// ======== 账号管理 ========
	"POST /api/v1/account/list": {
		Description:     "获取账号列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10}`,
		ResponseExample: `{"code":0,"data":{"list":[{"id":"xxx","user_name":"admin","status":1}],"total":1},"msg":"查询成功"}`,
	},
	"POST /api/v1/account/add": {
		Description:     "新增账号",
		ParamExample:    `{"user_name":"apiuser","password":"Password@123","status":1}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/account/del": {
		Description:     "删除账号",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 系统配置 ========
	"POST /api/v1/systemconfig/list": {
		Description:     "获取系统配置项列表",
		ParamExample:    `{"pageIndex":1,"pageSize":50,"config_type":""}`,
		ResponseExample: `{"code":0,"data":{"list":[{"config_type":"ssl","config_key":"sslorder_expire_day","config_value":"30"}],"total":10},"msg":"查询成功"}`,
	},
	"POST /api/v1/systemconfig/editByItem": {
		Description:     "更新单个系统配置项",
		ParamExample:    `{"config_type":"ssl","config_key":"sslorder_expire_day","config_value":"15"}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 系统信息 ========
	"GET /api/v1/sysinfo/runtimeinfo": {
		Description:     "获取系统运行信息（CPU、内存、版本等）",
		ParamExample:    `(无需参数)`,
		ResponseExample: `{"code":0,"data":{"cpu_percent":10.5,"mem_percent":40.2,"version":"1.x.x"},"msg":"查询成功"}`,
	},

	// ======== SSL证书配置 ========
	"POST /api/v1/sslconfig/list": {
		Description:     "获取SSL证书列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10}`,
		ResponseExample: `{"code":0,"data":{"list":[{"id":"xxx","domain":"example.com","expire_time":"2027-01-01"}],"total":1},"msg":"查询成功"}`,
	},
	"POST /api/v1/sslconfig/add": {
		Description:     "上传新增SSL证书",
		ParamExample:    `{"domain":"example.com","cert_content":"-----BEGIN CERTIFICATE-----...","key_content":"-----BEGIN PRIVATE KEY-----..."}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/sslconfig/del": {
		Description:     "删除SSL证书",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 负载均衡 ========
	"POST /api/v1/wafhost/loadbalance/list": {
		Description:     "获取负载均衡配置列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10,"host_code":"abc123"}`,
		ResponseExample: `{"code":0,"data":{"list":[],"total":0},"msg":"查询成功"}`,
	},
	"POST /api/v1/wafhost/loadbalance/add": {
		Description:     "新增负载均衡后端节点",
		ParamExample:    `{"host_code":"abc123","remote_host":"192.168.1.10","remote_port":8080,"weight":1}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/wafhost/loadbalance/del": {
		Description:     "删除负载均衡节点",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 通知渠道 ========
	"POST /api/v1/notify/channel/list": {
		Description:     "获取通知渠道列表",
		ParamExample:    `{"pageIndex":1,"pageSize":10}`,
		ResponseExample: `{"code":0,"data":{"list":[{"id":"xxx","channel_name":"企业微信","channel_type":"wechat_work","status":1}],"total":1},"msg":"查询成功"}`,
	},
	"POST /api/v1/notify/channel/add": {
		Description:     "新增通知渠道",
		ParamExample:    `{"channel_name":"钉钉机器人","channel_type":"dingtalk","webhook_url":"https://oapi.dingtalk.com/robot/send?access_token=xxx","status":1}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/notify/channel/del": {
		Description:     "删除通知渠道",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 通知订阅 ========
	"POST /api/v1/notify/subscription/list": {
		Description:     "获取通知订阅列表",
		ParamExample:    `{"pageIndex":1,"pageSize":10}`,
		ResponseExample: `{"code":0,"data":{"list":[],"total":0},"msg":"查询成功"}`,
	},
	"POST /api/v1/notify/subscription/add": {
		Description:     "新增通知订阅（将事件与渠道关联）",
		ParamExample:    `{"channel_id":"xxx","event_type":"attack_block","host_code":""}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 防火墙IP封禁 ========
	"POST /api/v1/firewall/ipblock/list": {
		Description:     "获取防火墙IP封禁规则列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10}`,
		ResponseExample: `{"code":0,"data":{"list":[],"total":0},"msg":"查询成功"}`,
	},
	"POST /api/v1/firewall/ipblock/add": {
		Description:     "新增防火墙IP封禁规则",
		ParamExample:    `{"ip":"1.2.3.4","remarks":"攻击者","expire_time":""}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/firewall/ipblock/del": {
		Description:     "删除防火墙IP封禁规则",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 开放平台-Key管理 ========
	"POST /api/v1/oplatform/key/list": {
		Description:     "获取OpenAPI Key列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10,"key_name":""}`,
		ResponseExample: `{"code":0,"data":{"list":[{"id":"xxx","key_name":"我的Key","api_key":"sk-xxx","status":1,"call_count":100}],"total":1},"msg":"查询成功"}`,
	},
	"POST /api/v1/oplatform/key/add": {
		Description:     "新增OpenAPI Key（系统自动生成api_key和api_secret）",
		ParamExample:    `{"key_name":"第三方系统Key","remark":"用于对接XXX系统","rate_limit":1000,"ip_whitelist":"192.168.1.0/24","expire_time":""}`,
		ResponseExample: `{"code":0,"data":{"api_key":"sk-xxxxxxxx","api_secret":"sk-secret-xxx"},"msg":"操作成功"}`,
	},
	"POST /api/v1/oplatform/key/edit": {
		Description:     "编辑OpenAPI Key信息",
		ParamExample:    `{"id":"xxx","key_name":"更新名称","status":1,"remark":"","rate_limit":500,"ip_whitelist":"","expire_time":"2027-01-01 00:00:00"}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/oplatform/key/del": {
		Description:     "删除OpenAPI Key",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/oplatform/key/detail": {
		Description:     "获取OpenAPI Key详情",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{"id":"xxx","key_name":"我的Key","api_key":"sk-xxx","rate_limit":1000,"call_count":500},"msg":"查询成功"}`,
	},
	"POST /api/v1/oplatform/key/resetSecret": {
		Description:     "重置OpenAPI Key的Secret（旧Secret立即失效）",
		ParamExample:    `{"id":"xxx"}`,
		ResponseExample: `{"code":0,"data":{"api_secret":"sk-new-secret-xxx"},"msg":"操作成功"}`,
	},

	// ======== 开放平台-调用日志 ========
	"POST /api/v1/oplatform/log/list": {
		Description:     "获取OpenAPI调用日志列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10,"key_name":"","request_path":""}`,
		ResponseExample: `{"code":0,"data":{"list":[{"api_key_id":"xxx","key_name":"我的Key","request_path":"/api/v1/wafhost/host/list","request_method":"POST","status_code":200,"duration":12,"time_str":"2026-03-06 10:00:00"}],"total":50},"msg":"查询成功"}`,
	},
	"GET /api/v1/oplatform/log/detail": {
		Description:     "获取OpenAPI调用日志详情（含请求体和响应体）",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{"request_body":"{...}","response_body":"{...}","client_ip":"192.168.1.1"},"msg":"查询成功"}`,
	},
	"GET /api/v1/oplatform/log/del": {
		Description:     "删除OpenAPI调用日志记录",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 敏感词 ========
	"POST /api/v1/wafhost/sensitive/list": {
		Description:     "获取敏感词列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10,"host_code":"abc123"}`,
		ResponseExample: `{"code":0,"data":{"list":[],"total":0},"msg":"查询成功"}`,
	},
	"POST /api/v1/wafhost/sensitive/add": {
		Description:     "新增敏感词（用于响应内容过滤）",
		ParamExample:    `{"host_code":"abc123","sensitive_word":"身份证","replace_word":"***","remarks":""}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
	"GET /api/v1/wafhost/sensitive/del": {
		Description:     "删除敏感词",
		ParamExample:    `?id=xxx`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== IP失败封禁 ========
	"GET /api/v1/wafhost/ipfailure/config": {
		Description:     "获取指定站点的IP失败封禁策略配置",
		ParamExample:    `?host_code=abc123`,
		ResponseExample: `{"code":0,"data":{"host_code":"abc123","url":"/login","fail_count":5},"msg":"查询成功"}`,
	},
	"GET /api/v1/wafhost/ipfailure/baniplist": {
		Description:     "获取IP失败封禁命中的IP列表",
		ParamExample:    `?host_code=abc123`,
		ResponseExample: `{"code":0,"data":{"list":[],"total":0},"msg":"查询成功"}`,
	},
	"POST /api/v1/wafhost/ipfailure/config": {
		Description:     "设置IP失败次数封禁策略（按站点）",
		ParamExample:    `{"host_code":"abc123","url":"/login","fail_count":5,"time_window":300,"block_time":3600,"remarks":"登录失败封禁"}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== WAF引擎 ========
	"GET /api/v1/resetWAF": {
		Description:     "重启WAF引擎（重新加载所有规则和配置）",
		ParamExample:    `(无需参数)`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},

	// ======== 系统监控 ========
	"GET /api/v1/monitor/system_info": {
		Description:     "获取实时系统监控数据（CPU、内存、网络流量）",
		ParamExample:    `(无需参数)`,
		ResponseExample: `{"code":0,"data":{"cpu":15.2,"mem":40.5,"net_in":1024,"net_out":2048},"msg":"查询成功"}`,
	},

	// ======== 缓存规则 ========
	"POST /api/v1/wafhost/cacherule/list": {
		Description:     "获取缓存规则列表（分页）",
		ParamExample:    `{"pageIndex":1,"pageSize":10,"host_code":"abc123"}`,
		ResponseExample: `{"code":0,"data":{"list":[],"total":0},"msg":"查询成功"}`,
	},
	"POST /api/v1/wafhost/cacherule/add": {
		Description:     "新增缓存规则",
		ParamExample:    `{"host_code":"abc123","url_pattern":"/static/","cache_time":3600,"remarks":"静态资源缓存"}`,
		ResponseExample: `{"code":0,"data":{},"msg":"操作成功"}`,
	},
}

// routeModuleMap 路由路径前缀到模块名的映射
var routeModuleMap = map[string]string{
	"/api/v1/wafhost/host":         "网站防护-主机管理",
	"/api/v1/wafhost/rule":         "网站防护-规则管理",
	"/api/v1/wafhost/ipwhite":      "网站防护-IP白名单",
	"/api/v1/wafhost/urlwhite":     "网站防护-URL白名单",
	"/api/v1/wafhost/ldpurl":       "网站防护-隐私保护URL",
	"/api/v1/wafhost/ipblock":      "网站防护-IP黑名单",
	"/api/v1/wafhost/urlblock":     "网站防护-URL黑名单",
	"/api/v1/wafhost/anticc":       "网站防护-CC防护",
	"/api/v1/wafhost/ipfailure":    "网站防护-IP失败封禁",
	"/api/v1/wafhost/sensitive":    "网站防护-敏感词",
	"/api/v1/wafhost/loadbalance":  "网站防护-负载均衡",
	"/api/v1/sslconfig":            "SSL-证书配置",
	"/api/v1/wafhost/sslorder":     "SSL-证书申请",
	"/api/v1/wafhost/sslexpire":    "SSL-证书过期",
	"/api/v1/wafhost/httpauthbase": "网站防护-HTTP认证",
	"/api/v1/wafhost/blockingpage": "网站防护-拦截页面",
	"/api/v1/wafhost/cacherule":    "网站防护-缓存规则",
	"/api/v1/wafhost/otp":          "安全-OTP双因素",
	"/api/v1/waflog/attack":        "日志-攻击日志",
	"/api/v1/wafstat":              "统计-数据统计",
	"/api/v1/resetWAF":             "引擎-WAF引擎",
	"/api/v1/account":              "账号管理",
	"/api/v1/account_log":          "账号日志",
	"/api/v1/sys_log":              "系统日志",
	"/api/v1/sysinfo":              "系统信息",
	"/api/v1/systemconfig":         "系统配置",
	"/api/v1/wafcommon":            "公共接口",
	"/api/v1/onekeymod":            "一键模式",
	"/api/v1/license":              "License管理",
	"/api/v1/batchtask":            "批量任务",
	"/api/v1/task":                 "任务管理",
	"/api/v1/gpt":                  "AI助手",
	"/api/v1/analysis":             "流量分析",
	"/api/v1/privateinfo":          "隐私信息",
	"/api/v1/privategroup":         "隐私分组",
	"/api/v1/tunnel":               "隧道管理",
	"/api/v1/vpconfig":             "VP配置",
	"/api/v1/file":                 "文件管理",
	"/api/v1/monitor":              "系统监控",
	"/api/v1/caserver":             "CA服务器",
	"/api/v1/sqlquery":             "SQL查询",
	"/api/v1/notify/channel":       "通知-渠道",
	"/api/v1/notify/subscription":  "通知-订阅",
	"/api/v1/notify/log":           "通知-日志",
	"/api/v1/firewall/ipblock":     "防火墙-IP封禁",
	"/api/v1/plugin":               "插件管理",
	"/api/v1/logfilewrite":         "日志文件写入",
	"/api/v1/iplocation":           "IP地址库",
	"/api/v1/oplatform/key":        "开放平台-Key管理",
	"/api/v1/oplatform/log":        "开放平台-调用日志",
}

// getModuleByPath 根据路径判断所属模块
func getModuleByPath(path string) string {
	type prefixEntry struct {
		prefix string
		module string
	}
	var entries []prefixEntry
	for prefix, module := range routeModuleMap {
		entries = append(entries, prefixEntry{prefix, module})
	}
	sort.Slice(entries, func(i, j int) bool {
		return len(entries[i].prefix) > len(entries[j].prefix)
	})
	for _, entry := range entries {
		if strings.HasPrefix(path, entry.prefix) {
			return entry.module
		}
	}
	return "其他"
}

// buildCurlExample 生成 curl 调用示例，优先使用静态参数注册表中的真实参数
func buildCurlExample(method, path string, paramExample string) string {
	baseURL := "http://your-samwaf-host:26666"
	upper := strings.ToUpper(method)
	switch upper {
	case "GET":
		queryStr := ""
		if paramExample != "" && strings.HasPrefix(paramExample, "?") {
			queryStr = paramExample
		}
		return fmt.Sprintf(`curl -X GET "%s%s%s" \
  -H "X-API-Key: your_api_key"`, baseURL, path, queryStr)
	case "POST":
		body := `{"pageIndex":1,"pageSize":10}`
		if paramExample != "" && !strings.HasPrefix(paramExample, "?") && paramExample != "(无需参数)" {
			body = paramExample
		}
		return fmt.Sprintf(`curl -X POST "%s%s" \
  -H "X-API-Key: your_api_key" \
  -H "Content-Type: application/json" \
  -d '%s'`, baseURL, path, body)
	default:
		return fmt.Sprintf(`curl -X %s "%s%s" \
  -H "X-API-Key: your_api_key"`, method, baseURL, path)
	}
}

// shouldExcludeRoute 判断该路由是否应该排除出文档（非业务路由）
func shouldExcludeRoute(path string) bool {
	excludePrefixes := []string{
		"/api/v1/public/login",
		"/api/v1/logout",
		"/api/v1/ws",
		"/api/v1/oplatform/doc",
	}
	for _, prefix := range excludePrefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// buildVersionInfo 单独成函数，供守护单测直接断言文档与实现一致。
func buildVersionInfo() versionInfo {
	return versionInfo{
		HeaderName:    response.HeaderAPIVersion,
		LatestVersion: response.LatestAPIVersion(),
		Description: "在请求头中声明希望使用的行为日期，服务端按该日期的契约返回。" +
			"不传则始终按最新行为返回；传错格式或超出支持范围会直接失败。",
		Example:        response.HeaderAPIVersion + ": " + response.LatestAPIVersion(),
		ResponseHeader: response.ResponseHeaderAPIVersion,
	}
}

// GetDocApi 获取 API 文档（供管理界面调用，需要 Token 或 API Key 鉴权）
func (w *WafOPlatformDocApi) GetDocApi(c *gin.Context) {
	if GinEngineRef == nil {
		response.FailWithMessage("文档服务未就绪", c)
		return
	}
	routes := GinEngineRef.Routes()

	modules := make(map[string][]apiRouteInfo)
	totalCount := 0

	for _, route := range routes {
		if shouldExcludeRoute(route.Path) {
			continue
		}
		if !strings.HasPrefix(route.Path, "/api/v1/") {
			continue
		}

		module := getModuleByPath(route.Path)

		// 查找静态注释信息，key 格式为 "METHOD /path"
		detailKey := strings.ToUpper(route.Method) + " " + route.Path
		detail, hasDetail := routeDetailMap[detailKey]

		description := ""
		paramExample := ""
		responseExample := ""
		if hasDetail {
			description = detail.Description
			paramExample = detail.ParamExample
			responseExample = detail.ResponseExample
		}

		info := apiRouteInfo{
			Method:          route.Method,
			Path:            route.Path,
			Module:          module,
			Description:     description,
			ParamExample:    paramExample,
			ResponseExample: responseExample,
			CurlExample:     buildCurlExample(route.Method, route.Path, paramExample),
		}
		modules[module] = append(modules[module], info)
		totalCount++
	}

	// 对每个模块内的路由按路径排序，便于阅读
	for mod := range modules {
		sort.Slice(modules[mod], func(i, j int) bool {
			return modules[mod][i].Path < modules[mod][j].Path
		})
	}

	doc := apiDocResponse{
		AuthInfo: authInfo{
			HeaderName:  "X-API-Key",
			Description: "在请求头中传入 API Key 进行鉴权，通过管理端「开放平台 > Key管理」创建后使用",
			Example:     "X-API-Key: sk-xxxxxxxxxxxx",
		},
		BaseURL:     "http://your-samwaf-host:26666",
		VersionInfo: buildVersionInfo(),
		TotalCount:  totalCount,
		Modules:     modules,
	}

	response.OkWithData(doc, c)
}

// GetDocStatusApi 查询开放平台是否已启用（供管理界面 doc.vue 决定是否展示 Swagger UI）
func (w *WafOPlatformDocApi) GetDocStatusApi(c *gin.Context) {
	enabled := int64(0)
	if global.GCONFIG_OPEN_PLATFORM_ENABLED == 1 {
		enabled = 1
	}
	response.OkWithData(gin.H{"enabled": enabled}, c)
}
