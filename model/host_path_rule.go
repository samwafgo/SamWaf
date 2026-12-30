package model

import (
	"SamWaf/model/baseorm"
	"encoding/json"
	"fmt"
	"strings"
)

// PathRuleTargetStatic 路径路由目标类型：静态文件
const PathRuleTargetStatic = 2

// HostPathRule 路径路由规则（类似 nginx location 块）
type HostPathRule struct {
	baseorm.BaseOrm
	HostCode    string `gorm:"size:64" json:"host_code"`  // 所属 host 代码
	RuleName    string `gorm:"size:255" json:"rule_name"` // 规则名称
	Path        string `gorm:"size:500" json:"path"`      // 匹配路径，如 /api/
	MatchType   int    `json:"match_type"`                // 1=前缀匹配 2=精确匹配 3=正则
	Priority    int    `json:"priority"`                  // 优先级，数字小越优先（默认100）
	TargetType  int    `json:"target_type"`               // 1=后端代理 2=静态文件 3=重定向
	StripPrefix int    `json:"strip_prefix"`              // 转发时是否去掉路径前缀 0否 1是

	// TargetType=1 后端代理
	RemoteHost      string `gorm:"size:255" json:"remote_host"`     // 远端域名
	RemotePort      int    `json:"remote_port"`                     // 远端端口
	RemoteIP        string `gorm:"size:64" json:"remote_ip"`        // 远端指定IP（可空，空则解析域名）
	RemoteScheme    string `gorm:"size:10" json:"remote_scheme"`    // 后端协议 auto/http/https/grpc/grpcs，空或auto=跟随客户端
	RecordAccessLog int    `json:"record_access_log"`               // 记录访问请求到程序日志 0关 1开
	ResponseTimeOut int    `json:"response_time_out"`               // 响应头超时(秒) 0=继承网站设置，>0=覆盖（大文件下载可调大）
	TransportJSON   string `gorm:"type:text" json:"transport_json"` // 传输配置JSON（同 Hosts.TransportJSON，项为0=继承网站→系统默认）

	// TargetType=2 静态文件
	StaticRoot  string `gorm:"size:1000" json:"static_root"` // 本地静态文件目录路径
	SpaFallback int    `json:"spa_fallback"`                 // SPA回退模式 0=关闭 1=开启（文件不存在时回退到 index.html）

	// TargetType=3 重定向
	RedirectURL  string `gorm:"size:1000" json:"redirect_url"` // 重定向目标URL
	RedirectCode int    `json:"redirect_code"`                 // HTTP状态码 301/302，默认302

	Remarks string `gorm:"size:500" json:"remarks"` // 备注
}

// NormalizePathRuleRemoteScheme 归一化并校验路径规则的后端协议字段。
// 兼容空值与旧值 auto/http/https，扩展支持 grpc(明文h2c) 与 grpcs(TLS HTTP/2)。
func NormalizePathRuleRemoteScheme(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "auto", "http", "https", "grpc", "grpcs":
		return s, nil
	default:
		return "", fmt.Errorf("不支持的后端协议: %s（仅支持 auto/http/https/grpc/grpcs）", raw)
	}
}

// IsGRPCPathRuleScheme 判断路径规则后端协议是否为 gRPC（grpc 或 grpcs）。
func IsGRPCPathRuleScheme(scheme string) bool {
	s := strings.ToLower(strings.TrimSpace(scheme))
	return s == "grpc" || s == "grpcs"
}

// ValidatePathRuleTransportJSON 校验路径规则的传输配置 JSON，确保格式合法且各项连接池/超时数值非负。
func ValidatePathRuleTransportJSON(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	var cfg TransportConfig
	if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
		return "", fmt.Errorf("传输配置 JSON 格式错误")
	}
	if cfg.MaxIdleConns < 0 || cfg.MaxIdleConnsPerHost < 0 || cfg.MaxConnsPerHost < 0 ||
		cfg.IdleConnTimeout < 0 || cfg.TLSHandshakeTimeout < 0 || cfg.ExpectContinueTimeout < 0 {
		return "", fmt.Errorf("传输配置中的连接数与超时参数不能为负数")
	}
	return trimmed, nil
}
