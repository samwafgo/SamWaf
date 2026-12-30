package request

import "SamWaf/model/common/request"

type WafAttackLogDetailReq struct {
	// detail/httpcopymask 为 GET 请求，需 form tag 才能从 query 绑定；
	// query 键与 json tag 同名（全小写），Swagger 与产品内文档按此书写
	CurrrentDbName string `json:"current_db_name" form:"current_db_name"`
	REQ_UUID       string `json:"req_uuid" form:"req_uuid" binding:"required,max=64"`
	OutputFormat   string `json:"output_format" form:"output_format"` //输出格式 raw,curl
}

type WafAttackLogDoExport struct {
	CurrrentDbName string `json:"current_db_name"`
	HostCode       string `json:"host_code" form:"host_code"` //主机码
}
type WafAttackLogSearch struct {
	CurrrentDbName   string `json:"current_db_name"`
	ViewType         string `json:"view_type" form:"view_type"`                        //视图：access=访问日志(默认) event=安全事件
	HostCode         string `json:"host_code" form:"host_code"`                        //主机码
	Rule             string `json:"rule" form:"rule"`                                  //规则名
	RuleCode         string `json:"rule_code" form:"rule_code"`                        //规则稳定代码/标签
	ReqUuid          string `json:"req_uuid" form:"req_uuid" binding:"max=64"`         //请求UUID
	URLKeyword       string `json:"url_keyword" form:"url_keyword" binding:"max=2048"` //访问URL关键字
	Action           string `json:"action" form:"action"`                              //状态
	ActionCode       string `json:"action_code" form:"action_code"`                    //动作代码
	Country          string `json:"country" form:"country"`                            //国家/地区
	CountryCode      string `json:"country_code" form:"country_code"`                  //国家ISO代码
	SrcIp            string `json:"src_ip" form:"src_ip"`                              //请求IP
	StatusCode       string `json:"status_code" form:"status_code"`                    //响应码
	UnixAddTimeBegin string `json:"unix_add_time_begin" form:"unix_add_time_begin"`    //开始时间
	UnixAddTimeEnd   string `json:"unix_add_time_end" form:"unix_add_time_end"`        //结束时间
	Method           string `json:"method" form:"method"`                              //访问方法
	LogOnlyMode      string `json:"log_only_mode" form:"log_only_mode"`                //日志模式
	SortBy           string `json:"sort_by" form:"sort_by"`                            //排序字段
	SortDescending   string `json:"sort_descending" form:"sort_descending"`            //排序方式
	FilterBy         string `json:"filter_by" form:"filter_by"`                        //筛选字段
	FilterValue      string `json:"filter_value" form:"filter_value"`                  //筛选值
	request.PageInfo
}

type WafAttackIpTagSearch struct {
	Rule           string `json:"rule" form:"rule"`                       //规则名
	SrcIp          string `json:"src_ip" form:"src_ip"`                   //请求IP
	SortBy         string `json:"sort_by" form:"sort_by"`                 //排序字段（白名单：deny_num/first_time/latest_time）
	SortDescending string `json:"sort_descending" form:"sort_descending"` //排序方式（asc/desc，默认desc）
	request.PageInfo
}

type WafAttackTagDeleteReq struct {
	TagName    string `json:"tag_name" binding:"required"` //标签名称
	DeleteLogs bool   `json:"delete_logs"`                 //是否删除关联日志
}
