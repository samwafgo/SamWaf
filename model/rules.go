package model

import (
	"SamWaf/model/baseorm"
)

type Rules struct {
	baseorm.BaseOrm
	HostCode        string `gorm:"size:64" json:"host_code"`                      //主机唯一码
	RuleCode        string `gorm:"size:64" json:"rule_code"`                      //规则的唯一码
	RuleName        string `gorm:"size:255" json:"rule_name"`                     //规则名称
	RuleContent     string `gorm:"type:text" json:"rule_content"`                 //规则内容
	RuleContentJSON string `gorm:"type:text" json:"rule_content_json"`            //规则JSON内容
	RuleVersionName string `gorm:"size:100" json:"rule_version_name"`             //规则版本名
	RuleVersion     int    `json:"rule_version"`                                  //规则版本号
	IsPublicRule    int    `json:"is_public_rule"`                                //是否为公共规则
	IsManualRule    int    `json:"is_manual_rule"`                                //是否为手工写规则  1：手工编写 0 ：UI界面形式
	RuleStatus      int    `json:"rule_status"`                                   //规则是否开启 1，开启 0，关闭不生效 999 删除
	ExemptSafeBot   int    `gorm:"column:exempt_safe_bot" json:"exempt_safe_bot"` //是否自动放行已验证的安全蜘蛛 1：开启 0：关闭（不加 default 标签避免 GORM 吞零值）

	//Salience 规则优先级，不落库：从 RuleContent 里解析出来供列表展示
	//优先级本身写在规则文本(GRL)里，手工模式和界面模式都有，所以统一从文本解析，无需加数据库列
	Salience int `gorm:"-" json:"salience"`
	//RuleAction 规则动作，不落库：从 RuleContent 解析（deny/ban/drop/allow/log），供列表识别是否为拦截类规则
	RuleAction string `gorm:"-" json:"rule_action"`
	//IsGeoRule 是否为地区类规则，不落库：从 RuleContent 骨架识别，供列表做存量防误杀提示
	IsGeoRule int `gorm:"-" json:"is_geo_rule"`
}
