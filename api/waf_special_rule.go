package api

import (
	"SamWaf/common/zlog"
	"SamWaf/model/common/response"
	"SamWaf/service/waf_service"
	"SamWaf/utils"
	"SamWaf/wafspecial"

	"github.com/gin-gonic/gin"
)

type WafSpecialRuleApi struct{}

func specialRuleActor(c *gin.Context) string {
	if c.GetBool("is_openapi") {
		if name, ok := c.Get("openapi_key_name"); ok {
			if s, ok := name.(string); ok && s != "" {
				return "openapi:" + s
			}
		}
		return "openapi"
	}
	if acc := c.GetString("loginAccount"); acc != "" {
		return acc
	}
	return "unknown"
}

type specialRuleListReq struct {
	HostCode string `form:"host_code" json:"host_code"`
}

type specialRuleSaveReq struct {
	HostCode      string            `json:"host_code"`
	Actions       map[string]string `json:"actions"`
	UpgradePolicy string            `json:"upgrade_policy"`
}

type specialRuleResetReq struct {
	HostCode string `json:"host_code"`
}

func (a *WafSpecialRuleApi) ListApi(c *gin.Context) {
	var req specialRuleListReq
	_ = c.ShouldBindQuery(&req)
	data, err := waf_service.WafSpecialRuleServiceApp.ListRules(req.HostCode, resolveRequestLang(c))
	if err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithDetailed(data, "获取成功", c)
}

func (a *WafSpecialRuleApi) SaveApi(c *gin.Context) {
	var req specialRuleSaveReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	if err := waf_service.WafSpecialRuleServiceApp.SaveRules(req.HostCode, req.Actions, req.UpgradePolicy); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	zlog.Info("specialrule: 保存规则策略", "actor", specialRuleActor(c), "ip", utils.GetManageClientIP(c), "host_code", req.HostCode, "count", len(req.Actions))
	response.OkWithMessage("保存成功并已热生效", c)
}

func (a *WafSpecialRuleApi) ResetApi(c *gin.Context) {
	var req specialRuleResetReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	if err := waf_service.WafSpecialRuleServiceApp.ResetRules(req.HostCode); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	zlog.Info("specialrule: 恢复默认策略", "actor", specialRuleActor(c), "ip", utils.GetManageClientIP(c), "host_code", req.HostCode)
	response.OkWithMessage("已恢复默认配置", c)
}

func (a *WafSpecialRuleApi) UpdateCheckApi(c *gin.Context) {
	info, err := wafspecial.CheckUpgrade()
	if err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithDetailed(info, "检查完成", c)
}

func (a *WafSpecialRuleApi) UpdateApplyApi(c *gin.Context) {
	info, err := wafspecial.ApplyUpgrade()
	if err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	zlog.Info("specialrule: 规则库在线升级成功", "actor", specialRuleActor(c), "ip", utils.GetManageClientIP(c), "version", info.CurrentVersion)
	response.OkWithDetailed(info, "规则库升级成功并已热生效", c)
}

func (a *WafSpecialRuleApi) ReloadApi(c *gin.Context) {
	if err := wafspecial.ReloadFromDisk(); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	ver := wafspecial.ReadLocalVersion("")
	zlog.Info("specialrule: 从磁盘热重载规则库", "actor", specialRuleActor(c), "ip", utils.GetManageClientIP(c), "version", ver)
	response.OkWithDetailed(gin.H{
		"pack_version": ver,
		"locked":       wafspecial.IsLocked(""),
	}, "已从本地磁盘重新加载并热生效", c)
}
