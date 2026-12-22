package api

import (
	"SamWaf/common/zlog"
	"SamWaf/global"
	"SamWaf/model/common/response"
	"SamWaf/service/waf_service"
	"SamWaf/utils"
	"SamWaf/wafbot"
	"strings"

	"github.com/gin-gonic/gin"
)

type WafBotPackApi struct{}

func botPackActor(c *gin.Context) string {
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

type botPackToggleReq struct {
	Code    string `json:"code"`
	Enabled bool   `json:"enabled"`
}

type botPackDelReq struct {
	Code string `json:"code"`
}

type botPackTestReq struct {
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
}

type botPackThreatLinkReq struct {
	Enabled bool `json:"enabled"`
}

func (a *WafBotPackApi) ListApi(c *gin.Context) {
	data := waf_service.WafBotPackServiceApp.List()
	response.OkWithDetailed(data, "获取成功", c)
}

func (a *WafBotPackApi) SaveApi(c *gin.Context) {
	var req waf_service.BotPackSaveReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	if err := waf_service.WafBotPackServiceApp.Save(req); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	zlog.Info("botpack: 保存爬虫配置", "actor", botPackActor(c), "ip", utils.GetManageClientIP(c), "code", req.Code, "is_custom", req.IsCustom)
	response.OkWithMessage("保存成功并已热生效", c)
}

func (a *WafBotPackApi) ToggleApi(c *gin.Context) {
	var req botPackToggleReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	if err := waf_service.WafBotPackServiceApp.Toggle(req.Code, req.Enabled); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	zlog.Info("botpack: 切换爬虫状态", "actor", botPackActor(c), "ip", utils.GetManageClientIP(c), "code", req.Code, "enabled", req.Enabled)
	response.OkWithMessage("操作成功并已热生效", c)
}

func (a *WafBotPackApi) DelApi(c *gin.Context) {
	var req botPackDelReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	if err := waf_service.WafBotPackServiceApp.Delete(req.Code); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	zlog.Info("botpack: 删除自定义爬虫", "actor", botPackActor(c), "ip", utils.GetManageClientIP(c), "code", req.Code)
	response.OkWithMessage("删除成功", c)
}

func (a *WafBotPackApi) TestApi(c *gin.Context) {
	var req botPackTestReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	ip := strings.TrimSpace(req.IP)
	ua := strings.TrimSpace(req.UserAgent)
	if ip == "" {
		response.FailWithMessage("请输入待测试的 IP 地址", c)
		return
	}
	res := wafbot.TestVerify(ua, ip, global.GCONFIG_THREAT_EXCLUDE_VERIFIED_BOTS == 1)
	response.OkWithDetailed(res, "验证完成", c)
}

func (a *WafBotPackApi) ThreatLinkApi(c *gin.Context) {
	var req botPackThreatLinkReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	if err := waf_service.WafBotPackServiceApp.SetThreatExcludeVerifiedBots(req.Enabled); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	zlog.Info("botpack: 切换威胁情报排除搜索引擎保护", "actor", botPackActor(c), "ip", utils.GetManageClientIP(c), "enabled", req.Enabled)
	response.OkWithDetailed(gin.H{
		"threat_exclude_verified_bots": req.Enabled,
		"active_official_cidr_count":   len(wafbot.ActiveOfficialCIDRs()),
	}, "配置已更新并触发威胁情报对账", c)
}

func (a *WafBotPackApi) UpdateCheckApi(c *gin.Context) {
	info, err := wafbot.CheckUpgrade()
	if err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithDetailed(info, "检查完成", c)
}

func (a *WafBotPackApi) UpdateApplyApi(c *gin.Context) {
	info, err := wafbot.ApplyUpgrade()
	if err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	zlog.Info("botpack: 爬虫库在线升级成功", "actor", botPackActor(c), "ip", utils.GetManageClientIP(c), "version", info.CurrentVersion)
	response.OkWithDetailed(info, "爬虫库升级成功并已热生效", c)
}

func (a *WafBotPackApi) ReloadApi(c *gin.Context) {
	if err := wafbot.ReloadFromDisk(); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	ver := wafbot.ReadLocalVersion("")
	zlog.Info("botpack: 从磁盘热重载爬虫库", "actor", botPackActor(c), "ip", utils.GetManageClientIP(c), "version", ver)
	response.OkWithDetailed(gin.H{
		"pack_version": ver,
		"locked":       wafbot.IsLocked(""),
	}, "已从本地磁盘重新加载并热生效", c)
}
