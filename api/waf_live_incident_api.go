package api

import (
	"SamWaf/model"
	"SamWaf/model/common/response"
	"SamWaf/service/waf_service"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

type WafLiveIncidentApi struct{}

type liveIncidentMuteReq struct {
	Id string `json:"id" binding:"required"`
}

// GetActiveApi 获取当前进行中与最近 24 小时已恢复的实时安全动态
func (w *WafLiveIncidentApi) GetActiveApi(c *gin.Context) {
	hours := 24
	if raw := strings.TrimSpace(c.Query("hours")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 168 {
			hours = v
		}
	}
	res := waf_service.WafLiveIncidentServiceApp.GetActiveAndRecent(hours)
	response.OkWithData(res, c)
}

// ListApi 分页查询历史动态归档
func (w *WafLiveIncidentApi) ListApi(c *gin.Context) {
	var req waf_service.LiveIncidentListReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	list, total, err := waf_service.WafLiveIncidentServiceApp.ListIncidents(req)
	if err != nil {
		response.FailWithMessage("查询失败: "+err.Error(), c)
		return
	}
	response.OkWithDetailed(response.PageResult{
		List:      list,
		Total:     total,
		PageIndex: req.PageIndex,
		PageSize:  req.PageSize,
	}, "获取成功", c)
}

// MuteApi 静默/忽略一条进行中的事件
func (w *WafLiveIncidentApi) MuteApi(c *gin.Context) {
	var req liveIncidentMuteReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	_, ok := waf_service.WafLiveIncidentServiceApp.MuteIncident(req.Id)
	if !ok {
		response.FailWithMessage("事件不存在或已结束", c)
		return
	}
	response.OkWithMessage("已静默该动态事件", c)
}

// GetPolicyApi 获取实时动态监测策略与通知联动配置
func (w *WafLiveIncidentApi) GetPolicyApi(c *gin.Context) {
	p := waf_service.WafLiveIncidentServiceApp.GetPolicy()
	response.OkWithData(p, c)
}

// SavePolicyApi 保存实时动态监测策略并热更新
func (w *WafLiveIncidentApi) SavePolicyApi(c *gin.Context) {
	var req model.LiveIncidentPolicy
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	saved, err := waf_service.WafLiveIncidentServiceApp.SavePolicy(req)
	if err != nil {
		response.FailWithMessage("保存失败: "+err.Error(), c)
		return
	}
	response.OkWithDetailed(saved, "保存成功", c)
}
