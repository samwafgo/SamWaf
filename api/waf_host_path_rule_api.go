package api

import (
	"SamWaf/enums"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/common/response"
	"SamWaf/model/request"
	"SamWaf/model/spec"
	"SamWaf/service/waf_service"
	"SamWaf/utils"
	"errors"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type WafHostPathRuleApi struct{}

// AddApi 新增路径规则
func (w *WafHostPathRuleApi) AddApi(c *gin.Context) {
	var req request.WafHostPathRuleAddReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("解析失败", c)
		return
	}
	if req.TargetType == 0 || req.TargetType == 1 {
		if normIP, verr := utils.NormalizeRemoteIP(req.RemoteIP, true); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		} else {
			req.RemoteIP = normIP
		}
		if normHost, verr := utils.NormalizePathRuleRemoteHost(req.RemoteHost); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		} else {
			req.RemoteHost = normHost
		}
		if normScheme, verr := model.NormalizePathRuleRemoteScheme(req.RemoteScheme); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		} else {
			req.RemoteScheme = normScheme
		}
		if normTransport, verr := model.ValidatePathRuleTransportJSON(req.TransportJSON); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		} else {
			req.TransportJSON = normTransport
		}
		if model.IsGRPCPathRuleScheme(req.RemoteScheme) && req.HostCode != "" {
			hostBean := wafHostService.GetDetailByCodeApi(req.HostCode)
			if hostBean.Code != "" && hostBean.DisableHTTP2 == 1 {
				response.FailWithMessage("所属站点已关闭对外 HTTP/2，无法配置 grpc/grpcs 路径规则，请先在站点编辑中启用对外 HTTP/2", c)
				return
			}
		}
	}
	if wafHostPathRuleService.CheckIsExistApi(req) > 0 {
		response.FailWithMessage("当前记录已经存在", c)
		return
	}
	staticChk := waf_service.CheckPathRuleStaticChange(req.TargetType, req.StaticRoot, nil)
	staticTarget := staticRootAuditTarget(c, model.AuditObjectTypePathRule, "", req.HostCode, "", "路径路由 "+req.Path)
	if staticChk.Err != nil {
		wafAccessAuditService.WriteStaticRootChange(staticTarget, staticChk, nil)
		response.FailWithMessage(staticChk.Err.Error(), c)
		return
	}
	err := wafHostPathRuleService.AddApi(req)
	wafAccessAuditService.WriteStaticRootChange(staticTarget, staticChk, err)
	if err != nil {
		response.FailWithMessage("添加失败", c)
		return
	}
	w.NotifyWaf(req.HostCode)
	response.OkWithMessage("添加成功", c)
}

// GetDetailApi 获取路径规则详情
func (w *WafHostPathRuleApi) GetDetailApi(c *gin.Context) {
	var req request.WafHostPathRuleDetailReq
	if err := c.ShouldBind(&req); err != nil {
		response.FailWithMessage("解析失败", c)
		return
	}
	bean := wafHostPathRuleService.GetDetailApi(req)
	response.OkWithDetailed(bean, "获取成功", c)
}

// GetListApi 获取路径规则列表
func (w *WafHostPathRuleApi) GetListApi(c *gin.Context) {
	var req request.WafHostPathRuleSearchReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("解析失败", c)
		return
	}
	list, total, _ := wafHostPathRuleService.GetListApi(req)
	response.OkWithDetailed(response.PageResult{
		List:      list,
		Total:     total,
		PageIndex: req.PageIndex,
		PageSize:  req.PageSize,
	}, "获取成功", c)
}

// DelApi 删除路径规则
func (w *WafHostPathRuleApi) DelApi(c *gin.Context) {
	var req request.WafHostPathRuleDelReq
	if err := c.ShouldBind(&req); err != nil {
		response.FailWithMessage("解析失败", c)
		return
	}
	bean := wafHostPathRuleService.GetDetailByIdApi(req.Id)
	if bean.Id == "" {
		response.FailWithMessage("未找到信息", c)
		return
	}
	err := wafHostPathRuleService.DelApi(req)
	if err != nil && errors.Is(err, gorm.ErrRecordNotFound) {
		response.FailWithMessage("请检测参数", c)
	} else if err != nil {
		response.FailWithMessage("发生错误", c)
	} else {
		w.NotifyWaf(bean.HostCode)
		response.OkWithMessage("删除成功", c)
	}
}

// ModifyApi 编辑路径规则
func (w *WafHostPathRuleApi) ModifyApi(c *gin.Context) {
	var req request.WafHostPathRuleEditReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("解析失败", c)
		return
	}
	if req.TargetType == 0 || req.TargetType == 1 {
		if normIP, verr := utils.NormalizeRemoteIP(req.RemoteIP, true); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		} else {
			req.RemoteIP = normIP
		}
		if normHost, verr := utils.NormalizePathRuleRemoteHost(req.RemoteHost); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		} else {
			req.RemoteHost = normHost
		}
		if normScheme, verr := model.NormalizePathRuleRemoteScheme(req.RemoteScheme); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		} else {
			req.RemoteScheme = normScheme
		}
		if normTransport, verr := model.ValidatePathRuleTransportJSON(req.TransportJSON); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		} else {
			req.TransportJSON = normTransport
		}
		if model.IsGRPCPathRuleScheme(req.RemoteScheme) && req.HostCode != "" {
			hostBean := wafHostService.GetDetailByCodeApi(req.HostCode)
			if hostBean.Code != "" && hostBean.DisableHTTP2 == 1 {
				response.FailWithMessage("所属站点已关闭对外 HTTP/2，无法配置 grpc/grpcs 路径规则，请先在站点编辑中启用对外 HTTP/2", c)
				return
			}
		}
	}
	//编辑前先取旧记录，拿到可能被本次编辑改掉的旧 host_code(issue #898)
	bean := wafHostPathRuleService.GetDetailByIdApi(req.Id)
	// 静态目录只在新改成静态目标或改了路径时按允许目录校验
	staticChk := waf_service.CheckPathRuleStaticChange(req.TargetType, req.StaticRoot, &bean)
	staticTarget := staticRootAuditTarget(c, model.AuditObjectTypePathRule, req.Id, req.HostCode, "", "路径路由 "+req.Path)
	if staticChk.Err != nil {
		wafAccessAuditService.WriteStaticRootChange(staticTarget, staticChk, nil)
		response.FailWithMessage(staticChk.Err.Error(), c)
		return
	}
	err := wafHostPathRuleService.ModifyApi(req)
	wafAccessAuditService.WriteStaticRootChange(staticTarget, staticChk, err)
	if err != nil {
		response.FailWithMessage("编辑发生错误"+err.Error(), c)
		return
	}
	notifyWafHostChanged(w.NotifyWaf, bean.HostCode, req.HostCode)
	response.OkWithMessage("编辑成功", c)
}

// NotifyWaf 通知 WAF 引擎实时生效
func (w *WafHostPathRuleApi) NotifyWaf(hostCode string) {
	var list []model.HostPathRule
	global.GWAF_LOCAL_DB.Where("host_code = ?", hostCode).Order("priority asc, create_time asc").Find(&list)
	chanInfo := spec.ChanCommonHost{
		HostCode: hostCode,
		Type:     enums.ChanTypeHostPathRule,
		Content:  list,
	}
	global.GWAF_CHAN_MSG <- chanInfo
}
