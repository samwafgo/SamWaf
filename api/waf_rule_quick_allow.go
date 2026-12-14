package api

import (
	"SamWaf/model"
	"SamWaf/model/common/response"
	"SamWaf/model/request"
	"SamWaf/service/waf_service"
	"SamWaf/utils"
	"fmt"
	"strings"

	"github.com/gin-gonic/gin"
)

// QuickAllowFieldApi 日志详情页一键按路径+字段豁免（预览/创建/合并 RF.AllowField 规则）
// @Summary      一键按路径+字段豁免
// @Description  根据检测归因在目标站点按路径与字段创建或合并 RF.AllowField 自定义规则
// @Tags         网站防护-规则管理
// @Accept       json
// @Produce      json
// @Param        data  body      request.WafQuickAllowFieldReq  true  "字段豁免请求"
// @Success      200   {object}  response.Response{data=waf_service.WafQuickAllowFieldResp}  "操作成功"
// @Security     ApiKeyAuth
// @Router       /wafhost/rule/quick-allow-field [post]
func (w *WafRuleAPi) QuickAllowFieldApi(c *gin.Context) {
	var req request.WafQuickAllowFieldReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}

	resp, err := wafRuleService.QuickAllowField(req)
	if err != nil {
		if !req.DryRun {
			writeQuickAllowAudit(c, req, nil, err)
		}
		response.FailWithMessage(err.Error(), c)
		return
	}

	if !req.DryRun {
		if resp.Mode != waf_service.QuickAllowModeNoop {
			w.NotifyWaf(strings.TrimSpace(req.HostCode))
		}
		writeQuickAllowAudit(c, req, resp, nil)
	}
	response.OkWithDetailed(resp, "操作成功", c)
}

func writeQuickAllowAudit(c *gin.Context, req request.WafQuickAllowFieldReq, resp *waf_service.WafQuickAllowFieldResp, err error) {
	account, _ := c.Get("loginAccount")
	role, _ := c.Get("userRole")
	accountStr, _ := account.(string)
	roleStr, _ := role.(string)

	result := model.AccessAuditOK
	msg := ""
	objectID := ""
	if err != nil {
		result = model.AccessAuditFail
		msg = fmt.Sprintf("[%s] 一键字段加白失败(host=%s, module=%s, path=%s): %s",
			roleStr, strings.TrimSpace(req.HostCode), strings.ToUpper(strings.TrimSpace(req.Module)), strings.TrimSpace(req.URLPath), err.Error())
	} else if resp != nil {
		objectID = resp.RuleCode
		msg = fmt.Sprintf("[%s] 一键字段加白(%s) host=%s module=%s path=%s fields=%s req_uuid=%s switched_rule_chain_mode=%v",
			roleStr, resp.Mode, strings.TrimSpace(req.HostCode), strings.ToUpper(strings.TrimSpace(req.Module)),
			strings.TrimSpace(req.URLPath), strings.Join(resp.MergedFields, ","), strings.TrimSpace(req.ReqUUID), resp.SwitchedRuleChainMode)
	}
	wafAccessAuditService.Write(waf_service.AuditEntry{
		Event:       model.AuditEventConfigQuickAllowField,
		AccountName: accountStr,
		ClientIP:    utils.GetManageClientIP(c),
		Result:      result,
		Message:     msg,
		ObjectType:  "rule",
		ObjectID:    objectID,
	})
}
