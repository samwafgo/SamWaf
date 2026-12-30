package api

import (
	"SamWaf/common/i18n"
	"SamWaf/model"
	"SamWaf/model/common/response"
	"SamWaf/model/request"
	"SamWaf/service/waf_service"
	"SamWaf/utils"
	"SamWaf/waftask"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type WafSystemConfigApi struct {
}

func (w *WafSystemConfigApi) AddApi(c *gin.Context) {
	var req request.WafSystemConfigAddReq
	err := c.ShouldBindJSON(&req)
	if err == nil {
		err = wafSystemConfigService.CheckIsExistApi(req)
		if err != nil && errors.Is(err, gorm.ErrRecordNotFound) {
			err = wafSystemConfigService.AddApi(req)
			if err == nil {
				response.OkWithMessage("添加成功", c)
			} else {

				response.FailWithMessage("添加失败", c)
			}
			return
		} else {
			response.FailWithMessage("当前数据已经存在", c)
			return
		}

	} else {
		response.FailWithMessage("解析失败", c)
	}
}
func (w *WafSystemConfigApi) GetDetailApi(c *gin.Context) {
	var req request.WafSystemConfigDetailReq
	err := c.ShouldBind(&req)
	if err == nil {
		bean := wafSystemConfigService.GetDetailApi(req)
		waf_service.MaskSensitiveConfig(&bean)
		if lang := utils.ResolveRequestLang(c); lang != utils.LangZH {
			bean.Remarks = i18n.SystemConfigRemarkText(lang, bean.Item, bean.Remarks)
			bean.Options = i18n.SystemConfigOptions(lang, bean.Options)
		}
		response.OkWithDetailed(bean, "获取成功", c)
	} else {
		response.FailWithMessage("解析失败", c)
	}
}

// GetListApi 获取系统配置列表
// @Summary      获取系统配置列表
// @Description  分页查询系统配置项列表
// @Tags         系统配置
// @Accept       json
// @Produce      json
// @Param        data  body      request.WafSystemConfigSearchReq  true  "查询参数"
// @Success      200   {object}  response.Response{data=response.PageResult}  "获取成功"
// @Security     ApiKeyAuth
// @Router       /systemconfig/list [post]
func (w *WafSystemConfigApi) GetListApi(c *gin.Context) {
	var req request.WafSystemConfigSearchReq
	err := c.ShouldBindJSON(&req)
	if err == nil {
		beans, total, _ := wafSystemConfigService.GetListApi(req)
		lang := utils.ResolveRequestLang(c)
		list := make([]model.SystemConfig, len(beans))
		copy(list, beans)
		for i := range list {
			waf_service.MaskSensitiveConfig(&list[i])
			if lang != utils.LangZH {
				list[i].Remarks = i18n.SystemConfigRemarkText(lang, list[i].Item, list[i].Remarks)
				list[i].Options = i18n.SystemConfigOptions(lang, list[i].Options)
			}
		}
		response.OkWithDetailed(response.PageResult{
			List:      list,
			Total:     total,
			PageIndex: req.PageIndex,
			PageSize:  req.PageSize,
		}, "获取成功", c)
	} else {
		response.FailWithMessage("解析失败", c)
	}
}
func (w *WafSystemConfigApi) DelApi(c *gin.Context) {
	var req request.WafSystemConfigDelReq
	err := c.ShouldBind(&req)
	if err == nil {
		err = wafSystemConfigService.DelApi(req)
		if err != nil && errors.Is(err, gorm.ErrRecordNotFound) {
			response.FailWithMessage("请检测参数", c)
		} else if err != nil {
			response.FailWithMessage("发生错误", c)
		} else {
			response.OkWithMessage("删除成功", c)
		}

	} else {
		response.FailWithMessage("解析失败", c)
	}
}

// ModifyApi 更新系统配置
// @Summary      更新系统配置
// @Description  修改系统配置项的值
// @Tags         系统配置
// @Accept       json
// @Produce      json
// @Param        data  body      request.WafSystemConfigEditReq  true  "配置参数"
// @Success      200   {object}  response.Response  "编辑成功"
// @Security     ApiKeyAuth
// @Router       /systemconfig/edit [post]
func (w *WafSystemConfigApi) ModifyApi(c *gin.Context) {
	var req request.WafSystemConfigEditReq
	err := c.ShouldBindJSON(&req)
	if err == nil {
		preserveSystemConfigMeta(&req, wafSystemConfigService.GetDetailByIdApi(req.Id))
		// 密钥类配置：留空=保持原值(防止只改备注把密钥冲掉)，清空需提交哨兵值。
		req.Value = resolveSensitiveConfigValue(req.Item, req.Value,
			func() string { return wafSystemConfigService.GetDetailByIdApi(req.Id).Value })
		normalizedValue, ok := normalizeSystemConfigValue(req.Item, req.Value)
		if !ok {
			response.FailWithMessage("通知默认语言不合法，仅支持 zh_CN、en_US、ru_RU 或留空", c)
			return
		}
		req.Value = normalizedValue
		if msg, ok := checkSystemConfigValue(req.Item, req.Value); !ok {
			response.FailWithMessage(msg, c)
			return
		}
		err = wafSystemConfigService.ModifyApi(req)
		if err != nil {
			response.FailWithMessage("编辑发生错误", c)
		} else {
			waftask.TaskLoadSetting(true)
			response.OkWithMessage("编辑成功", c)
		}

	} else {
		response.FailWithMessage("解析失败", c)
	}
}

// ModifyByItemApi 通过item更新系统配置
// @Summary      通过item更新系统配置
// @Description  通过配置项的 item 键名修改对应的 value 值
// @Tags         系统配置
// @Accept       json
// @Produce      json
// @Param        data  body      request.WafSystemConfigEditByItemReq  true  "配置参数"
// @Success      200   {object}  response.Response  "编辑成功"
// @Security     ApiKeyAuth
// @Router       /systemconfig/editByItem [post]
func (w *WafSystemConfigApi) ModifyByItemApi(c *gin.Context) {
	var req request.WafSystemConfigEditByItemReq
	err := c.ShouldBindJSON(&req)
	if err != nil {
		response.FailWithMessage("解析失败", c)
		return
	}

	if req.Item == "" {
		response.FailWithMessage("item 不能为空", c)
		return
	}

	// 密钥类配置：留空=保持原值，清空需提交哨兵值。
	req.Value = resolveSensitiveConfigValue(req.Item, req.Value,
		func() string { return wafSystemConfigService.GetDetailByItem(req.Item).Value })
	normalizedValue, ok := normalizeSystemConfigValue(req.Item, req.Value)
	if !ok {
		response.FailWithMessage("通知默认语言不合法，仅支持 zh_CN、en_US、ru_RU 或留空", c)
		return
	}
	req.Value = normalizedValue

	if msg, ok := checkSystemConfigValue(req.Item, req.Value); !ok {
		response.FailWithMessage(msg, c)
		return
	}

	err = wafSystemConfigService.ModifyByItemApi(req)
	if err != nil {
		response.FailWithMessage("编辑发生错误: "+err.Error(), c)
	} else {
		waftask.TaskLoadSetting(true)
		response.OkWithMessage("编辑成功", c)
	}
}

func (w *WafSystemConfigApi) GetDetailByItemApi(c *gin.Context) {
	var req request.WafSystemConfigDetailByItemReq
	err := c.ShouldBind(&req)
	if err == nil {
		bean := wafSystemConfigService.GetDetailByItemApi(req)
		waf_service.MaskSensitiveConfig(&bean)
		if lang := utils.ResolveRequestLang(c); lang != utils.LangZH {
			bean.Remarks = i18n.SystemConfigRemarkText(lang, bean.Item, bean.Remarks)
			bean.Options = i18n.SystemConfigOptions(lang, bean.Options)
		}
		response.OkWithDetailed(bean, "获取成功", c)
	} else {
		response.FailWithMessage("解析失败", c)
	}
}

// preserveSystemConfigMeta 防止非中文界面把接口返回的本地化 Remarks/Options 写回数据库覆盖原文。
// Options 在编辑弹窗中不可编辑，始终以库中原值为准；Remarks 允许管理员修改，只有提交值等于某种语言的展示文本时才还原为原文。
func preserveSystemConfigMeta(req *request.WafSystemConfigEditReq, orig model.SystemConfig) {
	if orig.Id == "" {
		return
	}
	req.Item = orig.Item
	req.ItemClass = orig.ItemClass
	req.ItemType = orig.ItemType
	req.Options = orig.Options
	if req.Remarks != orig.Remarks {
		for _, l := range []string{"zh_CN", "en_US", "ru_RU"} {
			if req.Remarks == i18n.SystemConfigRemarkText(l, orig.Item, orig.Remarks) {
				req.Remarks = orig.Remarks
				break
			}
		}
	}
}

// resolveSensitiveConfigValue 处理密钥类配置项的写入语义：
//   - 非密钥项：原样返回，行为不变；
//   - 密钥项 + 提交清空哨兵：返回空串（显式清空）；
//   - 密钥项 + 留空：返回库中原值（保持不变，防止只改备注等操作把密钥冲掉）；
//   - 密钥项 + 填了新值：返回新值。
//
// loadCurrent 惰性读取库中现值，仅在“密钥项且留空”时才调用。
func resolveSensitiveConfigValue(item, submitted string, loadCurrent func() string) string {
	if !waf_service.IsSensitiveConfigItem(item) {
		return submitted
	}
	if submitted == waf_service.ConfigClearSentinel {
		return ""
	}
	if submitted == "" {
		return loadCurrent()
	}
	return submitted
}

// normalizeSystemConfigValue нормализует значение перед записью (notify_default_lang → zh_CN/en_US/ru_RU).
func normalizeSystemConfigValue(item string, value string) (string, bool) {
	if item == waf_service.SystemConfigItemNotifyDefaultLang {
		return waf_service.NormalizeNotifyChannelLang(value)
	}
	return value, true
}

// checkSystemConfigValue 针对特定配置项做写入前校验。
// 配置值最终会进 SQL 的参数绑定，不存在拼接注入，但这些值来自管理端输入，
// 该挡的（引号、注释符、控制字符、超长、超多）在写库前就挡掉，别等查询时静默丢弃。
func checkSystemConfigValue(item string, value string) (string, bool) {
	switch item {
	case waf_service.SystemConfigItemNotifyDefaultLang:
		if _, ok := waf_service.NormalizeNotifyChannelLang(value); !ok {
			return "通知默认语言不合法，仅支持 zh_CN、en_US、ru_RU 或留空", false
		}
	case "log_fold_per_minute":
		// -1=自动保护，0=不折叠，正整数=每分钟固定上限；上限防止误填天文数字把内存撑爆
		if v, err := strconv.ParseInt(value, 10, 64); err != nil || v < -1 || v > 100000 {
			return "同类安全事件折叠必须是 -1~100000 的整数（-1=自动保护，0=不折叠）", false
		}
	case "attack_tag_exclude":
		if bad, ok := waf_service.ValidateAttackTagExclude(value); !ok {
			return fmt.Sprintf("排除标签不合法: %q（不能含引号/分号/反斜杠/注释符/控制字符，单项不超过 255 字符，最多 30 项）", bad), false
		}
	case "exclude_ip_log":
		// 与站点级清单同一套校验（checkExcludeIPLog 在 waf_host.go），存坏行当场拒绝
		if err := checkExcludeIPLog(value); err != nil {
			return err.Error(), false
		}
	case "ws_guard_notice_enable":
		if value != "0" && value != "1" {
			return "小铃铛防护通知开关只能为 0（关闭）或 1（开启）", false
		}
	case "ws_guard_notice_exclude_rules":
		if len(value) > 2000 {
			return "排除规则总长度不能超过 2000 字符", false
		}
		for _, r := range value {
			if r < 32 && r != '\n' && r != '\r' && r != '\t' {
				return "排除规则不能包含控制字符", false
			}
		}
		parts := strings.FieldsFunc(value, func(r rune) bool {
			return r == ',' || r == '，' || r == '\n' || r == '\r'
		})
		count := 0
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			count++
			if len([]rune(p)) > 100 {
				return "单条排除规则长度不能超过 100 字符", false
			}
		}
		if count > 50 {
			return "排除规则最多配置 50 项", false
		}
	}
	return "", true
}
