package api

import (
	"SamWaf/model/common/response"
	"SamWaf/model/request"
	"SamWaf/waftask"
	"io"
	"strings"

	"github.com/gin-gonic/gin"
)

type WafDataRetentionApi struct{}

// GetListApi 获取数据保留策略列表
// @Summary      获取数据保留策略列表
// @Tags         数据保留策略
// @Accept       json
// @Produce      json
// @Param        data  body      request.WafDataRetentionSearchReq  true  "分页参数"
// @Success      200   {object}  response.Response
// @Security     ApiKeyAuth
// @Router       /wafhost/dataretention/list [post]
func (w *WafDataRetentionApi) GetListApi(c *gin.Context) {
	var req request.WafDataRetentionSearchReq
	err := c.ShouldBindJSON(&req)
	if err != nil {
		response.FailWithMessage("解析失败", c)
		return
	}
	policies, err := wafDataRetentionService.GetAllPolicies()
	if err != nil {
		response.FailWithMessage("获取失败:"+err.Error(), c)
		return
	}
	total := int64(len(policies))
	lang := resolveRequestLang(c)
	response.OkWithDetailed(response.PageResult{
		List:      localizeRetentionPolicyList(lang, policies),
		Total:     total,
		PageIndex: req.PageIndex,
		PageSize:  req.PageSize,
	}, "获取成功", c)
}

// GetDetailApi 获取策略详情
// @Summary      获取数据保留策略详情
// @Tags         数据保留策略
// @Accept       json
// @Produce      json
// @Param        id  query  string  true  "记录ID"
// @Success      200  {object}  response.Response
// @Security     ApiKeyAuth
// @Router       /wafhost/dataretention/detail [get]
func (w *WafDataRetentionApi) GetDetailApi(c *gin.Context) {
	var req request.WafDataRetentionDetailReq
	err := c.ShouldBind(&req)
	if err != nil {
		response.FailWithMessage("解析失败", c)
		return
	}
	bean, err := wafDataRetentionService.GetPolicyById(req.Id)
	if err != nil {
		response.FailWithMessage("获取失败:"+err.Error(), c)
		return
	}
	response.OkWithDetailed(localizeRetentionPolicy(resolveRequestLang(c), *bean), "获取成功", c)
}

// ModifyApi 编辑数据保留策略
// @Summary      编辑数据保留策略
// @Tags         数据保留策略
// @Accept       json
// @Produce      json
// @Param        data  body  request.WafDataRetentionEditReq  true  "策略参数"
// @Success      200   {object}  response.Response
// @Security     ApiKeyAuth
// @Router       /wafhost/dataretention/edit [post]
func (w *WafDataRetentionApi) ModifyApi(c *gin.Context) {
	var req request.WafDataRetentionEditReq
	err := c.ShouldBindJSON(&req)
	if err != nil {
		response.FailWithMessage("解析失败", c)
		return
	}
	err = wafDataRetentionService.UpdatePolicyById(req)
	if err != nil {
		response.FailWithMessage("编辑失败:"+err.Error(), c)
		return
	}
	response.OkWithMessage("编辑成功", c)
}

// GetStatsStatusApi 获取统计库容量、空闲可回收空间、大库告警及维护任务状态
// @Summary      获取统计库容量与告警状态
// @Tags         数据保留策略
// @Produce      json
// @Success      200  {object}  response.Response
// @Security     ApiKeyAuth
// @Router       /wafhost/dataretention/stats_status [get]
func (w *WafDataRetentionApi) GetStatsStatusApi(c *gin.Context) {
	st, err := waftask.GetStatsDBStatus("")
	if err != nil {
		response.FailWithMessage("获取统计库状态失败:"+err.Error(), c)
		return
	}
	cp := localizeStatsDBStatus(resolveRequestLang(c), *st)
	response.OkWithDetailed(&cp, "获取成功", c)
}

// RunCleanupApi 一键触发统计数据清理（空 table_name 执行全部已启用策略，指定表名则立即清理该表）
// @Summary      一键触发统计数据清理
// @Tags         数据保留策略
// @Accept       json
// @Produce      json
// @Param        data  body  request.WafDataRetentionRunCleanupReq  false  "清理参数"
// @Success      200   {object}  response.Response
// @Security     ApiKeyAuth
// @Router       /wafhost/dataretention/run_cleanup [post]
func (w *WafDataRetentionApi) RunCleanupApi(c *gin.Context) {
	var req request.WafDataRetentionRunCleanupReq
	if err := c.ShouldBindJSON(&req); err != nil && err != io.EOF {
		response.FailWithMessage("解析失败", c)
		return
	}
	tableName := strings.TrimSpace(req.TableName)
	if err := waftask.StartAsyncStatsCleanup(tableName); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithMessage("已启动后台清理任务", c)
}

// VacuumStatsApi 一键压缩统计库并回收磁盘空间
// @Summary      压缩统计库并回收磁盘空间
// @Tags         数据保留策略
// @Produce      json
// @Success      200  {object}  response.Response
// @Security     ApiKeyAuth
// @Router       /wafhost/dataretention/vacuum [post]
func (w *WafDataRetentionApi) VacuumStatsApi(c *gin.Context) {
	if err := waftask.StartAsyncCompactStatsDB(); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithMessage("已启动后台空间压缩任务", c)
}

// GetLogStatusApi 获取日志库引擎、容量、保留天数配置、孤儿表及最近清理状态
// @Summary      获取日志库保留与清理状态
// @Tags         数据保留策略
// @Produce      json
// @Success      200  {object}  response.Response
// @Security     ApiKeyAuth
// @Router       /wafhost/dataretention/log_status [get]
func (w *WafDataRetentionApi) GetLogStatusApi(c *gin.Context) {
	st, err := waftask.GetLogDBStatus("")
	if err != nil {
		response.FailWithMessage("获取日志库状态失败:"+err.Error(), c)
		return
	}
	cp := localizeLogDBStatus(resolveRequestLang(c), *st)
	response.OkWithDetailed(&cp, "获取成功", c)
}

// RunLogCleanupApi 一键触发日志库过期清理（实时表按行删 + 归档分区按保留期回收）
// @Summary      一键触发日志过期清理
// @Tags         数据保留策略
// @Produce      json
// @Success      200  {object}  response.Response
// @Security     ApiKeyAuth
// @Router       /wafhost/dataretention/log_run_cleanup [post]
func (w *WafDataRetentionApi) RunLogCleanupApi(c *gin.Context) {
	if err := waftask.StartAsyncLogCleanup(); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithMessage("已启动日志过期清理任务", c)
}

// VacuumLogApi 压缩 SQLite 日志实时库并回收磁盘空间
// @Summary      压缩日志实时库并回收空间
// @Tags         数据保留策略
// @Produce      json
// @Success      200  {object}  response.Response
// @Security     ApiKeyAuth
// @Router       /wafhost/dataretention/log_vacuum [post]
func (w *WafDataRetentionApi) VacuumLogApi(c *gin.Context) {
	if err := waftask.StartAsyncCompactLogDB(); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithMessage("已启动日志库空间压缩任务", c)
}
