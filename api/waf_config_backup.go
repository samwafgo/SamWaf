package api

import (
	"SamWaf/globalobj"
	"SamWaf/model"
	"SamWaf/model/common/response"
	"SamWaf/service/waf_service"
	"SamWaf/utils"
	"SamWaf/wafbackup"
	"SamWaf/wafhostguard"
	"SamWaf/waftask"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

type WafConfigBackupApi struct{}

type configBackupExportReq struct {
	Modules        []string `json:"modules"`
	IncludeSecrets bool     `json:"include_secrets"`
	Passphrase     string   `json:"passphrase"`
	Note           string   `json:"note"`
}

type configBackupRePreviewReq struct {
	PreviewToken   string   `json:"preview_token"`
	Modules        []string `json:"modules"`
	Mode           string   `json:"mode"`
	ConflictPolicy string   `json:"conflict_policy"`
}

type configBackupApplyReq struct {
	PreviewToken   string   `json:"preview_token"`
	Modules        []string `json:"modules"`
	Mode           string   `json:"mode"`
	ConflictPolicy string   `json:"conflict_policy"`
	Confirm        bool     `json:"confirm"`
}

type configBackupRollbackReq struct {
	FileName string `json:"file_name"`
	Confirm  bool   `json:"confirm"`
}

type configBackupDeleteSnapReq struct {
	FileName string `json:"file_name"`
}

// GetSummaryApi 获取可备份模块汇总、实时计数、不迁移清单及本机回滚快照列表。
func (w *WafConfigBackupApi) GetSummaryApi(c *gin.Context) {
	res, err := wafConfigBackupService.GetSummary()
	if err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithDetailed(res, "获取成功", c)
}

// ExportApi 一键导出加密的 .samwafconfig 配置文件。
func (w *WafConfigBackupApi) ExportApi(c *gin.Context) {
	var req configBackupExportReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}

	res, err := wafConfigBackupService.Export(wafbackup.ExportRequest{
		Modules:        req.Modules,
		IncludeSecrets: req.IncludeSecrets,
		Passphrase:     req.Passphrase,
		Note:           req.Note,
	})

	fileName := "samwaf_backup_" + time.Now().Format("20060102_150405") + ".samwafconfig"
	writeBackupAudit(c, model.AuditEventConfigBackupExport, err == nil, func() string {
		if err != nil {
			return "导出配置备份失败: " + err.Error()
		}
		return fmt.Sprintf("导出配置备份 %s（%d 个模块 / %d 条记录，含密钥=%v）", fileName, len(res.Manifest.Modules), res.TotalRows, res.Manifest.ContainsSecrets)
	}(), map[string]any{
		"modules": req.Modules,
		"file":    fileName,
	})

	if err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	c.Header("Content-Disposition", "attachment; filename="+fileName)
	c.Data(200, "application/octet-stream", res.ArchiveBytes)
}

// InspectApi 只读识别上传的 .samwafconfig 包头信息（不需要口令）。
func (w *WafConfigBackupApi) InspectApi(c *gin.Context) {
	raw, err := readUploadedBackupFile(c)
	if err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	manifest, err := wafConfigBackupService.Inspect(raw)
	if err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithDetailed(manifest, "解析成功", c)
}

// PreviewApi 上传并解锁 .samwafconfig 执行只读预检，或复用 preview_token 重算模式/模块差异。
func (w *WafConfigBackupApi) PreviewApi(c *gin.Context) {
	account := c.GetString("loginAccount")
	ct := strings.ToLower(c.GetHeader("Content-Type"))

	if strings.Contains(ct, "multipart/form-data") {
		raw, err := readUploadedBackupFile(c)
		if err != nil {
			response.FailWithMessage(err.Error(), c)
			return
		}
		passphrase := c.PostForm("passphrase")
		res, err := wafConfigBackupService.PreviewUpload(raw, passphrase, account)
		if err != nil {
			writeBackupAudit(c, model.AuditEventConfigBackupImport, false, "配置备份预检失败: "+err.Error(), nil)
			response.FailWithMessage(err.Error(), c)
			return
		}
		response.OkWithDetailed(res, "预检完成", c)
		return
	}

	var req configBackupRePreviewReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	res, err := wafConfigBackupService.RePreview(req.PreviewToken, account, req.Modules, req.Mode, req.ConflictPolicy)
	if err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithDetailed(res, "预检完成", c)
}

// ApplyApi 确认并执行配置导入（自动快照 + 单事务写入 + 全子系统零空档热重载）。
func (w *WafConfigBackupApi) ApplyApi(c *gin.Context) {
	var req configBackupApplyReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	if !req.Confirm {
		response.FailWithMessage("请勾选并确认执行导入操作", c)
		return
	}
	account := c.GetString("loginAccount")
	res, err := wafConfigBackupService.Apply(
		req.PreviewToken,
		account,
		req.Modules,
		req.Mode,
		req.ConflictPolicy,
		reloadAfterConfigImport,
	)

	writeBackupAudit(c, model.AuditEventConfigBackupImport, err == nil, func() string {
		if err != nil {
			return "导入配置备份失败: " + err.Error()
		}
		return fmt.Sprintf("导入配置成功（模式=%s，%d 模块，新增=%d 更新=%d 跳过=%d，回滚快照=%s）",
			res.Apply.Mode, len(res.Apply.ImportedModules), res.Apply.TotalInserted, res.Apply.TotalUpdated, res.Apply.TotalSkipped, res.SnapshotFile)
	}(), map[string]any{
		"mode":    req.Mode,
		"modules": req.Modules,
	})

	if err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithDetailed(res, "导入成功并已热重载生效", c)
}

// RollbackApi 从本机导入前自动快照一键恢复配置。
func (w *WafConfigBackupApi) RollbackApi(c *gin.Context) {
	var req configBackupRollbackReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	if !req.Confirm {
		response.FailWithMessage("请确认执行快照回滚", c)
		return
	}
	account := c.GetString("loginAccount")
	res, err := wafConfigBackupService.Rollback(req.FileName, account, reloadAfterConfigImport)

	writeBackupAudit(c, model.AuditEventConfigBackupRollback, err == nil, func() string {
		if err != nil {
			return "回滚配置快照失败: " + err.Error()
		}
		return fmt.Sprintf("从快照 %s 回滚成功（新增=%d 更新=%d 跳过=%d）",
			req.FileName, res.Apply.TotalInserted, res.Apply.TotalUpdated, res.Apply.TotalSkipped)
	}(), map[string]any{
		"file_name": req.FileName,
	})

	if err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithDetailed(res, "已成功回滚至指定快照并热重载生效", c)
}

// DeleteSnapshotApi 删除指定的本机自动快照。
func (w *WafConfigBackupApi) DeleteSnapshotApi(c *gin.Context) {
	var req configBackupDeleteSnapReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	if err := wafConfigBackupService.DeleteSnapshot(req.FileName); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	writeBackupAudit(c, model.AuditEventConfigBackupRollback, true, "删除本机配置快照 "+req.FileName, map[string]any{
		"file_name": req.FileName,
	})
	response.OkWithMessage("快照已删除", c)
}

func readUploadedBackupFile(c *gin.Context) ([]byte, error) {
	fh, err := c.FormFile("file")
	if err != nil {
		return nil, fmt.Errorf("请上传 .samwafconfig 文件")
	}
	if fh.Size > wafbackup.MaxUploadBytes {
		return nil, fmt.Errorf("文件体积超过 %d MB 上限", wafbackup.MaxUploadBytes>>20)
	}
	f, err := fh.Open()
	if err != nil {
		return nil, fmt.Errorf("读取上传文件失败: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, wafbackup.MaxUploadBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取上传文件失败: %w", err)
	}
	if int64(len(data)) > wafbackup.MaxUploadBytes {
		return nil, fmt.Errorf("文件体积超过 %d MB 上限", wafbackup.MaxUploadBytes>>20)
	}
	return data, nil
}

// reloadAfterConfigImport 在配置事务提交后触发各子系统零空档热重载。
func reloadAfterConfigImport(importedModules []string) []waf_service.ReloadItemResult {
	modSet := make(map[string]bool, len(importedModules))
	for _, k := range importedModules {
		modSet[k] = true
	}
	results := make([]waf_service.ReloadItemResult, 0, 6)

	// 1. 系统参数与全局开关
	if modSet["system_configs"] {
		waftask.TaskLoadSetting(true)
		results = append(results, waf_service.ReloadItemResult{
			Key: "system_configs", Name: "系统参数与全局开关（TaskLoadSetting）", Status: "ok", Detail: "已热生效",
		})
	}

	// 2. WAF 引擎零空档重载（站点/规则/CC/黑白名单/拦截页/缓存/负载均衡/路径路由/SSL/密码访问）
	if globalobj.GWAF_RUNTIME_OBJ_WAF_ENGINE != nil {
		globalobj.GWAF_RUNTIME_OBJ_WAF_ENGINE.ReloadAllHostZeroGap()
		results = append(results, waf_service.ReloadItemResult{
			Key: "waf_engine", Name: "WAF 站点与防护规则（ReloadAllHostZeroGap）", Status: "ok", Detail: "零空档重载完成",
		})
	} else {
		results = append(results, waf_service.ReloadItemResult{
			Key: "waf_engine", Name: "WAF 引擎", Status: "skipped", Detail: "引擎未运行",
		})
	}

	// 3. 隧道引擎重载
	if modSet["tunnels"] {
		if globalobj.GWAF_RUNTIME_OBJ_TUNNEL_ENGINE != nil {
			globalobj.GWAF_RUNTIME_OBJ_TUNNEL_ENGINE.ReloadActiveTunnel()
			results = append(results, waf_service.ReloadItemResult{
				Key: "tunnels", Name: "隧道引擎（Tunnel + DDNS）", Status: "ok", Detail: "已重载活动隧道",
			})
		} else {
			results = append(results, waf_service.ReloadItemResult{
				Key: "tunnels", Name: "隧道引擎", Status: "skipped", Detail: "隧道引擎未运行",
			})
		}
	}

	// 4. 统一访问认证策略发布
	if modSet["access_auth"] {
		wafAccessConfigService.PublishConfig()
		results = append(results, waf_service.ReloadItemResult{
			Key: "access_auth", Name: "统一访问认证（AccessConfig）", Status: "ok", Detail: "已发布最新快照",
		})
	}

	// 5. 远程防爆破白名单/阶梯刷新
	if modSet["host_guard_ladders"] {
		wafhostguard.InvalidateWhitelist()
		results = append(results, waf_service.ReloadItemResult{
			Key: "host_guard", Name: "远程防爆破策略", Status: "ok", Detail: "已刷新内存缓存",
		})
	}

	// 6. 威胁情报排除集与内存索引
	if modSet["threat_ip"] {
		wafThreatIPExcludeService.Invalidate()
		wafThreatIPExcludeService.NotifySourceChanged()
		results = append(results, waf_service.ReloadItemResult{
			Key: "threat_ip", Name: "威胁情报订阅与排除集", Status: "ok", Detail: "已刷新索引（快照将由同步任务拉取）",
		})
	}

	return results
}

func writeBackupAudit(c *gin.Context, event string, ok bool, message string, _ map[string]any) {
	account := c.GetString("loginAccount")
	role := c.GetString("userRole")
	res := model.AccessAuditFail
	if ok {
		res = model.AccessAuditOK
	}
	wafAccessAuditService.Write(waf_service.AuditEntry{
		Event:       event,
		AccountName: account,
		ClientIP:    utils.GetManageClientIP(c),
		Result:      res,
		Message:     "[" + role + "] " + message,
	})
}
