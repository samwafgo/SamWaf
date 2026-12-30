package api

import (
	"SamWaf/common/i18n"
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
	"regexp"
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
	if lang := utils.ResolveRequestLang(c); lang != utils.LangZH {
		res = localizeConfigBackupSummary(lang, res)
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
		if lang := utils.ResolveRequestLang(c); lang != utils.LangZH {
			res = localizeConfigBackupPreview(lang, res)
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
	if lang := utils.ResolveRequestLang(c); lang != utils.LangZH {
		res = localizeConfigBackupPreview(lang, res)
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
	if lang := utils.ResolveRequestLang(c); lang != utils.LangZH {
		res = localizeConfigBackupApply(lang, res)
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
	if lang := utils.ResolveRequestLang(c); lang != utils.LangZH {
		res = localizeConfigBackupApply(lang, res)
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

type backupReloadText struct {
	En string
	Ru string
}

var backupReloadNameTexts = map[string]backupReloadText{
	"系统参数与全局开关（TaskLoadSetting）":        {"System parameters and global switches (TaskLoadSetting)", "Системные параметры и глобальные переключатели (TaskLoadSetting)"},
	"WAF 站点与防护规则（ReloadAllHostZeroGap）": {"WAF sites and protection rules (ReloadAllHostZeroGap)", "Сайты WAF и правила защиты (ReloadAllHostZeroGap)"},
	"WAF 引擎":               {"WAF engine", "Движок WAF"},
	"隧道引擎（Tunnel + DDNS）":  {"Tunnel engine (Tunnel + DDNS)", "Движок туннелей (Tunnel + DDNS)"},
	"隧道引擎":                 {"Tunnel engine", "Движок туннелей"},
	"统一访问认证（AccessConfig）": {"Unified access authentication (AccessConfig)", "Единая аутентификация доступа (AccessConfig)"},
	"远程防爆破策略":              {"Remote brute-force protection policy", "Политика удалённой защиты от перебора"},
	"威胁情报订阅与排除集":           {"Threat intelligence subscriptions and exclusions", "Подписки на данные об угрозах и исключения"},
}

var backupReloadDetailTexts = map[string]backupReloadText{
	"已热生效":    {"Applied via hot reload", "Применено горячей перезагрузкой"},
	"零空档重载完成": {"Zero-downtime reload completed", "Перезагрузка без простоя завершена"},
	"引擎未运行":   {"Engine is not running", "Движок не запущен"},
	"已重载活动隧道": {"Active tunnels reloaded", "Активные туннели перезагружены"},
	"隧道引擎未运行": {"Tunnel engine is not running", "Движок туннелей не запущен"},
	"已发布最新快照": {"Latest snapshot published", "Опубликован последний снимок"},
	"已刷新内存缓存": {"In-memory cache refreshed", "Кэш в памяти обновлён"},
	"已刷新索引（快照将由同步任务拉取）": {"Index refreshed (snapshot will be pulled by the sync task)", "Индекс обновлён (снимок будет получен задачей синхронизации)"},
}

func localizeReloadText(lang, raw string, dict map[string]backupReloadText) string {
	if tr, ok := dict[raw]; ok {
		if lang == "ru_RU" && tr.Ru != "" {
			return tr.Ru
		}
		if tr.En != "" {
			return tr.En
		}
	}
	return raw
}

type backupWarningRule struct {
	pattern *regexp.Regexp
	en      string
	ru      string
}

var backupWarningRules = []backupWarningRule{
	{
		regexp.MustCompile(`^备份来源版本（(.*?)）高于当前设备版本（(.*?)），通用行引擎将自动按本机表结构取列交集，高版本新增列会被安全忽略。$`),
		`Backup source version (%s) is newer than the current device version (%s); the generic row engine will automatically compute the column intersection against the local schema and safely ignore new columns from the newer version.`,
		`Версия источника резервной копии (%s) выше версии текущего устройства (%s); универсальный построчный движок автоматически вычислит пересечение столбцов с локальной схемой и безопасно проигнорирует новые столбцы более новой версии.`,
	},
	{
		regexp.MustCompile(`^自定义规则「(.*?)」GRL 语法/安全校验未通过，已跳过: (.*)$`),
		`Custom rule "%s" failed GRL syntax/security validation and was skipped: %s`,
		`Пользовательское правило «%s» не прошло проверку синтаксиса/безопасности GRL и было пропущено: %s`,
	},
	{
		regexp.MustCompile(`^网站 (.*?) 的静态目录 (".*") 不在本机允许目录内，导入时已自动关闭静态伺服开关（请核对 conf/config\.yml 后手工开启）$`),
		`Site %s static directory %s is not in the local allowed directories; static serving was automatically disabled during import (check conf/config.yml and enable it manually)`,
		`У сайта %s статический каталог %s не входит в разрешённые локальные каталоги; при импорте статическая раздача была автоматически отключена (проверьте conf/config.yml и включите вручную)`,
	},
	{
		regexp.MustCompile(`^网站 (.*?) 引用了本机证书路径，导入后请核对目标机证书文件或改用证书夹绑定$`),
		`Site %s references a local certificate path; after import verify the certificate files on the target machine or switch to certificate bundle binding`,
		`Сайт %s ссылается на локальный путь сертификата; после импорта проверьте файлы сертификатов на целевой машине или переключитесь на привязку к хранилищу сертификатов`,
	},
	{
		regexp.MustCompile(`^路径路由「(.*?)」静态目录 (".*") 不在本机允许目录内，已跳过导入$`),
		`Path route "%s": static directory %s is not in the local allowed directories; import skipped`,
		`Маршрут пути «%s»: статический каталог %s не входит в разрешённые локальные каталоги; импорт пропущен`,
	},
	{
		regexp.MustCompile(`^SSL 证书（(.*?)）包含旧机落盘导出路径，导入时已自动清空；如需落盘请在目标机证书夹重新配置$`),
		`SSL certificate (%s) contains export paths saved on the old machine; they were cleared during import. If export is needed, reconfigure the paths in the certificate bundle on the target machine`,
		`SSL-сертификат (%s) содержит пути экспорта, сохранённые на старой машине; при импорте они были очищены. Если экспорт нужен, заново настройте пути в хранилище сертификатов на целевой машине`,
	},
	{
		regexp.MustCompile(`^通知渠道「(.*?)」的 Webhook 地址未通过本机外联守卫，已跳过: (.*)$`),
		`Notification channel "%s" Webhook URL failed the local outbound guard and was skipped: %s`,
		`Webhook-адрес канала уведомлений «%s» не прошёл локальную проверку исходящих запросов и был пропущен: %s`,
	},
	{
		regexp.MustCompile(`^威胁情报渠道「(.*?)」拉取地址未通过本机外联守卫，已跳过: (.*)$`),
		`Threat intelligence channel "%s" fetch URL failed the local outbound guard and was skipped: %s`,
		`Адрес загрузки канала данных об угрозах «%s» не прошёл локальную проверку исходящих запросов и был пропущен: %s`,
	},
	{
		regexp.MustCompile(`^批量任务「(.*?)」远端地址未通过本机外联守卫，已跳过: (.*)$`),
		`Batch task "%s" remote URL failed the local outbound guard and was skipped: %s`,
		`Удалённый адрес пакетной задачи «%s» не прошёл локальную проверку исходящих запросов и был пропущен: %s`,
	},
	{
		regexp.MustCompile(`^批量任务「(.*?)」本地路径 (".*") 为非本机格式绝对路径，已跳过$`),
		`Batch task "%s" local path %s is an absolute path in a foreign OS format and was skipped`,
		`У пакетной задачи «%s» локальный путь %s имеет абсолютный формат другой ОС; запись пропущена`,
	},
	{
		regexp.MustCompile(`^批量任务「(.*?)」本地路径未通过允许目录校验，已跳过: (.*)$`),
		`Batch task "%s" local path failed allowed-directory validation and was skipped: %s`,
		`Локальный путь пакетной задачи «%s» не прошёл проверку разрешённых каталогов и был пропущен: %s`,
	},
	{
		regexp.MustCompile(`^系统参数「(.*?)」校验未通过，已跳过: (.*)$`),
		`System parameter "%s" failed validation and was skipped: %s`,
		`Системный параметр «%s» не прошёл проверку и был пропущен: %s`,
	},
	{
		regexp.MustCompile(`^系统防火墙封禁条目 (".*") 格式非法，已跳过: (.*)$`),
		`System firewall block entry %s has an invalid format and was skipped: %s`,
		`Запись блокировки системного брандмауэра %s имеет неверный формат и была пропущена: %s`,
	},
	{
		regexp.MustCompile(`^系统防火墙封禁条目 (".*") 覆盖全网段，已拒绝导入$`),
		`System firewall block entry %s covers all addresses; import rejected`,
		`Запись блокировки системного брандмауэра %s охватывает весь диапазон адресов; импорт отклонён`,
	},
	{
		regexp.MustCompile(`^隧道「(.*?)」启用了本地 SSL 证书路径，导入后请核对目标机路径是否有效$`),
		`Tunnel "%s" enables a local SSL certificate path; after import verify the path is valid on the target machine`,
		`Туннель «%s» использует локальный путь SSL-сертификата; после импорта проверьте действительность пути на целевой машине`,
	},
	{
		regexp.MustCompile(`^目标库缺少表 ([^\s]+)，将跳过该表$`),
		`Target database is missing table %s; the table will be skipped`,
		`В целевой базе отсутствует таблица %s; таблица будет пропущена`,
	},
	{
		regexp.MustCompile(`^模块「(.*?)」包含高版本新增列（(.*?)），当前版本将自动安全忽略$`),
		`Module "%s" contains columns added by a newer version (%s); the current version will safely ignore them`,
		`Модуль «%s» содержит столбцы, добавленные более новой версией (%s); текущая версия безопасно их проигнорирует`,
	},
	{
		regexp.MustCompile(`^目标库缺少表 ([^\s]+)，已跳过$`),
		`Target database is missing table %s; skipped`,
		`В целевой базе отсутствует таблица %s; пропущено`,
	},
	{
		regexp.MustCompile(`^表 ([^\s]+) 列 ([^\s]+) 类型转换失败: (.*)$`),
		`Table %s column %s type conversion failed: %s`,
		`Ошибка преобразования типа в таблице %s, столбец %s: %s`,
	},
}

func localizeBackupWarning(lang, raw string) string {
	if raw == "" || lang == utils.LangZH {
		return raw
	}
	for _, rule := range backupWarningRules {
		m := rule.pattern.FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		tmpl := rule.en
		if lang == utils.LangRU {
			tmpl = rule.ru
		}
		args := make([]interface{}, 0, len(m)-1)
		for _, group := range m[1:] {
			args = append(args, group)
		}
		return fmt.Sprintf(tmpl, args...)
	}
	return raw
}

func localizeBackupWarnings(lang string, in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := make([]string, len(in))
	for i, w := range in {
		out[i] = localizeBackupWarning(lang, w)
	}
	return out
}

func localizeConfigBackupSummary(lang string, res *waf_service.ConfigBackupSummaryResp) *waf_service.ConfigBackupSummaryResp {
	if res == nil {
		return nil
	}
	out := *res
	if res.InstanceSummary != nil {
		sum := *res.InstanceSummary
		if len(sum.Groups) > 0 {
			groups := make([]wafbackup.GroupMeta, len(sum.Groups))
			copy(groups, sum.Groups)
			for i := range groups {
				groups[i].Title = i18n.BackupGroupTitle(lang, groups[i].ID, groups[i].Title)
			}
			sum.Groups = groups
		}
		if len(sum.Modules) > 0 {
			mods := make([]wafbackup.ModuleSummary, len(sum.Modules))
			copy(mods, sum.Modules)
			for i := range mods {
				mods[i].Name = i18n.BackupModuleName(lang, mods[i].Key, mods[i].Name)
			}
			sum.Modules = mods
		}
		if len(sum.ExcludedCategories) > 0 {
			cats := make([]wafbackup.ExcludedCategory, len(sum.ExcludedCategories))
			copy(cats, sum.ExcludedCategories)
			for i := range cats {
				origTitle := sum.ExcludedCategories[i].Title
				cats[i].Title = i18n.BackupExcludedField(lang, origTitle, cats[i].Title)
				cats[i].Summary = i18n.BackupExcludedField(lang, origTitle, cats[i].Summary)
				cats[i].Reason = i18n.BackupExcludedField(lang, origTitle, cats[i].Reason)
			}
			sum.ExcludedCategories = cats
		}
		out.InstanceSummary = &sum
	}
	return &out
}

func localizeConfigBackupPreview(lang string, res *waf_service.ConfigBackupPreviewResp) *waf_service.ConfigBackupPreviewResp {
	if res == nil || res.Preview == nil || lang == utils.LangZH {
		return res
	}
	out := *res
	prev := *res.Preview
	prev.VersionWarning = localizeBackupWarning(lang, prev.VersionWarning)
	prev.Warnings = localizeBackupWarnings(lang, prev.Warnings)
	if len(prev.Modules) > 0 {
		mods := make([]wafbackup.ModulePreview, len(prev.Modules))
		copy(mods, prev.Modules)
		for i := range mods {
			mods[i].Name = i18n.BackupModuleName(lang, mods[i].Key, mods[i].Name)
			mods[i].Warnings = localizeBackupWarnings(lang, mods[i].Warnings)
		}
		prev.Modules = mods
	}
	out.Preview = &prev
	return &out
}

func localizeConfigBackupApply(lang string, res *waf_service.ConfigBackupApplyResp) *waf_service.ConfigBackupApplyResp {
	if res == nil || lang == utils.LangZH {
		return res
	}
	out := *res
	if res.Apply != nil {
		ap := *res.Apply
		ap.Warnings = localizeBackupWarnings(lang, ap.Warnings)
		if len(ap.ModuleStats) > 0 {
			stats := make([]wafbackup.ModuleApplyStats, len(ap.ModuleStats))
			copy(stats, ap.ModuleStats)
			for i := range stats {
				stats[i].Name = i18n.BackupModuleName(lang, stats[i].Key, stats[i].Name)
				stats[i].Warnings = localizeBackupWarnings(lang, stats[i].Warnings)
			}
			ap.ModuleStats = stats
		}
		out.Apply = &ap
	}
	if len(res.ReloadResults) > 0 {
		rr := make([]waf_service.ReloadItemResult, len(res.ReloadResults))
		copy(rr, res.ReloadResults)
		for i := range rr {
			rr[i].Name = localizeReloadText(lang, rr[i].Name, backupReloadNameTexts)
			rr[i].Detail = localizeReloadText(lang, rr[i].Detail, backupReloadDetailTexts)
		}
		out.ReloadResults = rr
	}
	return &out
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
