package wafbackup

import (
	"SamWaf/customtype"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/mod/semver"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

const (
	ImportModeReplace = "replace"
	ImportModeMerge   = "merge"

	ConflictSkip      = "skip"
	ConflictOverwrite = "overwrite"
)

// ImportOptions 控制预检与实际导入的行为。
type ImportOptions struct {
	Modules        []string // 为空时导入包内包含的全部模块
	Mode           string   // "replace" | "merge"
	ConflictPolicy string   // 仅 merge 生效："skip" | "overwrite"
	TenantID       string
	UserCode       string
	TargetVersion  string
}

// ModulePreview 预检阶段单个模块的对比结果。
type ModulePreview struct {
	Key            string   `json:"key"`
	Group          string   `json:"group"`
	Name           string   `json:"name"`
	Sensitive      bool     `json:"sensitive"`
	BackupCount    int      `json:"backup_count"`
	CurrentCount   int64    `json:"current_count"`
	ConflictCount  int      `json:"conflict_count"`
	OrphanCount    int      `json:"orphan_count"`
	SanitizeSkip   int      `json:"sanitize_skip"`
	IgnoredColumns []string `json:"ignored_columns,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
	HasHostDep     bool     `json:"has_host_dep"`
}

// PreviewResult 只读预检结果。
type PreviewResult struct {
	Manifest       Manifest        `json:"manifest"`
	TargetVersion  string          `json:"target_version"`
	VersionWarning string          `json:"version_warning,omitempty"`
	Modules        []ModulePreview `json:"modules"`
	Warnings       []string        `json:"warnings"`
	TotalOrphans   int             `json:"total_orphans"`
}

// ModuleApplyStats 单个模块实际写入统计。
type ModuleApplyStats struct {
	Key            string   `json:"key"`
	Name           string   `json:"name"`
	Mode           string   `json:"mode"`
	Inserted       int      `json:"inserted"`
	Updated        int      `json:"updated"`
	Skipped        int      `json:"skipped"`
	IgnoredColumns []string `json:"ignored_columns,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
}

// ApplyResult 单事务提交后的完整结果。
type ApplyResult struct {
	Mode            string             `json:"mode"`
	ConflictPolicy  string             `json:"conflict_policy"`
	ImportedModules []string           `json:"imported_modules"`
	ModuleStats     []ModuleApplyStats `json:"module_stats"`
	Warnings        []string           `json:"warnings"`
	TotalInserted   int                `json:"total_inserted"`
	TotalUpdated    int                `json:"total_updated"`
	TotalSkipped    int                `json:"total_skipped"`
}

// PreviewImport 执行只读预检（零写库）：检查版本、列交集、冲突、孤儿站点与安全风险。
func PreviewImport(db *gorm.DB, manifest *Manifest, payload *Payload, opts ImportOptions) (*PreviewResult, error) {
	if db == nil {
		return nil, errors.New("数据库实例未就绪")
	}
	if manifest == nil || payload == nil {
		return nil, errors.New("备份数据为空")
	}

	mods, err := resolveModulesFromArchive(manifest, payload, opts.Modules)
	if err != nil {
		return nil, err
	}
	if len(mods) == 0 {
		return nil, errors.New("备份包中未包含可导入的配置模块")
	}

	res := &PreviewResult{
		Manifest:      *manifest,
		TargetVersion: opts.TargetVersion,
		Modules:       make([]ModulePreview, 0, len(mods)),
		Warnings:      []string{},
	}
	if isNewerVersion(manifest.SamWafVersion, opts.TargetVersion) {
		res.VersionWarning = fmt.Sprintf(
			"备份来源版本（%s）高于当前设备版本（%s），通用行引擎将自动按本机表结构取列交集，高版本新增列会被安全忽略。",
			manifest.SamWafVersion, opts.TargetVersion,
		)
	}

	targetGlobalCode := queryGlobalHostCode(db, opts.TenantID, opts.UserCode)
	sourceGlobalCode := payload.Meta.GlobalHostCode

	// 预估导入后的可用 host_code 集合，用于识别孤儿站点外键。
	availableHostCodes := buildAvailableHostCodes(db, payload, mods, opts.Mode, opts.TenantID, opts.UserCode, targetGlobalCode)

	for _, m := range mods {
		mp := ModulePreview{
			Key:       m.Key,
			Group:     m.Group,
			Name:      m.Name,
			Sensitive: m.Sensitive,
		}
		ignoredSet := map[string]bool{}
		for _, ts := range m.Tables {
			if ts.HostCodeCol != "" {
				mp.HasHostDep = true
			}
			s, err := ParseModelSchema(db, ts.Model)
			if err != nil {
				return nil, fmt.Errorf("解析目标模型 %s 失败: %w", m.Key, err)
			}
			if !db.Migrator().HasTable(s.Table) {
				mp.Warnings = append(mp.Warnings, fmt.Sprintf("目标库缺少表 %s，将跳过该表", s.Table))
				continue
			}
			var curCnt int64
			q := applyTenantScope(db.Table(s.Table), s, opts.TenantID, opts.UserCode)
			if ts.ExportWhere != nil {
				q = ts.ExportWhere(q)
			}
			_ = q.Count(&curCnt).Error
			mp.CurrentCount += curCnt

			rawRows := payload.Tables[s.Table]
			mp.BackupCount += len(rawRows)

			for _, raw := range rawRows {
				typed, ignored, perr := PrepareImportRow(s, raw, opts.TenantID, opts.UserCode, ts.ExcludeCols)
				if perr != nil {
					mp.SanitizeSkip++
					mp.Warnings = append(mp.Warnings, perr.Error())
					continue
				}
				for _, col := range ignored {
					ignoredSet[s.Table+"."+col] = true
				}
				// 重映射全局网站 host_code 并检测孤儿
				if ts.HostCodeCol != "" {
					if orphan := remapAndCheckHostCode(typed, ts.HostCodeCol, sourceGlobalCode, targetGlobalCode, availableHostCodes); orphan {
						mp.OrphanCount++
						res.TotalOrphans++
						continue
					}
				}
				// 安全校验（与实际导入同源）
				san := sanitizeRowForImport(s.Table, typed)
				if len(san.Warnings) > 0 {
					mp.Warnings = append(mp.Warnings, san.Warnings...)
				}
				if san.Skip {
					mp.SanitizeSkip++
					continue
				}
				// 检测目标库冲突数
				if rowExistsByConflictKey(db, s, ts, typed, opts.TenantID, opts.UserCode) {
					mp.ConflictCount++
				}
			}
		}
		for col := range ignoredSet {
			mp.IgnoredColumns = append(mp.IgnoredColumns, col)
		}
		sort.Strings(mp.IgnoredColumns)
		if len(mp.IgnoredColumns) > 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("模块「%s」包含高版本新增列（%s），当前版本将自动安全忽略", m.Name, strings.Join(mp.IgnoredColumns, ", ")))
		}
		res.Warnings = append(res.Warnings, mp.Warnings...)
		res.Modules = append(res.Modules, mp)
	}
	return res, nil
}

// ApplyImport 在单个数据库事务内原子写入所选模块配置，完成跨机 tenant/user_code、全局网站 UUID 与 DEK 重加密。
func ApplyImport(db *gorm.DB, manifest *Manifest, payload *Payload, opts ImportOptions) (*ApplyResult, error) {
	if db == nil {
		return nil, errors.New("数据库实例未就绪")
	}
	if manifest == nil || payload == nil {
		return nil, errors.New("备份数据为空")
	}
	if opts.Mode != ImportModeReplace && opts.Mode != ImportModeMerge {
		return nil, fmt.Errorf("不支持的导入模式: %q（仅支持 replace 或 merge）", opts.Mode)
	}
	if opts.Mode == ImportModeMerge {
		if opts.ConflictPolicy == "" {
			opts.ConflictPolicy = ConflictSkip
		}
		if opts.ConflictPolicy != ConflictSkip && opts.ConflictPolicy != ConflictOverwrite {
			return nil, fmt.Errorf("不支持的冲突策略: %q（仅支持 skip 或 overwrite）", opts.ConflictPolicy)
		}
	}

	mods, err := resolveModulesFromArchive(manifest, payload, opts.Modules)
	if err != nil {
		return nil, err
	}
	if len(mods) == 0 {
		return nil, errors.New("请至少选择一个要导入的配置模块")
	}

	secIdx := secretRuleIndex()
	sourceGlobalCode := payload.Meta.GlobalHostCode
	res := &ApplyResult{
		Mode:            opts.Mode,
		ConflictPolicy:  opts.ConflictPolicy,
		ImportedModules: make([]string, 0, len(mods)),
		ModuleStats:     make([]ModuleApplyStats, 0, len(mods)),
		Warnings:        []string{},
	}

	err = db.Transaction(func(tx *gorm.DB) error {
		// 1. 确保目标机存在全局网站记录，获取目标机全局网站 UUID。
		targetGlobalCode, gerr := ensureTargetGlobalHost(tx, opts.TenantID, opts.UserCode)
		if gerr != nil {
			return fmt.Errorf("初始化目标机全局网站失败: %w", gerr)
		}

		// 2. 构建本次导入后的有效 host_code 集合。
		availableHostCodes := buildAvailableHostCodes(tx, payload, mods, opts.Mode, opts.TenantID, opts.UserCode, targetGlobalCode)

		// 3. 按依赖拓扑序逐模块导入。
		for _, m := range mods {
			res.ImportedModules = append(res.ImportedModules, m.Key)
			st := ModuleApplyStats{
				Key:  m.Key,
				Name: m.Name,
				Mode: opts.Mode,
			}
			ignoredSet := map[string]bool{}

			for _, ts := range m.Tables {
				s, serr := ParseModelSchema(tx, ts.Model)
				if serr != nil {
					return fmt.Errorf("解析目标模型 %s 失败: %w", m.Key, serr)
				}
				if !tx.Migrator().HasTable(s.Table) {
					st.Warnings = append(st.Warnings, fmt.Sprintf("目标库缺少表 %s，已跳过", s.Table))
					continue
				}

				tableLower := strings.ToLower(s.Table)
				// 覆盖模式：清空当前租户该表数据（hosts 保留全局网站行原地更新；ReplaceMerge 表按业务键覆盖不整表删）。
				if opts.Mode == ImportModeReplace && !ts.ReplaceMerge {
					delQ := applyTenantScope(tx.Table(s.Table), s, opts.TenantID, opts.UserCode)
					if tableLower == "hosts" {
						delQ = delQ.Where("global_host <> ?", 1)
					} else {
						delQ = delQ.Where("1 = 1")
					}
					if derr := delQ.Delete(nil).Error; derr != nil {
						return fmt.Errorf("覆盖清理表 %s 失败: %w", s.Table, derr)
					}
				}

				rawRows := payload.Tables[s.Table]
				tableSecRules := secIdx[tableLower]

				for _, raw := range rawRows {
					typed, ignored, perr := PrepareImportRow(s, raw, opts.TenantID, opts.UserCode, ts.ExcludeCols)
					if perr != nil {
						return fmt.Errorf("表 %s 行解析失败: %w", s.Table, perr)
					}
					for _, col := range ignored {
						ignoredSet[s.Table+"."+col] = true
					}

					// 全局网站行：不新增第二条 GLOBAL_HOST=1，原位更新目标全局网站配置。
					if tableLower == "hosts" && isGlobalHostRow(typed) {
						san := sanitizeRowForImport(s.Table, typed)
						st.Warnings = append(st.Warnings, san.Warnings...)
						if san.Skip {
							st.Skipped++
							continue
						}
						if opts.Mode == ImportModeMerge && opts.ConflictPolicy == ConflictSkip {
							st.Skipped++
							continue
						}
						if uerr := updateTargetGlobalHostInPlace(tx, s, typed, opts.TenantID, opts.UserCode); uerr != nil {
							return uerr
						}
						st.Updated++
						continue
					}

					// 站点外键重映射与孤儿跳过
					if ts.HostCodeCol != "" {
						if orphan := remapAndCheckHostCode(typed, ts.HostCodeCol, sourceGlobalCode, targetGlobalCode, availableHostCodes); orphan {
							st.Skipped++
							continue
						}
					}

					// 不可信输入安全校验
					san := sanitizeRowForImport(s.Table, typed)
					st.Warnings = append(st.Warnings, san.Warnings...)
					if san.Skip {
						st.Skipped++
						continue
					}

					// 目标机 DEK 重新加密敏感字段
					if eerr := encryptSecretRowForImport(s.Table, typed, tableSecRules); eerr != nil {
						return eerr
					}

					// 写入目标表
					if opts.Mode == ImportModeReplace && !ts.ReplaceMerge {
						if cerr := tx.Table(s.Table).Create(typed).Error; cerr != nil {
							return fmt.Errorf("写入表 %s 失败: %w", s.Table, cerr)
						}
						st.Inserted++
						continue
					}

					// 合并模式或 ReplaceMerge（如 system_configs / tasks）
					exists := rowExistsByConflictKey(tx, s, ts, typed, opts.TenantID, opts.UserCode)
					if !exists {
						if cerr := tx.Table(s.Table).Create(typed).Error; cerr != nil {
							return fmt.Errorf("写入表 %s 失败: %w", s.Table, cerr)
						}
						st.Inserted++
						continue
					}
					if opts.Mode == ImportModeMerge && opts.ConflictPolicy == ConflictSkip {
						st.Skipped++
						continue
					}
					if uerr := updateRowByConflictKey(tx, s, ts, typed, opts.TenantID, opts.UserCode); uerr != nil {
						return fmt.Errorf("更新表 %s 失败: %w", s.Table, uerr)
					}
					st.Updated++
				}
			}

			for col := range ignoredSet {
				st.IgnoredColumns = append(st.IgnoredColumns, col)
			}
			sort.Strings(st.IgnoredColumns)
			res.TotalInserted += st.Inserted
			res.TotalUpdated += st.Updated
			res.TotalSkipped += st.Skipped
			res.Warnings = append(res.Warnings, st.Warnings...)
			res.ModuleStats = append(res.ModuleStats, st)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func resolveModulesFromArchive(manifest *Manifest, payload *Payload, requested []string) ([]ModuleSpec, error) {
	// 先找出备份包内实际包含的模块集合
	inArchive := map[string]bool{}
	for k := range manifest.Modules {
		inArchive[k] = true
	}
	if len(inArchive) == 0 {
		// 兜底：按 payload.Tables 推断模块
		for _, m := range AllModules() {
			for _, ts := range m.Tables {
				if s, err := ParseModelSchema(nil, ts.Model); err == nil {
					if _, ok := payload.Tables[s.Table]; ok {
						inArchive[m.Key] = true
					}
				}
			}
		}
	}

	var keys []string
	if len(requested) == 0 {
		for k := range inArchive {
			keys = append(keys, k)
		}
	} else {
		for _, k := range requested {
			if inArchive[k] {
				keys = append(keys, k)
			}
		}
	}
	return ResolveModules(keys)
}

func ensureTargetGlobalHost(tx *gorm.DB, tenantID, userCode string) (string, error) {
	if code := queryGlobalHostCode(tx, tenantID, userCode); code != "" {
		return code, nil
	}
	now := customtype.JsonTime(time.Now())
	code := uuid.New().String()
	gh := &model.Hosts{
		BaseOrm: baseorm.BaseOrm{
			Id:          uuid.New().String(),
			USER_CODE:   userCode,
			Tenant_ID:   tenantID,
			CREATE_TIME: now,
			UPDATE_TIME: now,
		},
		Code:        code,
		Host:        "全局网站",
		GLOBAL_HOST: 1,
	}
	if err := tx.Create(gh).Error; err != nil {
		return "", err
	}
	return code, nil
}

func buildAvailableHostCodes(
	db *gorm.DB,
	payload *Payload,
	mods []ModuleSpec,
	mode, tenantID, userCode, targetGlobalCode string,
) map[string]bool {
	codes := map[string]bool{}
	if targetGlobalCode != "" {
		codes[targetGlobalCode] = true
	}
	importingHosts := false
	for _, m := range mods {
		if m.Key == "hosts" {
			importingHosts = true
			break
		}
	}
	// 非覆盖 hosts 时，目标机已有站点全部保留可用。
	if !(importingHosts && mode == ImportModeReplace) && db.Migrator().HasTable("hosts") {
		var existing []string
		q := db.Table("hosts").Select("code")
		if tenantID != "" {
			q = q.Where("tenant_id = ?", tenantID)
		}
		if userCode != "" {
			q = q.Where("user_code = ?", userCode)
		}
		if err := q.Pluck("code", &existing).Error; err == nil {
			for _, c := range existing {
				if c != "" {
					codes[c] = true
				}
			}
		}
	}
	if importingHosts {
		for _, row := range payload.Tables["hosts"] {
			if c, ok := getStringCI(row, "code"); ok && c != "" {
				codes[c] = true
			}
		}
	}
	return codes
}

func remapAndCheckHostCode(
	row map[string]any,
	hostCodeCol, sourceGlobalCode, targetGlobalCode string,
	availableHostCodes map[string]bool,
) (isOrphan bool) {
	actualKey, val, ok := getStringWithKeyCI(row, strings.ToLower(hostCodeCol))
	if !ok || strings.TrimSpace(val) == "" {
		return false
	}
	if sourceGlobalCode != "" && val == sourceGlobalCode && targetGlobalCode != "" {
		row[actualKey] = targetGlobalCode
		return false
	}
	if targetGlobalCode != "" && val == targetGlobalCode {
		return false
	}
	if len(availableHostCodes) > 0 && !availableHostCodes[val] {
		return true
	}
	return false
}

func isGlobalHostRow(row map[string]any) bool {
	v, ok := getIntCI(row, "global_host")
	return ok && v == 1
}

func updateTargetGlobalHostInPlace(tx *gorm.DB, s *schema.Schema, typed map[string]any, tenantID, userCode string) error {
	updateMap := make(map[string]any, len(typed))
	for k, v := range typed {
		kl := strings.ToLower(k)
		// 保留目标机全局网站的主键、唯一码、租户标识与全局标志不变。
		if kl == "id" || kl == "code" || kl == "global_host" || kl == "tenant_id" || kl == "user_code" {
			continue
		}
		updateMap[k] = v
	}
	if len(updateMap) == 0 {
		return nil
	}
	q := applyTenantScope(tx.Table(s.Table), s, tenantID, userCode).Where("global_host = ?", 1)
	return q.Updates(updateMap).Error
}

func rowExistsByConflictKey(db *gorm.DB, s *schema.Schema, ts TableSpec, typed map[string]any, tenantID, userCode string) bool {
	if strings.EqualFold(s.Table, "hosts") && isGlobalHostRow(typed) {
		return queryGlobalHostCode(db, tenantID, userCode) != ""
	}
	keys := ts.ConflictKeys
	if len(keys) == 0 {
		keys = []string{"id"}
	}
	q := applyTenantScope(db.Table(s.Table), s, tenantID, userCode)
	for _, k := range keys {
		colName, ok := schemaHasColumn(s, strings.ToLower(k))
		if !ok {
			return false
		}
		val, exists := typed[colName]
		if !exists {
			return false
		}
		q = q.Where(colName+" = ?", val)
	}
	var cnt int64
	if err := q.Count(&cnt).Error; err != nil {
		return false
	}
	return cnt > 0
}

func updateRowByConflictKey(tx *gorm.DB, s *schema.Schema, ts TableSpec, typed map[string]any, tenantID, userCode string) error {
	keys := ts.ConflictKeys
	if len(keys) == 0 {
		keys = []string{"id"}
	}
	keySet := make(map[string]bool, len(keys))
	q := applyTenantScope(tx.Table(s.Table), s, tenantID, userCode)
	for _, k := range keys {
		kl := strings.ToLower(k)
		keySet[kl] = true
		colName, ok := schemaHasColumn(s, kl)
		if !ok {
			return fmt.Errorf("表 %s 缺少冲突键列 %s", s.Table, k)
		}
		q = q.Where(colName+" = ?", typed[colName])
	}
	updateMap := make(map[string]any, len(typed))
	for k, v := range typed {
		kl := strings.ToLower(k)
		if kl == "id" || kl == "tenant_id" || kl == "user_code" || keySet[kl] {
			continue
		}
		updateMap[k] = v
	}
	if len(updateMap) == 0 {
		return nil
	}
	return q.Updates(updateMap).Error
}

func isNewerVersion(srcVer, dstVer string) bool {
	s := normalizeSemver(srcVer)
	d := normalizeSemver(dstVer)
	if s == "" || d == "" {
		return false
	}
	return semver.Compare(s, d) > 0
}

func normalizeSemver(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	if !semver.IsValid(v) {
		return ""
	}
	return v
}
