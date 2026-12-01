package wafbackup

import (
	"SamWaf/model"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
)

// ModuleSummary 描述单个模块在当前实例的实时条数与元信息。
type ModuleSummary struct {
	Key       string   `json:"key"`
	Group     string   `json:"group"`
	Name      string   `json:"name"`
	Sensitive bool     `json:"sensitive"`
	Presets   []string `json:"presets"`
	Count     int64    `json:"count"`
}

// InstanceSummary 供导出页面首屏渲染：分组、模块实时条数、明确不迁移的数据分类。
type InstanceSummary struct {
	SamWafVersion      string             `json:"samwaf_version"`
	Groups             []GroupMeta        `json:"groups"`
	Modules            []ModuleSummary    `json:"modules"`
	ExcludedCategories []ExcludedCategory `json:"excluded_categories"`
}

// ExportRequest 导出参数。
type ExportRequest struct {
	Modules        []string `json:"modules"`
	IncludeSecrets bool     `json:"include_secrets"`
	Passphrase     string   `json:"passphrase"`
	Note           string   `json:"note"`
	SamWafVersion  string   `json:"-"`
	TenantID       string   `json:"-"`
	UserCode       string   `json:"-"`
}

// ExportResult 返回打包后的字节流与摘要（供审计记录）。
type ExportResult struct {
	ArchiveBytes []byte
	Manifest     Manifest
	TotalRows    int
}

// BuildSummary 统计当前实例各可备份模块的实时记录条数。
func BuildSummary(db *gorm.DB, tenantID, userCode, samwafVersion string) (*InstanceSummary, error) {
	if db == nil {
		return nil, errors.New("数据库实例未就绪")
	}
	mods := AllModules()
	out := &InstanceSummary{
		SamWafVersion:      samwafVersion,
		Groups:             ModuleGroups(),
		Modules:            make([]ModuleSummary, 0, len(mods)),
		ExcludedCategories: ExcludedCoreCategories(),
	}
	for _, m := range mods {
		var total int64
		for _, ts := range m.Tables {
			s, err := ParseModelSchema(db, ts.Model)
			if err != nil {
				continue
			}
			if !db.Migrator().HasTable(s.Table) {
				continue
			}
			var cnt int64
			q := db.Table(s.Table)
			q = applyTenantScope(q, s, tenantID, userCode)
			if ts.ExportWhere != nil {
				q = ts.ExportWhere(q)
			}
			if err := q.Count(&cnt).Error; err == nil {
				total += cnt
			}
		}
		out.Modules = append(out.Modules, ModuleSummary{
			Key:       m.Key,
			Group:     m.Group,
			Name:      m.Name,
			Sensitive: m.Sensitive,
			Presets:   m.Presets,
			Count:     total,
		})
	}
	return out, nil
}

// ExportArchive 按所选模块导出加密的 .samwafconfig 配置包。
func ExportArchive(db *gorm.DB, req ExportRequest) (*ExportResult, error) {
	if db == nil {
		return nil, errors.New("数据库实例未就绪")
	}
	if err := ValidatePassphrase(req.Passphrase); err != nil {
		return nil, err
	}
	mods, err := ResolveModules(req.Modules)
	if err != nil {
		return nil, err
	}
	if len(mods) == 0 {
		return nil, errors.New("请至少选择一个配置模块")
	}

	manifest, payload, totalRows, err := collectExportData(db, mods, req.TenantID, req.UserCode, req.SamWafVersion, req.Note, req.IncludeSecrets)
	if err != nil {
		return nil, err
	}
	archiveBytes, err := EncodeArchive(manifest, payload, req.Passphrase)
	if err != nil {
		return nil, err
	}
	return &ExportResult{
		ArchiveBytes: archiveBytes,
		Manifest:     manifest,
		TotalRows:    totalRows,
	}, nil
}

// ExportAllAsLocalSnapshot 把当前实例的全部配置模块导出为本机 DEK 加密快照（供导入前自动留档）。
func ExportAllAsLocalSnapshot(db *gorm.DB, tenantID, userCode, samwafVersion, note string) (*ExportResult, error) {
	if db == nil {
		return nil, errors.New("数据库实例未就绪")
	}
	mods := AllModules()
	manifest, payload, totalRows, err := collectExportData(db, mods, tenantID, userCode, samwafVersion, note, true)
	if err != nil {
		return nil, err
	}
	archiveBytes, err := EncodeLocalDEKArchive(manifest, payload)
	if err != nil {
		return nil, err
	}
	return &ExportResult{
		ArchiveBytes: archiveBytes,
		Manifest:     manifest,
		TotalRows:    totalRows,
	}, nil
}

func collectExportData(
	db *gorm.DB,
	mods []ModuleSpec,
	tenantID, userCode, samwafVersion, note string,
	includeSecrets bool,
) (Manifest, Payload, int, error) {
	now := time.Now().Format(time.RFC3339)
	globalHostCode := queryGlobalHostCode(db, tenantID, userCode)
	secIdx := secretRuleIndex()

	payload := Payload{
		Meta: PayloadMeta{
			GlobalHostCode: globalHostCode,
			SourceVersion:  samwafVersion,
			ExportedAt:     now,
		},
		Tables: make(map[string][]map[string]any),
	}
	modCounts := make(map[string]int, len(mods))
	containsSecrets := false
	totalRows := 0

	for _, m := range mods {
		if m.Sensitive {
			containsSecrets = true
		}
		modRows := 0
		for _, ts := range m.Tables {
			s, err := ParseModelSchema(db, ts.Model)
			if err != nil {
				return Manifest{}, Payload{}, 0, fmt.Errorf("解析模块 %s 表结构失败: %w", m.Key, err)
			}
			if !db.Migrator().HasTable(s.Table) {
				payload.Tables[s.Table] = []map[string]any{}
				continue
			}
			tableName, rows, err := ExportTableRows(db, ts.Model, tenantID, userCode, ts.ExcludeCols, ts.ExportWhere)
			if err != nil {
				return Manifest{}, Payload{}, 0, err
			}
			// 处理每实例 DEK 密文字段：若选择导出密钥则用源机 DEK 解密进受口令加密载荷；
			// 若未选含密钥（且非敏感模块，例如 system_configs/cdn_providers）则置空敏感列。
			tableRules := secIdx[strings.ToLower(tableName)]
			allowDecrypt := includeSecrets || m.Sensitive
			for _, row := range rows {
				hadSec, derr := decryptSecretRowForExport(tableName, row, tableRules, allowDecrypt)
				if derr != nil {
					return Manifest{}, Payload{}, 0, derr
				}
				if hadSec && allowDecrypt {
					containsSecrets = true
				}
			}
			payload.Tables[tableName] = rows
			modRows += len(rows)
			totalRows += len(rows)
		}
		modCounts[m.Key] = modRows
	}

	manifest := Manifest{
		FormatVersion:   FormatVersionCurrent,
		Product:         ProductName,
		SamWafVersion:   samwafVersion,
		SchemaMode:      SchemaModeGenericV1,
		ExportedAt:      now,
		Encrypted:       true,
		ContainsSecrets: containsSecrets,
		Note:            note,
		Modules:         modCounts,
	}
	return manifest, payload, totalRows, nil
}

func queryGlobalHostCode(db *gorm.DB, tenantID, userCode string) string {
	var h model.Hosts
	q := db.Model(&model.Hosts{}).Where("global_host = ?", 1)
	if tenantID != "" {
		q = q.Where("tenant_id = ?", tenantID)
	}
	if userCode != "" {
		q = q.Where("user_code = ?", userCode)
	}
	if err := q.First(&h).Error; err == nil {
		return h.Code
	}
	return ""
}
