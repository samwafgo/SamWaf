package model

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"gorm.io/gorm/schema"
)

// TestLiveIncidentSchemaColumnNames 验证实时安全动态两个模型的带宽列 GORM 映射名与 JSON/Updates 一致。
func TestLiveIncidentSchemaColumnNames(t *testing.T) {
	policySchema, err := schema.Parse(&LiveIncidentPolicy{}, &sync.Map{}, schema.NamingStrategy{})
	if err != nil {
		t.Fatalf("parse LiveIncidentPolicy schema failed: %v", err)
	}
	if f := policySchema.LookUpField("BWMinAbsMBps"); f == nil || f.DBName != "bw_min_abs_mbps" {
		t.Fatalf("LiveIncidentPolicy.BWMinAbsMBps DBName = %v, want bw_min_abs_mbps", f)
	}

	incSchema, err := schema.Parse(&LiveIncident{}, &sync.Map{}, schema.NamingStrategy{})
	if err != nil {
		t.Fatalf("parse LiveIncident schema failed: %v", err)
	}
	wantCols := map[string]string{
		"BWCurrentMBps":  "bw_current_mbps",
		"BWBaselineMBps": "bw_baseline_mbps",
		"BWPeakMBps":     "bw_peak_mbps",
	}
	for fieldName, wantDB := range wantCols {
		if f := incSchema.LookUpField(fieldName); f == nil || f.DBName != wantDB {
			t.Fatalf("LiveIncident.%s DBName = %v, want %s", fieldName, f, wantDB)
		}
	}

	botSchema, err := schema.Parse(&BotProviderOverride{}, &sync.Map{}, schema.NamingStrategy{})
	if err != nil {
		t.Fatalf("parse BotProviderOverride schema failed: %v", err)
	}
	if f := botSchema.LookUpField("ExtraCIDRs"); f == nil || f.DBName != "extra_cidrs" {
		t.Fatalf("BotProviderOverride.ExtraCIDRs DBName = %v, want extra_cidrs", f)
	}
}

// TestGormDefaultColumnMatchesJSONTag 护栏测试：
// 扫描 model/ 目录下所有 GORM 表模型（嵌入 baseorm.BaseOrm 或定义了 TableName() 的结构体），
// 当字段未显式声明 gorm:"column:..." 且非 gorm:"-" 时，如果 GORM 默认推导列名与 json tag 不一致，
// 说明手写 Updates(map) 或 SQL 极易踩 "no such column" 坑（例如 MBps 被 GORM 拆成 m_bps）。
//
// 新增字段触发此测试失败时，请显式加上 `gorm:"column:<期望列名>"`（而不是扩大下方存量白名单）。
func TestGormDefaultColumnMatchesJSONTag(t *testing.T) {
	// 存量历史模型中已发布且刻意保持既有列名的字段冻结白名单（"StructName.FieldName": true）。
	// 严禁向此白名单添加新字段；新字段请直接加 gorm:"column:..."。
	legacyAllowed := map[string]bool{
		"DelayMsg.DelayTile":  true, // 历史列名 delay_tile，测试与历史库沿用
		"Hosts.AutoJumpHTTPS": true, // 历史列名 auto_jump_http_s，patch_sql.go 与历史库沿用
	}

	ns := schema.NamingStrategy{}
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read model dir failed: %v", err)
	}

	tableNameStructs := map[string]bool{}
	parsedFiles := make([]*ast.File, 0)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(".", entry.Name()), nil, 0)
		if err != nil {
			t.Fatalf("parse %s failed: %v", entry.Name(), err)
		}
		parsedFiles = append(parsedFiles, f)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Name.Name != "TableName" || len(fn.Recv.List) == 0 {
				continue
			}
			switch rt := fn.Recv.List[0].Type.(type) {
			case *ast.Ident:
				tableNameStructs[rt.Name] = true
			case *ast.StarExpr:
				if id, ok := rt.X.(*ast.Ident); ok {
					tableNameStructs[id.Name] = true
				}
			}
		}
	}

	for _, f := range parsedFiles {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				if !isGormModelStruct(ts.Name.Name, st, tableNameStructs) {
					continue
				}
				for _, field := range st.Fields.List {
					if len(field.Names) == 0 || field.Tag == nil {
						continue
					}
					rawTag := strings.Trim(field.Tag.Value, "`")
					stTag := reflect.StructTag(rawTag)
					jsonTag := strings.Split(stTag.Get("json"), ",")[0]
					if jsonTag == "" || jsonTag == "-" {
						continue
					}
					gormTag := stTag.Get("gorm")
					if isGormIgnoredOrExplicitColumn(gormTag) {
						continue
					}
					for _, ident := range field.Names {
						if !ident.IsExported() {
							continue
						}
						derived := ns.ColumnName("", ident.Name)
						if derived != jsonTag {
							key := ts.Name.Name + "." + ident.Name
							if legacyAllowed[key] {
								continue
							}
							t.Errorf("%s: GORM 默认列名 %q 与 json tag %q 不一致，请显式加 gorm:\"column:%s\"（或确认列名）",
								key, derived, jsonTag, jsonTag)
						}
					}
				}
			}
		}
	}
}

func isGormModelStruct(name string, st *ast.StructType, tableNameStructs map[string]bool) bool {
	if tableNameStructs[name] {
		return true
	}
	for _, field := range st.Fields.List {
		if len(field.Names) != 0 {
			continue
		}
		if sel, ok := field.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "BaseOrm" {
			return true
		}
	}
	return false
}

func isGormIgnoredOrExplicitColumn(gormTag string) bool {
	if gormTag == "" {
		return false
	}
	for _, part := range strings.Split(gormTag, ";") {
		p := strings.TrimSpace(part)
		if p == "-" || strings.HasPrefix(p, "-:") || strings.HasPrefix(p, "column:") {
			return true
		}
	}
	return false
}
