package wafbackup

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"testing"
)

// TestAllCoreTablesClassified 守护测试：
// 扫描 wafdb/migrations_core.go 中登记的全部 &model.XXX{}，
// 确保每一张核心库表要么在 AllModules() 中纳入备份，要么在 ExcludedCoreCategories() 中明确排除。
// 以后新增核心库表但忘记决定是否备份时，本用例会立即报红提醒。
func TestAllCoreTablesClassified(t *testing.T) {
	migPath := filepath.Join("..", "wafdb", "migrations_core.go")
	raw, err := os.ReadFile(migPath)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", migPath, err)
	}
	re := regexp.MustCompile(`&model\.([A-Za-z0-9_]+)\{\}`)
	matches := re.FindAllStringSubmatch(string(raw), -1)
	if len(matches) == 0 {
		t.Fatal("未能从 migrations_core.go 提取任何模型")
	}

	included := map[string]bool{}
	for _, m := range AllModules() {
		for _, ts := range m.Tables {
			rt := reflect.TypeOf(ts.Model)
			if rt.Kind() == reflect.Ptr {
				rt = rt.Elem()
			}
			if included[rt.Name()] {
				t.Fatalf("模型 %s 在 AllModules() 中重复注册", rt.Name())
			}
			included[rt.Name()] = true
		}
	}

	excluded := map[string]bool{}
	for _, cat := range ExcludedCoreCategories() {
		for _, name := range cat.ModelNames {
			if included[name] {
				t.Fatalf("模型 %s 同时出现在纳入和排除清单中", name)
			}
			if excluded[name] {
				t.Fatalf("模型 %s 在 ExcludedCoreCategories() 中重复登记", name)
			}
			excluded[name] = true
		}
	}

	var unclassified []string
	seen := map[string]bool{}
	for _, m := range matches {
		name := m[1]
		if seen[name] {
			continue
		}
		seen[name] = true
		if !included[name] && !excluded[name] {
			unclassified = append(unclassified, name)
		}
	}
	sort.Strings(unclassified)
	if len(unclassified) > 0 {
		t.Fatalf("发现未分类的核心库模型（请登记到 wafbackup/registry.go 的 AllModules 或 ExcludedCoreCategories）: %v", unclassified)
	}
}

// TestRegistryColumnsExistInSchema 守护测试：校验所有注册表声明的 ConflictKeys 与 HostCodeCol 均为对应模型的真实数据库列。
func TestRegistryColumnsExistInSchema(t *testing.T) {
	for _, m := range AllModules() {
		for _, ts := range m.Tables {
			s, err := ParseModelSchema(nil, ts.Model)
			if err != nil {
				t.Fatalf("模块 %s 解析模型失败: %v", m.Key, err)
			}
			for _, ck := range ts.ConflictKeys {
				if _, ok := schemaHasColumn(s, ck); !ok {
					t.Fatalf("模块 %s 表 %s 声明的冲突键 %q 在模型中不存在", m.Key, s.Table, ck)
				}
			}
			if ts.HostCodeCol != "" {
				if _, ok := schemaHasColumn(s, ts.HostCodeCol); !ok {
					t.Fatalf("模块 %s 表 %s 声明的 HostCodeCol %q 在模型中不存在", m.Key, s.Table, ts.HostCodeCol)
				}
			}
		}
	}
}
