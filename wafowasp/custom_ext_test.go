package wafowasp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupMinimalOwaspRoot(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	owaspDir := filepath.Join(tmp, "data", "owasp")
	rulesDir := filepath.Join(owaspDir, "coreruleset", "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(owaspDir, "coraza.conf"), []byte("SecRuleEngine On\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(owaspDir, "coreruleset", "crs-setup.conf"), []byte("# minimal crs setup\n"), 0644); err != nil {
		t.Fatal(err)
	}
	crsRule := `SecRule REQUEST_URI "@rx /crs-test" "id:942100,phase:1,deny,status:403,msg:'CRS SQLi sample'"` + "\n"
	if err := os.WriteFile(filepath.Join(rulesDir, "REQUEST-942-TEST.conf"), []byte(crsRule), 0644); err != nil {
		t.Fatal(err)
	}
	return tmp
}

func TestValidateCustomExtFilename(t *testing.T) {
	valid := []string{"30-local-exclusions.conf", "45-virtual_patch.conf", "99-z.conf"}
	for _, name := range valid {
		if err := ValidateCustomExtFilename(name); err != nil {
			t.Fatalf("expected valid filename %q, got err: %v", name, err)
		}
	}
	invalid := []string{
		"",
		"05-user-vars.conf",
		"10-disabled-rules.conf",
		"20-custom-rules.conf",
		"29-too-low.conf",
		"../30-escape.conf",
		"30-sub/a.conf",
		"30-bad.txt",
		"30-has space.conf",
	}
	for _, name := range invalid {
		if err := ValidateCustomExtFilename(name); err == nil {
			t.Fatalf("expected invalid filename %q to be rejected", name)
		}
	}
}

func TestValidateCustomExtContent_SecurityGuardrails(t *testing.T) {
	good := `# 注释里的 Include /etc/passwd 不应误判
SecRule REQUEST_URI "@beginsWith /api/rich-text" \
    "id:100101,phase:1,pass,nolog,msg:'局部豁免',ctl:ruleRemoveTargetById=941100;ARGS:content"
`
	if err := ValidateCustomExtContent(good); err != nil {
		t.Fatalf("expected valid custom ext, got err: %v", err)
	}

	forbiddenCases := []struct {
		name string
		body string
	}{
		{"Include directive", "Include /etc/passwd\n"},
		{"IncludeOptional directive", "IncludeOptional /tmp/*.conf\n"},
		{"SecAuditLog directive", "SecAuditLog /tmp/evil.log\n"},
		{"SecRuleEngine Off", "SecRuleEngine Off\n"},
		{"pmFromFile traversal", `SecRule ARGS "@pmFromFile ../../etc/passwd" "id:100102,phase:1,deny"`},
		{"pmFromFile absolute", `SecRule ARGS "@pmFromFile /etc/passwd" "id:100103,phase:1,deny"`},
		{"CRS reserved ID", `SecRule REQUEST_URI "@rx /a" "id:942100,phase:1,deny"`},
		{"SamWaf reserved ID", `SecRule REQUEST_URI "@rx /a" "id:990001,phase:1,deny"`},
		{"Duplicate ID in file", "SecRule REQUEST_URI \"@rx /a\" \"id:100110,phase:1,deny\"\nSecRule REQUEST_URI \"@rx /b\" \"id:100110,phase:1,deny\"\n"},
	}
	for _, tc := range forbiddenCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateCustomExtContent(tc.body); err == nil {
				t.Fatalf("case %q should be rejected by security guardrails", tc.name)
			}
		})
	}
}

func TestCustomExtLifecycle_ValidateBeforeCommitAndIsolation(t *testing.T) {
	root := setupMinimalOwaspRoot(t)
	mgr := NewOwaspManager(root)
	if mgr.Current() == nil {
		t.Fatal("expected initial OwaspManager WAF to load")
	}

	// 1. 保存合法自定义扩展文件
	validConf := `SecRule REQUEST_URI "@rx /secret-patch" "id:100201,phase:1,deny,status:403,msg:'custom patch'"` + "\n"
	if err := mgr.SaveCustomExtAndReload("30-my-patch.conf", validConf); err != nil {
		t.Fatalf("SaveCustomExtAndReload failed: %v", err)
	}

	// 确认 ScanCustomExtensionRules 能扫到
	scanned, err := ScanCustomExtensionRules(mgr.OwaspRoot())
	if err != nil {
		t.Fatalf("ScanCustomExtensionRules failed: %v", err)
	}
	if len(scanned) != 1 || len(scanned[0].Rules) != 1 || scanned[0].Rules[0].ID != 100201 {
		t.Fatalf("unexpected scanned custom rules: %+v", scanned)
	}

	// 2. 写入语法错误内容：必须拒绝落盘，且磁盘上的原文件内容一字节不变
	badSyntax := `SecRule REQUEST_URI "@rx [unclosed" "id:100201,phase:1,deny`
	if err := mgr.SaveCustomExtAndReload("30-my-patch.conf", badSyntax); err == nil {
		t.Fatal("expected bad syntax save to fail")
	}
	onDisk, err := os.ReadFile(filepath.Join(mgr.OverridesDir(), "30-my-patch.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if string(onDisk) != validConf {
		t.Fatalf("bad syntax polluted disk file! got %q, want %q", string(onDisk), validConf)
	}

	// 3. 改写内置 CRS 规则（会触发 rewriteCustomConfLocked 重写 20-custom-rules.conf）
	//    必须完全不影响 30-my-patch.conf！
	overrideCRS := `SecRule REQUEST_URI "@rx /crs-test-v2" "id:942100,phase:1,deny,status:403,msg:'overridden'"`
	if err := mgr.OverrideRuleAndReload(942100, "coreruleset/rules/REQUEST-942-TEST.conf", "hash1", overrideCRS); err != nil {
		t.Fatalf("OverrideRuleAndReload failed: %v", err)
	}
	afterOverride, err := os.ReadFile(filepath.Join(mgr.OverridesDir(), "30-my-patch.conf"))
	if err != nil || string(afterOverride) != validConf {
		t.Fatalf("30-my-patch.conf was affected by OverrideRuleAndReload: err=%v content=%q", err, string(afterOverride))
	}

	// 4. 改写内置 CRS 规则若语法错，同样必须先验拒绝、不污染 20-custom-rules.conf
	if err := mgr.OverrideRuleAndReload(942100, "coreruleset/rules/REQUEST-942-TEST.conf", "hash1", `SecRule INVALID_SYNTAX`); err == nil {
		t.Fatal("expected invalid CRS override to fail pre-compile")
	}
	custom20, _ := os.ReadFile(filepath.Join(mgr.OverridesDir(), OverrideCustomFile))
	if !strings.Contains(string(custom20), "/crs-test-v2") {
		t.Fatalf("20-custom-rules.conf was corrupted on failed override: %q", string(custom20))
	}

	// 5. 停用 → 启用 → 删除 完整闭环
	if err := mgr.ToggleCustomExtAndReload("30-my-patch.conf", false); err != nil {
		t.Fatalf("disable custom ext failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(mgr.OverridesDir(), "30-my-patch.conf.disabled")); err != nil {
		t.Fatalf("expected .disabled file to exist: %v", err)
	}
	if err := mgr.ToggleCustomExtAndReload("30-my-patch.conf", true); err != nil {
		t.Fatalf("re-enable custom ext failed: %v", err)
	}
	if err := mgr.DeleteCustomExtAndReload("30-my-patch.conf"); err != nil {
		t.Fatalf("delete custom ext failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(mgr.OverridesDir(), "30-my-patch.conf")); !os.IsNotExist(err) {
		t.Fatal("expected deleted file to not exist")
	}
}
