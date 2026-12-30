package utils

import (
	"strings"
	"testing"
)

func TestExtractRuleActions_Drop(t *testing.T) {
	ruleText := `
rule Rdrop001 "drop bad scanner" salience 10 {
    when
        MF.URL.Contains("/.env") == true
    then
        RF.Drop();
}`
	actions := ExtractRuleActions(ruleText)
	info, ok := actions["Rdrop001"]
	if !ok {
		t.Fatalf("未解析到规则 Rdrop001 的动作: %+v", actions)
	}
	if info.Action != RuleActionDrop {
		t.Fatalf("动作=%s，期望 %s", info.Action, RuleActionDrop)
	}

	strictInfo, err := ExtractRuleActionForCheck(ruleText)
	if err != nil {
		t.Fatalf("合法 RF.Drop() 校验失败: %v", err)
	}
	if strictInfo.Action != RuleActionDrop {
		t.Fatalf("严格模式动作=%s，期望 %s", strictInfo.Action, RuleActionDrop)
	}
}

func TestExtractRuleActions_DropInStringOrCommentIgnored(t *testing.T) {
	ruleText := `
rule Rdrop002 "RF.Drop() in description" salience 10 {
    when
        // then RF.Drop();
        MF.URL.Contains("RF.Drop()") == true
    then
        RF.Deny();
}`
	actions := ExtractRuleActions(ruleText)
	if info := actions["Rdrop002"]; info.Action != RuleActionDeny {
		t.Fatalf("字符串或注释中的 RF.Drop() 不得覆盖真实动作，实际: %+v", info)
	}
	strictInfo, err := ExtractRuleActionForCheck(ruleText)
	if err != nil {
		t.Fatalf("字符串中的 RF.Drop() 不应触发校验报错: %v", err)
	}
	if strictInfo.Action != RuleActionDeny {
		t.Fatalf("严格模式期望 deny，实际: %+v", strictInfo)
	}
}

func TestExtractRuleActionForCheck_DropRejectsArgs(t *testing.T) {
	for _, arg := range []string{"444", "10", `"444"`} {
		ruleText := `
rule Rdrop003 "drop with arg" salience 10 {
    when
        MF.URL == "/x"
    then
        RF.Drop(` + arg + `);
}`
		_, err := ExtractRuleActionForCheck(ruleText)
		if err == nil {
			t.Fatalf("RF.Drop(%s) 保存校验应当报错", arg)
		}
		if !strings.Contains(err.Error(), "RF.Drop") {
			t.Fatalf("报错信息未提及 RF.Drop: %v", err)
		}
		// 运行期宽容处理仍按 drop 执行
		actions := ExtractRuleActions(ruleText)
		if actions["Rdrop003"].Action != RuleActionDrop {
			t.Fatalf("运行期宽容解析期望 drop，实际: %+v", actions["Rdrop003"])
		}
	}
}

func TestExtractRuleActionForCheck_DropMixedActions(t *testing.T) {
	cases := []struct {
		name      string
		thenBlock string
		runtime   string
	}{
		{"drop+deny", "RF.Drop();\nRF.Deny();", RuleActionDrop},
		{"allow+drop", "RF.Allow();\nRF.Drop();", RuleActionDeny},
		{"drop+ban", "RF.Drop();\nRF.Ban(5);", RuleActionDrop},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ruleText := `
rule Rdrop004 "mixed" salience 10 {
    when
        MF.URL == "/x"
    then
        ` + tc.thenBlock + `
}`
			if _, err := ExtractRuleActionForCheck(ruleText); err == nil {
				t.Fatalf("%s: 混写不同动作在严格模式下应报错", tc.name)
			}
			actions := ExtractRuleActions(ruleText)
			if actions["Rdrop004"].Action != tc.runtime {
				t.Fatalf("%s: 运行期动作=%s，期望 %s", tc.name, actions["Rdrop004"].Action, tc.runtime)
			}
		})
	}
}
