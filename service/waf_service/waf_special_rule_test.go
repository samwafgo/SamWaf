package waf_service

import (
	"encoding/json"
	"testing"
)

func TestPreserveDefenseSpecialRules(t *testing.T) {
	oldJSON := `{"bot":1,"sqli":1,"special_rules":{"SAMWAF-100001":"observe","SAMWAF-300001":"block"}}`

	t.Run("preserve when caller omits special_rules (UI or OpenAPI)", func(t *testing.T) {
		newJSON := `{"bot":0,"sqli":1,"rce":1}`
		got := preserveDefenseSpecialRules(oldJSON, newJSON)
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(got), &m); err != nil {
			t.Fatalf("unmarshal merged: %v", err)
		}
		sr, ok := m["special_rules"].(map[string]interface{})
		if !ok || sr["SAMWAF-100001"] != "observe" || sr["SAMWAF-300001"] != "block" {
			t.Fatalf("expected special_rules preserved, got %s", got)
		}
		if m["bot"].(float64) != 0 {
			t.Fatalf("expected updated bot=0 preserved, got %s", got)
		}
	})

	t.Run("respect explicit special_rules from caller", func(t *testing.T) {
		newJSON := `{"bot":1,"special_rules":{"SAMWAF-100001":"off"}}`
		got := preserveDefenseSpecialRules(oldJSON, newJSON)
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(got), &m); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		sr := m["special_rules"].(map[string]interface{})
		if len(sr) != 1 || sr["SAMWAF-100001"] != "off" {
			t.Fatalf("expected explicit special_rules to take effect, got %s", got)
		}
	})

	t.Run("respect explicit empty special_rules", func(t *testing.T) {
		newJSON := `{"bot":1,"special_rules":{}}`
		got := preserveDefenseSpecialRules(oldJSON, newJSON)
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(got), &m); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if _, exists := m["special_rules"]; exists {
			t.Fatalf("expected explicit empty special_rules cleared, got %s", got)
		}
	})
}

func TestSanitizeDefenseSpecialRules(t *testing.T) {
	raw := `{"bot":1,"special_rules":{"SAMWAF-100001":"observe","SAMWAF-100002":"inherit","SAMWAF-999999":"block","SAMWAF-100003":"invalid_action"}}`
	got := sanitizeDefenseSpecialRules(raw)
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(got), &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	sr, ok := m["special_rules"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected valid special_rules map, got %s", got)
	}
	if len(sr) != 1 || sr["SAMWAF-100001"] != "observe" {
		t.Fatalf("expected only SAMWAF-100001=observe retained, got %s", got)
	}
}
