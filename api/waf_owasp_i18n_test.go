package api

import (
	response2 "SamWaf/model/response"
	"SamWaf/wafowasp"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode"

	"github.com/gin-gonic/gin"
)

func owaspTestContext(target, headerLang, ctxLang string) *gin.Context {
	gin.SetMode(gin.TestMode)
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if headerLang != "" {
		req.Header.Set("X-Lang", headerLang)
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = req
	if ctxLang != "" {
		c.Set("samwaf_lang", ctxLang)
	}
	return c
}

func TestOwaspRequestLangPriority(t *testing.T) {
	cases := []struct {
		name       string
		target     string
		headerLang string
		ctxLang    string
		want       string
	}{
		{"query wins over header and ctx", "/api/v1/owasp/rules?lang=ru", "en_US", "zh_CN", "ru_RU"},
		{"header when no query", "/api/v1/owasp/rules", "ru-RU", "", "ru_RU"},
		{"ctx when no query or header", "/api/v1/owasp/rules", "", "en_US", "en_US"},
		{"default zh", "/api/v1/owasp/rules", "", "", "zh_CN"},
		{"query wins over ctx", "/api/v1/owasp/rules?lang=en", "", "ru_RU", "en_US"},
		{"blank query falls back to header", "/api/v1/owasp/rules?lang=%20", "ru", "", "ru_RU"},
		{"unknown header normalizes zh", "/api/v1/owasp/rules", "fr_FR", "", "zh_CN"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := owaspTestContext(tc.target, tc.headerLang, tc.ctxLang)
			if got := owaspRequestLang(c); got != tc.want {
				t.Fatalf("owaspRequestLang = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOwaspLocalizedFlag(t *testing.T) {
	cases := map[string]bool{
		"zh_CN": false,
		"zh":    false,
		"":      false,
		"en_US": true,
		"en":    true,
		"ru_RU": true,
		"ru":    true,
	}
	for lang, want := range cases {
		if got := owaspLocalized(lang); got != want {
			t.Errorf("owaspLocalized(%q) = %v, want %v", lang, got, want)
		}
	}
}

func owaspHasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestOwaspSeverityAndStatusLabels(t *testing.T) {
	severities := []string{"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"}
	for _, sev := range severities {
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := owaspSeverityLabel(lang, sev)
			if got == "" || got == sev || owaspHasHan(got) {
				t.Errorf("severity %s lang=%s: unexpected label %q", sev, lang, got)
			}
		}
		if got := owaspSeverityLabel("zh_CN", sev); got == "" || got == sev || !owaspHasHan(got) {
			t.Errorf("severity %s zh_CN: unexpected label %q", sev, got)
		}
	}
	if got := owaspSeverityLabel("ru_RU", "CRITICAL"); got != "Критический" {
		t.Errorf("ru CRITICAL label = %q", got)
	}
	if got := owaspSeverityLabel("en_US", "CRITICAL"); got != "Critical" {
		t.Errorf("en CRITICAL label = %q", got)
	}
	if got := owaspSeverityLabel("ru_RU", ""); got != "" {
		t.Errorf("empty severity label = %q, want empty", got)
	}
	if got := owaspSeverityLabel("ru_RU", "HIGH"); got != "HIGH" {
		t.Errorf("unknown severity should pass through, got %q", got)
	}

	statuses := []string{"default", "disabled", "modified", "custom"}
	for _, st := range statuses {
		for _, lang := range []string{"en_US", "ru_RU"} {
			got := owaspStatusLabel(lang, st)
			if got == "" || got == st || owaspHasHan(got) {
				t.Errorf("status %s lang=%s: unexpected label %q", st, lang, got)
			}
		}
		if got := owaspStatusLabel("zh_CN", st); got == "" || got == st {
			t.Errorf("status %s zh_CN: unexpected label %q", st, got)
		}
	}
	if got := owaspRuleStatus(true, true, false); got != "disabled" {
		t.Errorf("disabled+modified status = %q", got)
	}
	if got := owaspRuleStatus(false, false, true); got != "custom" {
		t.Errorf("custom status = %q", got)
	}
	if got := owaspRuleStatus(false, true, false); got != "modified" {
		t.Errorf("modified status = %q", got)
	}
	if got := owaspRuleStatus(false, false, false); got != "default" {
		t.Errorf("default status = %q", got)
	}
}

func TestOwaspRuleViewsLocalizedJSON(t *testing.T) {
	meta := wafowasp.RuleMeta{
		ID:       942100,
		File:     "CRS/REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
		Severity: "CRITICAL",
		Message:  "SQL Injection Attack Detected via libinjection",
	}
	item := response2.WafOwaspRuleListItem{
		RuleMeta:      meta,
		SeverityLabel: owaspSeverityLabel("ru_RU", meta.Severity),
		Status:        owaspRuleStatus(false, false, false),
		StatusLabel:   owaspStatusLabel("ru_RU", "default"),
		Localized:     owaspLocalized("ru_RU"),
	}
	raw, err := json.Marshal(item)
	if err != nil {
		t.Fatalf("marshal list item: %v", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal list item: %v", err)
	}
	if m["localized"] != true {
		t.Errorf("list item localized = %v, want true", m["localized"])
	}
	if m["severity_label"] != "Критический" {
		t.Errorf("list item severity_label = %v", m["severity_label"])
	}
	if m["status"] != "default" || m["status_label"] != "По умолчанию" {
		t.Errorf("list item status fields = %v/%v", m["status"], m["status_label"])
	}
	if m["message"] != meta.Message {
		t.Errorf("CRS message must stay untouched, got %v", m["message"])
	}
	if m["severity"] != "CRITICAL" {
		t.Errorf("severity code must stay untouched, got %v", m["severity"])
	}

	zhItem := response2.WafOwaspRuleListItem{
		RuleMeta:  meta,
		Status:    "default",
		Localized: owaspLocalized("zh_CN"),
	}
	rawZh, _ := json.Marshal(zhItem)
	var zhMap map[string]interface{}
	_ = json.Unmarshal(rawZh, &zhMap)
	if zhMap["localized"] != false {
		t.Errorf("zh list item localized = %v, want false", zhMap["localized"])
	}

	detail := response2.WafOwaspRuleDetail{
		RuleMeta:      meta,
		SeverityLabel: owaspSeverityLabel("en_US", meta.Severity),
		Status:        "modified",
		StatusLabel:   owaspStatusLabel("en_US", "modified"),
		Localized:     owaspLocalized("en_US"),
	}
	rawDetail, err := json.Marshal(detail)
	if err != nil {
		t.Fatalf("marshal detail: %v", err)
	}
	var dm map[string]interface{}
	if err := json.Unmarshal(rawDetail, &dm); err != nil {
		t.Fatalf("unmarshal detail: %v", err)
	}
	if dm["localized"] != true || dm["severity_label"] != "Critical" || dm["status_label"] != "Modified" {
		t.Errorf("detail fields = %v", dm)
	}
	if dm["message"] != meta.Message || dm["id"] != float64(meta.ID) {
		t.Errorf("detail RuleMeta fields broken: %v", dm)
	}
}

func TestOwaspUsageDocHandlerLocalizesContent(t *testing.T) {
	gin.SetMode(gin.TestMode)
	api := &WafOwaspApi{}
	cases := []struct {
		name          string
		target        string
		headerLang    string
		wantLocalized bool
		wantPrefix    string
		wantMsg       string
	}{
		{"default zh", "/api/v1/owasp/usage/doc", "", false, "# OWASP 规则在线管理使用指南", "获取成功"},
		{"query ru", "/api/v1/owasp/usage/doc?lang=ru_RU", "", true, "# Руководство по онлайн-управлению правилами OWASP", "Получено успешно"},
		{"header en", "/api/v1/owasp/usage/doc", "en_US", true, "# OWASP Rule Management Guide", "Retrieved successfully"},
		{"unknown falls back zh", "/api/v1/owasp/usage/doc?lang=fr_FR", "", false, "# OWASP 规则在线管理使用指南", "获取成功"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			if tc.headerLang != "" {
				req.Header.Set("X-Lang", tc.headerLang)
			}
			c, _ := gin.CreateTestContext(w)
			c.Request = req
			c.Set("is_openapi", true)
			api.UsageDocApi(c)

			var body struct {
				Code int `json:"code"`
				Data struct {
					Content   string `json:"content"`
					Localized bool   `json:"localized"`
				} `json:"data"`
				Msg string `json:"msg"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode response: %v (%s)", err, w.Body.String())
			}
			if body.Code != 0 {
				t.Fatalf("code = %d, want 0", body.Code)
			}
			if body.Data.Localized != tc.wantLocalized {
				t.Errorf("localized = %v, want %v", body.Data.Localized, tc.wantLocalized)
			}
			if !strings.HasPrefix(body.Data.Content, tc.wantPrefix) {
				t.Errorf("content prefix mismatch: got %q", firstLine(body.Data.Content))
			}
			if !tc.wantLocalized {
				if body.Data.Content != wafowasp.UsageDocMarkdown() {
					t.Errorf("zh content must equal original UsageDocMarkdown byte-for-byte")
				}
			} else if owaspHasHan(body.Data.Content) {
				t.Errorf("localized content must not contain Han")
			}
			if body.Msg != tc.wantMsg {
				t.Errorf("msg = %q, want %q", body.Msg, tc.wantMsg)
			}
		})
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func TestOwaspAuditEntriesLocalizedCopy(t *testing.T) {
	entries := []wafowasp.AuditLogEntry{
		{Time: "2026-01-01T00:00:01Z", RuleID: 942100, Action: wafowasp.AuditDisabled, SourceFile: "rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf", Note: "SecRuleRemoveById 写入 10-disabled-rules.conf"},
		{Time: "2026-01-01T00:00:02Z", RuleID: 942100, Action: wafowasp.AuditEnabled, SourceFile: "rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf", Note: "从 10-disabled-rules.conf 移除 SecRuleRemoveById"},
		{Time: "2026-01-01T00:00:03Z", RuleID: 942100, Action: wafowasp.AuditModified, SourceFile: "rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf", Note: "用户改写内容写入 20-custom-rules.conf"},
		{Time: "2026-01-01T00:00:04Z", RuleID: 942100, Action: wafowasp.AuditReset, SourceFile: "rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf", Note: "还原为上游版本，移除所有 override 记录"},
		{Time: "2026-01-01T00:00:05Z", Action: wafowasp.AuditCustomSaved, SourceFile: "overrides/30-local.conf", Note: "保存用户自定义扩展规则并热重载"},
		{Time: "2026-01-01T00:00:06Z", Action: wafowasp.AuditCustomToggled, SourceFile: "overrides/30-local.conf", Note: "启用用户自定义扩展文件并热重载"},
		{Time: "2026-01-01T00:00:07Z", Action: wafowasp.AuditCustomToggled, SourceFile: "overrides/30-local.conf", Note: "停用用户自定义扩展文件并热重载"},
		{Time: "2026-01-01T00:00:08Z", Action: wafowasp.AuditCustomDeleted, SourceFile: "overrides/30-local.conf", Note: "删除用户自定义扩展文件并热重载"},
		{Time: "2026-01-01T00:00:09Z", Action: wafowasp.AuditTuning, Note: "blocking_pl=1 detection_pl=2 inbound_threshold=7 engine=DetectionOnly"},
		{Time: "2026-01-01T00:00:10Z", Action: wafowasp.AuditTuning, Note: "旧版未知中文备注"},
	}
	original := make([]wafowasp.AuditLogEntry, len(entries))
	copy(original, entries)

	zh := owaspAuditEntries(entries, "zh_CN")
	if len(zh) != len(entries) {
		t.Fatalf("zh entries len = %d, want %d", len(zh), len(entries))
	}
	for i, item := range zh {
		if item.Note != entries[i].Note || item.Time != entries[i].Time || item.RuleID != entries[i].RuleID ||
			item.Action != entries[i].Action || item.SourceFile != entries[i].SourceFile {
			t.Errorf("zh entry %d changed original fields: %+v", i, item)
		}
		if item.Localized {
			t.Errorf("zh entry %d localized = true, want false", i)
		}
		if item.ActionLabel == "" || !owaspHasHan(item.ActionLabel) {
			t.Errorf("zh entry %d action_label = %q, want Chinese label", i, item.ActionLabel)
		}
	}

	byLang := map[string][]response2.WafOwaspAuditLogItem{}
	for _, lang := range []string{"en_US", "ru_RU"} {
		items := owaspAuditEntries(entries, lang)
		byLang[lang] = items
		for i, item := range items {
			if !item.Localized {
				t.Errorf("%s entry %d localized = false, want true", lang, i)
			}
			if item.Time != entries[i].Time || item.RuleID != entries[i].RuleID ||
				item.Action != entries[i].Action || item.SourceFile != entries[i].SourceFile {
				t.Errorf("%s entry %d changed code/id fields: %+v", lang, i, item)
			}
			if item.ActionLabel == "" || owaspHasHan(item.ActionLabel) {
				t.Errorf("%s entry %d action_label = %q, want non-Han label", lang, i, item.ActionLabel)
			}
			if owaspHasHan(item.Note) {
				t.Errorf("%s entry %d note leaked Han: %q", lang, i, item.Note)
			}
			if i == 8 && item.Note != entries[i].Note {
				t.Errorf("%s entry %d technical ASCII note must be unchanged, got %q", lang, i, item.Note)
			}
			if i < 8 && item.Note == entries[i].Note {
				t.Errorf("%s entry %d Chinese system note was not translated: %q", lang, i, item.Note)
			}
			if i == 9 && item.Note == "" {
				t.Errorf("%s entry %d unknown Han note fallback must not be empty", lang, i)
			}
		}
	}
	for i := range entries {
		if entries[i] != original[i] {
			t.Errorf("input entry %d was mutated", i)
		}
	}
	if byLang["en_US"][0].Note == byLang["ru_RU"][0].Note {
		t.Errorf("en and ru audit notes must differ: %q", byLang["en_US"][0].Note)
	}
	// JSON shape keeps stable fields and adds localized ones
	raw, err := json.Marshal(byLang["ru_RU"][0])
	if err != nil {
		t.Fatalf("marshal audit item: %v", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal audit item: %v", err)
	}
	if m["rule_id"] != float64(942100) || m["action"] != "disabled" || m["source_file"] != entries[0].SourceFile {
		t.Errorf("stable audit fields broken: %v", m)
	}
	if m["localized"] != true || m["action_label"] != "Отключение правила" {
		t.Errorf("localized audit fields = %v", m)
	}
}

func TestOwaspMsgFallbackTranslations(t *testing.T) {
	zh, en, ru := "未拦截", "Not blocked", "Запрос не заблокирован"
	if got := owaspMsg("zh_CN", zh, en, ru); got != zh {
		t.Errorf("zh msg = %q", got)
	}
	if got := owaspMsg("en_US", zh, en, ru); got != en {
		t.Errorf("en msg = %q", got)
	}
	if got := owaspMsg("ru_RU", zh, en, ru); got != ru {
		t.Errorf("ru msg = %q", got)
	}
	if got := owaspMsg("fr_FR", zh, en, ru); got != zh {
		t.Errorf("unknown lang msg = %q, want zh", got)
	}
	if owaspHasHan(owaspMsg("en_US", "规则头阶段拦截", "Blocked at request header stage", "Блокировка на этапе заголовков запроса")) {
		t.Errorf("en header-stage msg must not contain Han")
	}
}
