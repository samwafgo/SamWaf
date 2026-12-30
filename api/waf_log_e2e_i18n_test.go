package api

import (
	"SamWaf/common/i18n"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/wafdb"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

const e2eLogHost = "i18n-e2e-host"

type e2eLogPage struct {
	List  []map[string]interface{} `json:"list"`
	Total int64                    `json:"total"`
}

func callLogI18nE2E(t *testing.T, body map[string]interface{}, lang string) e2eLogPage {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal log query: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/waflog/attack/list", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if lang != "" {
		req.Header.Set("X-Lang", lang)
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = req
	c.Set("is_openapi", true)
	(&WafLogAPi{}).GetListApi(c)

	var resp i18nPlainResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode log response %q: %v", rec.Body.String(), err)
	}
	if resp.Code != 0 {
		t.Fatalf("log list (%s) code=%d msg=%q body=%s", lang, resp.Code, resp.Msg, rec.Body.String())
	}
	var page e2eLogPage
	if err := json.Unmarshal(resp.Data, &page); err != nil {
		t.Fatalf("decode log page %s: %v", string(resp.Data), err)
	}
	return page
}

func e2eLogBody(extra map[string]interface{}) map[string]interface{} {
	body := map[string]interface{}{
		"view_type":           "access",
		"current_db_name":     wafdb.LiveLogName(),
		"unix_add_time_begin": "0",
		"unix_add_time_end":   "4102444800000",
		"sort_by":             "unix_add_time",
		"sort_descending":     "desc",
		"pageIndex":           1,
		"pageSize":            50,
	}
	for k, v := range extra {
		body[k] = v
	}
	return body
}

func e2eRowsByID(t *testing.T, page e2eLogPage) map[string]map[string]interface{} {
	t.Helper()
	out := make(map[string]map[string]interface{}, len(page.List))
	for _, row := range page.List {
		id, _ := row["req_uuid"].(string)
		if id == "" {
			t.Fatalf("row without req_uuid: %+v", row)
		}
		out[id] = row
	}
	return out
}

func e2eRowString(t *testing.T, row map[string]interface{}, key string) string {
	t.Helper()
	v, ok := row[key].(string)
	if !ok {
		t.Fatalf("field %q not string in %+v", key, row)
	}
	return v
}

func assertE2EIDs(t *testing.T, label string, rows map[string]map[string]interface{}, want ...string) {
	t.Helper()
	gotIDs := make([]string, 0, len(rows))
	for id := range rows {
		gotIDs = append(gotIDs, id)
	}
	if len(rows) != len(want) {
		t.Fatalf("%s: got IDs %v, want %v", label, gotIDs, want)
	}
	for _, id := range want {
		if _, ok := rows[id]; !ok {
			t.Fatalf("%s: missing ID %s in %v", label, id, gotIDs)
		}
	}
}

func TestWafLogListSqliteE2EI18n(t *testing.T) {
	db := setupLogAPITest(t)
	at := time.Date(2026, 12, 30, 10, 0, 0, 0, time.Local)
	type seed struct {
		id, rule, action, ip, country, host string
		time                                time.Time
	}
	seeds := []seed{
		{"req_i18n_e2e_multi", "SQL注入,目录穿越漏洞,", "阻止", "203.0.113.11", "俄罗斯", "a.i18n.test", at},
		{"req_i18n_e2e_sensitive", "敏感词检测：我的词", "阻止", "203.0.113.12", "美国", "b.i18n.test", at.Add(time.Minute)},
		{"req_i18n_e2e_custom", "自定义规则放行:my rule", "放行", "203.0.113.13", "俄罗斯", "c.i18n.test", at.Add(2 * time.Minute)},
		{"req_i18n_e2e_owasp", "OWASP:942100", "阻止", "203.0.113.14", "俄罗斯", "d.i18n.test", at.Add(3 * time.Minute)},
		{"req_i18n_e2e_traversal", "目录穿越漏洞", "阻止", "203.0.113.15", "美国", "e.i18n.test", at.Add(4 * time.Minute)},
	}
	for _, s := range seeds {
		row := model.AccessLog{LogNarrow: model.LogNarrow{
			ReqUUID:       s.id,
			TenantId:      global.GWAF_TENANT_ID,
			UserCode:      global.GWAF_USER_CODE,
			HostCode:      e2eLogHost,
			Host:          s.host,
			URL:           "https://" + s.host + "/probe",
			Method:        "GET",
			SRC_IP:        s.ip,
			COUNTRY:       s.country,
			RULE:          s.rule,
			ACTION:        s.action,
			CREATE_TIME:   s.time.Format("2006-01-02 15:04:05"),
			UNIX_ADD_TIME: s.time.UnixMilli(),
			Day:           20261230,
		}}
		if err := db.Create(&row).Error; err != nil {
			t.Fatalf("seed log %s: %v", s.id, err)
		}
	}

	type physicalRow struct {
		ReqUUID string `gorm:"column:req_uuid"`
		Rule    string `gorm:"column:rule"`
		Action  string `gorm:"column:action"`
	}
	var phys []physicalRow
	if err := db.Table(model.AccessLogTableName).
		Select("req_uuid, rule, action").
		Where("host_code = ?", e2eLogHost).
		Find(&phys).Error; err != nil {
		t.Fatalf("read physical log rows: %v", err)
	}
	physical := make(map[string]physicalRow, len(phys))
	for _, p := range phys {
		physical[p.ReqUUID] = p
	}
	if len(physical) != len(seeds) {
		t.Fatalf("physical row count = %d, want %d", len(physical), len(seeds))
	}

	// ru_RU: handler отдаёт локализованные rule/action и сырые поля для фильтров.
	ruPage := callLogI18nE2E(t, e2eLogBody(nil), "ru_RU")
	ruRows := e2eRowsByID(t, ruPage)
	for _, s := range seeds {
		row, ok := ruRows[s.id]
		if !ok {
			t.Fatalf("ru_RU response missing %s; got %d rows", s.id, len(ruRows))
		}
		rawRule := physical[s.id].Rule
		rawAction := physical[s.id].Action
		gotRule := e2eRowString(t, row, "rule")
		gotAction := e2eRowString(t, row, "action")
		if wantRule := i18n.RuleLabel("ru_RU", rawRule); gotRule != wantRule {
			t.Fatalf("%s ru rule = %q, want %q", s.id, gotRule, wantRule)
		}
		if wantAction := i18n.ActionLabel("ru_RU", rawAction); gotAction != wantAction {
			t.Fatalf("%s ru action = %q, want %q", s.id, gotAction, wantAction)
		}
		if got := e2eRowString(t, row, "rule_raw"); got != rawRule {
			t.Fatalf("%s rule_raw = %q, want %q", s.id, got, rawRule)
		}
		if got := e2eRowString(t, row, "action_raw"); got != rawAction {
			t.Fatalf("%s action_raw = %q, want %q", s.id, got, rawAction)
		}
		if got := e2eRowString(t, row, "action_code"); got != i18n.ActionCode(rawAction) {
			t.Fatalf("%s action_code = %q, want %q", s.id, got, i18n.ActionCode(rawAction))
		}
		switch s.id {
		case "req_i18n_e2e_sensitive":
			if gotRule != "Обнаружено стоп-слово: 我的词" {
				t.Fatalf("sensitive rule must keep user tail: %q", gotRule)
			}
			if hasHanInExtraTest(strings.ReplaceAll(gotRule, "我的词", "")) {
				t.Fatalf("sensitive rule translated prefix still has Han: %q", gotRule)
			}
		default:
			if hasHanInExtraTest(gotRule) || hasHanInExtraTest(gotAction) {
				t.Fatalf("%s ru rule/action still has Han: rule=%q action=%q", s.id, gotRule, gotAction)
			}
		}
	}
	if got := e2eRowString(t, ruRows["req_i18n_e2e_multi"], "rule"); !strings.Contains(got, "SQL-инъекция") || !strings.Contains(got, "Уязвимость обхода каталога") {
		t.Fatalf("multi rule ru translation unexpected: %q", got)
	}
	if got := e2eRowString(t, ruRows["req_i18n_e2e_custom"], "rule"); got != "Разрешено пользовательским правилом: my rule" {
		t.Fatalf("custom rule ru translation unexpected: %q", got)
	}
	if got := e2eRowString(t, ruRows["req_i18n_e2e_owasp"], "rule"); got != "OWASP:942100" {
		t.Fatalf("OWASP rule must stay as-is: %q", got)
	}
	if got := e2eRowString(t, ruRows["req_i18n_e2e_traversal"], "rule"); got != "Уязвимость обхода каталога" {
		t.Fatalf("traversal rule ru translation unexpected: %q", got)
	}
	if got := e2eRowString(t, ruRows["req_i18n_e2e_traversal"], "action"); got != "Блокировать" {
		t.Fatalf("block action ru translation unexpected: %q", got)
	}
	if got := e2eRowString(t, ruRows["req_i18n_e2e_custom"], "action"); got != "Пропускать" {
		t.Fatalf("allow action ru translation unexpected: %q", got)
	}

	// SQL-фильтр по локализованному/сырому правилу.
	traversalPage := callLogI18nE2E(t, e2eLogBody(map[string]interface{}{"rule": "目录穿越漏洞"}), "en_US")
	traversalRows := e2eRowsByID(t, traversalPage)
	assertE2EIDs(t, "rule=目录穿越漏洞", traversalRows, "req_i18n_e2e_traversal")
	if got := e2eRowString(t, traversalRows["req_i18n_e2e_traversal"], "rule"); got != "Directory traversal vulnerability" {
		t.Fatalf("en traversal rule = %q", got)
	}

	// Фильтр по сырому multi-правилу (с хвостовой запятой) находит эту запись.
	multiPage := callLogI18nE2E(t, e2eLogBody(map[string]interface{}{"rule": "SQL注入,目录穿越漏洞,"}), "ru_RU")
	multiRows := e2eRowsByID(t, multiPage)
	if _, ok := multiRows["req_i18n_e2e_multi"]; !ok {
		t.Fatalf("rule_raw multi filter missed req_i18n_e2e_multi: got %v", multiRows)
	}
	for _, unrelated := range []string{"req_i18n_e2e_sensitive", "req_i18n_e2e_custom", "req_i18n_e2e_owasp"} {
		if _, ok := multiRows[unrelated]; ok {
			t.Fatalf("rule_raw multi filter unexpectedly returned %s", unrelated)
		}
	}

	// Фильтр по сырому ACTION='阻止' возвращает только записи с исходным 阻止, не 放行.
	blockIDs := []string{"req_i18n_e2e_multi", "req_i18n_e2e_sensitive", "req_i18n_e2e_owasp", "req_i18n_e2e_traversal"}
	rawActionRows := e2eRowsByID(t, callLogI18nE2E(t, e2eLogBody(map[string]interface{}{"action": "阻止"}), "ru_RU"))
	assertE2EIDs(t, "action=阻止", rawActionRows, blockIDs...)
	for _, id := range blockIDs {
		if got := e2eRowString(t, rawActionRows[id], "action_raw"); got != "阻止" {
			t.Fatalf("%s action_raw = %q, want 阻止", id, got)
		}
	}
	for _, af := range []struct {
		name string
		body map[string]interface{}
	}{
		{"action_code=block", map[string]interface{}{"action_code": "block"}},
		{"action localized ru", map[string]interface{}{"action": i18n.ActionLabel("ru_RU", "阻止")}},
	} {
		rows := e2eRowsByID(t, callLogI18nE2E(t, e2eLogBody(af.body), "ru_RU"))
		assertE2EIDs(t, af.name, rows, blockIDs...)
	}

	// zh_CN и запрос без X-Lang: RULE/ACTION байт-в-байт как записано в SQLite.
	for _, lang := range []string{"zh_CN", ""} {
		page := callLogI18nE2E(t, e2eLogBody(nil), lang)
		rows := e2eRowsByID(t, page)
		for _, s := range seeds {
			row, ok := rows[s.id]
			if !ok {
				t.Fatalf("lang=%q response missing %s", lang, s.id)
			}
			if got := e2eRowString(t, row, "rule"); got != physical[s.id].Rule {
				t.Fatalf("lang=%q %s rule = %q, want physical %q", lang, s.id, got, physical[s.id].Rule)
			}
			if got := e2eRowString(t, row, "action"); got != physical[s.id].Action {
				t.Fatalf("lang=%q %s action = %q, want physical %q", lang, s.id, got, physical[s.id].Action)
			}
		}
		if got := e2eRowString(t, rows["req_i18n_e2e_multi"], "rule"); got != "SQL注入,目录穿越漏洞," {
			t.Fatalf("lang=%q multi rule lost trailing comma: %q", lang, got)
		}
	}
}
