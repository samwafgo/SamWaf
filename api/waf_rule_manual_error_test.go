package api

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/common/response"
	"SamWaf/model/spec"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	sqlite "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
)

func setupRuleApiTestDB(t *testing.T) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open memory sqlite: %v", err)
	}
	if err := db.AutoMigrate(&model.Rules{}); err != nil {
		t.Fatalf("automigrate Rules: %v", err)
	}

	origDB := global.GWAF_LOCAL_DB
	origChan := global.GWAF_CHAN_MSG
	global.GWAF_LOCAL_DB = db
	global.GWAF_CHAN_MSG = make(chan spec.ChanCommonHost, 8)
	t.Cleanup(func() {
		global.GWAF_LOCAL_DB = origDB
		global.GWAF_CHAN_MSG = origChan
	})
}

func postRuleApiJSON(t *testing.T, handler gin.HandlerFunc, payload interface{}) (int, []byte, response.Response) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/test", func(c *gin.Context) {
		c.Set("is_openapi", true)
		handler(c)
	})
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/test", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	raw := w.Body.Bytes()
	var resp response.Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("response is not single valid JSON: err=%v raw=%s", err, string(raw))
	}
	return w.Code, raw, resp
}

func buildManualRuleJSON(t *testing.T, ruleName, hostCode, ruleContent string) string {
	t.Helper()
	obj := map[string]interface{}{
		"is_manual_rule": "1",
		"rule_content":   ruleContent,
		"rule_base": map[string]interface{}{
			"rule_name":        ruleName,
			"rule_domain_code": hostCode,
			"salience":         10,
		},
	}
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal rule_json: %v", err)
	}
	return string(b)
}

func TestManualRuleAddAndEditReturnSingleJSONOnInvalidRuleName(t *testing.T) {
	setupRuleApiTestDB(t)
	ruleApi := &WafRuleAPi{}

	invalidContent := `rule ApiV1Allow01 "qa接口探测放行web api接口" salience 10 {
    when
        MF.URL.HasPrefix("/web/api/v1")
    then
        RF.AllowAll();
}`

	t.Run("AddApi invalid rule name returns single JSON", func(t *testing.T) {
		// 预先写入同站点同名规则，验证之前漏 return 时会拼接第二段“当前规则已存在”的场景
		global.GWAF_LOCAL_DB.Create(&model.Rules{
			BaseOrm:    baseorm.BaseOrm{Id: "id-existing"},
			HostCode:   "host-1",
			RuleCode:   "code-existing",
			RuleName:   "dup-name",
			RuleStatus: 1,
		})

		_, _, resp := postRuleApiJSON(t, ruleApi.AddApi, map[string]interface{}{
			"rule_json":      buildManualRuleJSON(t, "dup-name", "host-1", invalidContent),
			"is_manual_rule": 1,
			"rule_content":   invalidContent,
			"rule_code":      "code-new",
			"rule_status":    1,
		})
		if resp.Code != response.ERROR {
			t.Fatalf("expected error code %d, got %d", response.ERROR, resp.Code)
		}
		if !strings.Contains(resp.Msg, "R 开头") {
			t.Fatalf("expected R-prefix hint, got %q", resp.Msg)
		}
	})

	t.Run("ModifyRuleApi invalid rule name returns single JSON", func(t *testing.T) {
		_, _, resp := postRuleApiJSON(t, ruleApi.ModifyRuleApi, map[string]interface{}{
			"code":           "code-existing",
			"rule_json":      buildManualRuleJSON(t, "dup-name", "host-1", invalidContent),
			"is_manual_rule": 1,
			"rule_content":   invalidContent,
			"rule_status":    1,
		})
		if resp.Code != response.ERROR {
			t.Fatalf("expected error code %d, got %d", response.ERROR, resp.Code)
		}
		if !strings.Contains(resp.Msg, "R 开头") {
			t.Fatalf("expected R-prefix hint, got %q", resp.Msg)
		}
	})

	t.Run("ModifyRuleApi missing rule returns single JSON", func(t *testing.T) {
		_, _, resp := postRuleApiJSON(t, ruleApi.ModifyRuleApi, map[string]interface{}{
			"code":           "not-exist-code",
			"rule_json":      buildManualRuleJSON(t, "any", "host-1", invalidContent),
			"is_manual_rule": 1,
			"rule_content":   invalidContent,
			"rule_status":    1,
		})
		if resp.Code != response.ERROR || resp.Msg != "规则不存在" {
			t.Fatalf("expected 规则不存在, got code=%d msg=%q", resp.Code, resp.Msg)
		}
	})

	t.Run("ModifyRuleApi duplicate name check ignores deleted and surfaces safe error", func(t *testing.T) {
		global.GWAF_LOCAL_DB.Create(&model.Rules{
			BaseOrm:    baseorm.BaseOrm{Id: "id-deleted"},
			HostCode:   "host-1",
			RuleCode:   "code-deleted",
			RuleName:   "deleted-name",
			RuleStatus: 999,
		})
		global.GWAF_LOCAL_DB.Create(&model.Rules{
			BaseOrm:    baseorm.BaseOrm{Id: "id-active-2"},
			HostCode:   "host-1",
			RuleCode:   "code-active-2",
			RuleName:   "active-2",
			RuleStatus: 1,
		})

		validContentForActive2 := `rule Rcodeactive2 "active-2" salience 10 {
    when
        MF.URL.HasPrefix("/web/api/v1")
    then
        RF.AllowAll();
}`
		// 改名为已软删除规则的名称应允许
		_, _, respOK := postRuleApiJSON(t, ruleApi.ModifyRuleApi, map[string]interface{}{
			"code":           "code-active-2",
			"rule_json":      buildManualRuleJSON(t, "deleted-name", "host-1", validContentForActive2),
			"is_manual_rule": 1,
			"rule_content":   validContentForActive2,
			"rule_status":    1,
		})
		if respOK.Code != response.SUCCESS {
			t.Fatalf("expected success when colliding only with soft-deleted rule, got code=%d msg=%q", respOK.Code, respOK.Msg)
		}

		// 改名为同站点另一条有效规则的名称应返回明确业务提示
		_, _, respDup := postRuleApiJSON(t, ruleApi.ModifyRuleApi, map[string]interface{}{
			"code":           "code-active-2",
			"rule_json":      buildManualRuleJSON(t, "dup-name", "host-1", validContentForActive2),
			"is_manual_rule": 1,
			"rule_content":   validContentForActive2,
			"rule_status":    1,
		})
		if respDup.Code != response.ERROR || respDup.Msg != "当前规则名称已经存在" {
			t.Fatalf("expected 当前规则名称已经存在, got code=%d msg=%q", respDup.Code, respDup.Msg)
		}
	})
}

func TestManualRuleAddRejectsNormalizedDuplicateRuleCode(t *testing.T) {
	setupRuleApiTestDB(t)
	ruleApi := &WafRuleAPi{}

	// 存量规则的 rule_code 为带横杠 UUID
	global.GWAF_LOCAL_DB.Create(&model.Rules{
		BaseOrm:    baseorm.BaseOrm{Id: "id-orig-uuid"},
		HostCode:   "host-1",
		RuleCode:   "c85a4f23-992a-4f6b-8f29-a01f9d7b35f0",
		RuleName:   "orig-rule",
		RuleStatus: 1,
	})

	// 手工新建时复用旧规则的无横杠 R<uuid> 标识，必须被拦截
	dupContent := `rule Rc85a4f23992a4f6b8f29a01f9d7b35f0 "new-rule-name" salience 10 {
    when
        MF.URL.Contains("/industry.html?") == true
    then
        RF.Ban(60);
}`
	_, _, resp := postRuleApiJSON(t, ruleApi.AddApi, map[string]interface{}{
		"rule_json":      buildManualRuleJSON(t, "new-rule-name", "host-1", dupContent),
		"is_manual_rule": 1,
		"rule_content":   dupContent,
		"rule_code":      "c85a4f23992a4f6b8f29a01f9d7b35f0",
		"rule_status":    1,
	})
	if resp.Code != response.ERROR {
		t.Fatalf("expected normalized duplicate rule_code to be rejected, got code=%d msg=%q", resp.Code, resp.Msg)
	}
	if !strings.Contains(resp.Msg, "已存在") {
		t.Fatalf("expected duplicate code hint, got %q", resp.Msg)
	}
}
