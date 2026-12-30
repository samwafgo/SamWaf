package api

import (
	"SamWaf/common/i18n"
	"SamWaf/common/queue"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/request"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	sqlite "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type i18nPlainResponse struct {
	Code int             `json:"code"`
	Data json.RawMessage `json:"data"`
	Msg  string          `json:"msg"`
}

func callI18nHandler(t *testing.T, method, target string, body interface{}, lang string, handler func(*gin.Context)) i18nPlainResponse {
	t.Helper()
	gin.SetMode(gin.TestMode)
	var req *http.Request
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		req = httptest.NewRequest(method, target, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	if lang != "" {
		req.Header.Set("X-Lang", lang)
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = req
	c.Set("is_openapi", true)
	handler(c)
	var resp i18nPlainResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%s %s: invalid JSON response %q: %v", method, target, rec.Body.String(), err)
	}
	if resp.Code != 0 {
		t.Fatalf("%s %s (%s): code=%d msg=%q body=%s", method, target, lang, resp.Code, resp.Msg, rec.Body.String())
	}
	if lang != "" && lang != "zh_CN" && hasHanRune(resp.Msg) {
		t.Fatalf("%s %s (%s): msg still has Han: %q", method, target, lang, resp.Msg)
	}
	return resp
}

func setupI18nHandlerDB(t *testing.T, models ...interface{}) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "core.db")), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if len(models) > 0 {
		if err := db.AutoMigrate(models...); err != nil {
			t.Fatalf("automigrate: %v", err)
		}
	}
	prevDB := global.GWAF_LOCAL_DB
	prevTenant := global.GWAF_TENANT_ID
	prevUser := global.GWAF_USER_CODE
	global.GWAF_LOCAL_DB = db
	global.GWAF_TENANT_ID = "SamWafCom"
	global.GWAF_USER_CODE = "i18n-test-user"
	t.Cleanup(func() {
		global.GWAF_LOCAL_DB = prevDB
		global.GWAF_TENANT_ID = prevTenant
		global.GWAF_USER_CODE = prevUser
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func parseI18nPageRows(t *testing.T, data json.RawMessage) ([]map[string]interface{}, int64, int, int) {
	t.Helper()
	var page struct {
		List      []map[string]interface{} `json:"list"`
		Total     int64                    `json:"total"`
		PageIndex int                      `json:"pageIndex"`
		PageSize  int                      `json:"pageSize"`
	}
	if err := json.Unmarshal(data, &page); err != nil {
		t.Fatalf("decode page result %s: %v", string(data), err)
	}
	return page.List, page.Total, page.PageIndex, page.PageSize
}

func i18nRowsByID(t *testing.T, rows []map[string]interface{}) map[string]map[string]interface{} {
	t.Helper()
	out := make(map[string]map[string]interface{}, len(rows))
	for _, row := range rows {
		id, _ := row["id"].(string)
		if id == "" {
			t.Fatalf("row without id: %+v", row)
		}
		out[id] = row
	}
	return out
}

func i18nString(t *testing.T, row map[string]interface{}, key string) string {
	t.Helper()
	v, ok := row[key].(string)
	if !ok {
		t.Fatalf("field %q not string in %+v", key, row)
	}
	return v
}

func i18nNumber(t *testing.T, row map[string]interface{}, key string) float64 {
	t.Helper()
	v, ok := row[key].(float64)
	if !ok {
		t.Fatalf("field %q not number in %+v", key, row)
	}
	return v
}

func TestSystemConfigGetListApiI18nHandler(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.SystemConfig{})
	const (
		normalItem   = "record_max_req_body_length"
		normalRemark = "记录请求最大报文"
		secretItem   = "gpt_token"
		secretRemark = "GPT远程授权密钥"
		secretValue  = "sk-i18n-test-secret"
	)
	rows := []model.SystemConfig{
		{
			BaseOrm: baseorm.BaseOrm{Id: "sys-normal", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
			Item:    normalItem, Value: "1024", Remarks: normalRemark, IsSystem: "1", ItemClass: "record", ItemType: "string",
		},
		{
			BaseOrm: baseorm.BaseOrm{Id: "sys-secret", USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
			Item:    secretItem, Value: secretValue, Remarks: secretRemark, IsSystem: "0", ItemClass: "gpt", ItemType: "string",
		},
	}
	if err := db.Create(&rows).Error; err != nil {
		t.Fatalf("seed system configs: %v", err)
	}

	reqBody := map[string]interface{}{"pageIndex": 1, "pageSize": 10}
	req := request.WafSystemConfigSearchReq{}
	req.PageIndex, req.PageSize = 1, 10
	api := &WafSystemConfigApi{}

	zhResp := callI18nHandler(t, http.MethodPost, "/api/v1/systemconfig/list", reqBody, "", api.GetListApi)
	zhRows, zhTotal, zhIndex, zhSize := parseI18nPageRows(t, zhResp.Data)
	if zhTotal != 2 || zhIndex != 1 || zhSize != 10 || len(zhRows) != 2 {
		t.Fatalf("zh page metadata unexpected: total=%d index=%d size=%d len=%d", zhTotal, zhIndex, zhSize, len(zhRows))
	}
	zhByID := i18nRowsByID(t, zhRows)
	if got := i18nString(t, zhByID["sys-normal"], "remarks"); got != normalRemark {
		t.Fatalf("zh normal remarks = %q, want %q", got, normalRemark)
	}
	if got := i18nString(t, zhByID["sys-normal"], "value"); got != "1024" {
		t.Fatalf("zh normal value = %q", got)
	}
	if got := i18nString(t, zhByID["sys-secret"], "remarks"); got != secretRemark {
		t.Fatalf("zh secret remarks = %q, want %q", got, secretRemark)
	}
	if got := i18nString(t, zhByID["sys-secret"], "value"); got != "" {
		t.Fatalf("zh secret value must be masked, got %q", got)
	}
	if zhByID["sys-secret"]["is_sensitive"] != true || zhByID["sys-secret"]["has_value"] != true {
		t.Fatalf("zh secret flags unexpected: %+v", zhByID["sys-secret"])
	}

	for _, lang := range []string{"en_US", "ru_RU"} {
		resp := callI18nHandler(t, http.MethodPost, "/api/v1/systemconfig/list", reqBody, lang, api.GetListApi)
		list, total, index, size := parseI18nPageRows(t, resp.Data)
		if total != zhTotal || index != zhIndex || size != zhSize || len(list) != len(zhRows) {
			t.Fatalf("%s page metadata changed: total=%d index=%d size=%d len=%d", lang, total, index, size, len(list))
		}
		byID := i18nRowsByID(t, list)
		for id, zhRow := range zhByID {
			gotRow := byID[id]
			zhRemarks := i18nString(t, zhRow, "remarks")
			wantRemarks := i18n.SystemConfigRemark(lang, i18nString(t, zhRow, "item"), zhRemarks)
			gotRemarks := i18nString(t, gotRow, "remarks")
			if gotRemarks != wantRemarks || hasHanRune(gotRemarks) {
				t.Fatalf("%s %s remarks = %q, want %q (no Han)", lang, id, gotRemarks, wantRemarks)
			}
			for _, key := range []string{"item", "item_class", "is_system", "item_type", "value", "is_sensitive", "has_value"} {
				if !reflect.DeepEqual(gotRow[key], zhRow[key]) {
					t.Fatalf("%s %s field %s changed: got %v want %v", lang, id, key, gotRow[key], zhRow[key])
				}
			}
			if id == "sys-secret" {
				if gotRow["value"] != "" || gotRow["is_sensitive"] != true || gotRow["has_value"] != true {
					t.Fatalf("%s secret masking changed: %+v", lang, gotRow)
				}
			}
			if id == "sys-normal" {
				if gotRow["value"] != "1024" || gotRow["is_sensitive"] != false || gotRow["has_value"] != false {
					t.Fatalf("%s normal item changed: %+v", lang, gotRow)
				}
			}
		}
	}

	// Сервисный слайс не мутирован: прямой вызов возвращает исходные китайские remarks и открытое значение секрета.
	beans, total, err := wafSystemConfigService.GetListApi(req)
	if err != nil || total != 2 || len(beans) != 2 {
		t.Fatalf("service.GetListApi after handler: total=%d len=%d err=%v", total, len(beans), err)
	}
	seen := map[string]model.SystemConfig{}
	for _, b := range beans {
		seen[b.Item] = b
	}
	if got := seen[normalItem].Remarks; got != normalRemark {
		t.Fatalf("service remarks mutated: %q, want %q", got, normalRemark)
	}
	if got := seen[secretItem].Remarks; got != secretRemark {
		t.Fatalf("service secret remarks mutated: %q, want %q", got, secretRemark)
	}
	if got := seen[secretItem].Value; got != secretValue {
		t.Fatalf("service secret value mutated: %q, want %q", got, secretValue)
	}
}

func TestTaskGetListAndDetailApiI18nHandler(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.Task{})
	const (
		builtin1 = "每1秒执行qps清空"
		builtin2 = "每1秒重置QPS数据"
		custom   = "我的自定义任务"
	)
	tasks := []model.Task{
		{BaseOrm: baseorm.BaseOrm{Id: "task-b1"}, TaskName: builtin1, TaskUnit: "second", TaskValue: 1, TaskAt: "", TaskMethod: "ClearQps", TaskDaysOfTheWeek: ""},
		{BaseOrm: baseorm.BaseOrm{Id: "task-b2"}, TaskName: builtin2, TaskUnit: "second", TaskValue: 1, TaskAt: "", TaskMethod: "ResetQps", TaskDaysOfTheWeek: ""},
		{BaseOrm: baseorm.BaseOrm{Id: "task-c1"}, TaskName: custom, TaskUnit: "hour", TaskValue: 5, TaskAt: "03:00", TaskMethod: "CustomJob", TaskDaysOfTheWeek: "1,2"},
	}
	if err := db.Create(&tasks).Error; err != nil {
		t.Fatalf("seed tasks: %v", err)
	}
	api := &WafTaskApi{}
	reqBody := map[string]interface{}{"pageIndex": 1, "pageSize": 10}

	zhResp := callI18nHandler(t, http.MethodPost, "/api/v1/wafhost/task/list", reqBody, "", api.GetListApi)
	zhRows, zhTotal, zhIndex, zhSize := parseI18nPageRows(t, zhResp.Data)
	if zhTotal != 3 || zhIndex != 1 || zhSize != 10 || len(zhRows) != 3 {
		t.Fatalf("zh task page metadata unexpected: total=%d index=%d size=%d len=%d", zhTotal, zhIndex, zhSize, len(zhRows))
	}
	zhByID := i18nRowsByID(t, zhRows)
	for id, want := range map[string]string{"task-b1": builtin1, "task-b2": builtin2, "task-c1": custom} {
		if got := i18nString(t, zhByID[id], "task_name"); got != want {
			t.Fatalf("zh %s task_name = %q, want %q", id, got, want)
		}
	}

	for _, lang := range []string{"en_US", "ru_RU"} {
		resp := callI18nHandler(t, http.MethodPost, "/api/v1/wafhost/task/list", reqBody, lang, api.GetListApi)
		list, total, index, size := parseI18nPageRows(t, resp.Data)
		if total != zhTotal || index != zhIndex || size != zhSize {
			t.Fatalf("%s task page metadata changed", lang)
		}
		byID := i18nRowsByID(t, list)
		for id, zhRow := range zhByID {
			gotRow := byID[id]
			zhName := i18nString(t, zhRow, "task_name")
			wantName := i18n.TaskName(lang, zhName)
			if got := i18nString(t, gotRow, "task_name"); got != wantName {
				t.Fatalf("%s %s task_name = %q, want %q", lang, id, got, wantName)
			}
			if id == "task-c1" {
				if got := i18nString(t, gotRow, "task_name"); got != custom || !hasHanRune(got) {
					t.Fatalf("%s custom task_name must stay original, got %q", lang, got)
				}
			} else if hasHanRune(i18nString(t, gotRow, "task_name")) {
				t.Fatalf("%s %s built-in task_name still Han: %q", lang, id, gotRow["task_name"])
			}
			for _, key := range []string{"task_method", "task_value", "task_unit", "task_at", "task_days_of_the_week"} {
				if !reflect.DeepEqual(gotRow[key], zhRow[key]) {
					t.Fatalf("%s %s field %s changed: got %v want %v", lang, id, key, gotRow[key], zhRow[key])
				}
			}

			detailResp := callI18nHandler(t, http.MethodGet, "/api/v1/wafhost/task/detail?id="+id, nil, lang, api.GetDetailApi)
			var detail map[string]interface{}
			if err := json.Unmarshal(detailResp.Data, &detail); err != nil {
				t.Fatalf("%s detail decode: %v", lang, err)
			}
			if got := i18nString(t, detail, "task_name"); got != wantName {
				t.Fatalf("%s detail %s task_name = %q, want %q", lang, id, got, wantName)
			}
			for _, key := range []string{"task_method", "task_value", "task_unit", "task_at", "task_days_of_the_week"} {
				if !reflect.DeepEqual(detail[key], zhRow[key]) {
					t.Fatalf("%s detail %s field %s changed", lang, id, key)
				}
			}
		}
	}
}

func TestSslConfigApisI18nHandler(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.SslConfig{}, &model.Hosts{})
	now := time.Now()
	validTo := now.Add(5*24*time.Hour + 13*time.Hour)
	expiredTo := now.Add(-time.Hour)
	configs := []model.SslConfig{
		{BaseOrm: baseorm.BaseOrm{Id: "cfg-valid"}, SerialNo: "SN-VALID", Domains: "valid.example.com", ValidTo: customtype.JsonTime(validTo)},
		{BaseOrm: baseorm.BaseOrm{Id: "cfg-expired"}, SerialNo: "SN-EXPIRED", Domains: "expired.example.com", ValidTo: customtype.JsonTime(expiredTo)},
		{BaseOrm: baseorm.BaseOrm{Id: "cfg-zero"}, SerialNo: "SN-ZERO", Domains: "zero.example.com"},
	}
	if err := db.Create(&configs).Error; err != nil {
		t.Fatalf("seed ssl configs: %v", err)
	}
	api := &WafSslConfigApi{}
	reqBody := map[string]interface{}{"pageIndex": 1, "pageSize": 10}

	zhResp := callI18nHandler(t, http.MethodPost, "/api/v1/sslconfig/list", reqBody, "", api.GetSslConfigListApi)
	zhRows, zhTotal, zhIndex, zhSize := parseI18nPageRows(t, zhResp.Data)
	if zhTotal != 3 || zhIndex != 1 || zhSize != 10 || len(zhRows) != 3 {
		t.Fatalf("zh sslconfig page metadata unexpected: total=%d index=%d size=%d len=%d", zhTotal, zhIndex, zhSize, len(zhRows))
	}
	zhByID := i18nRowsByID(t, zhRows)
	if got := i18nNumber(t, zhByID["cfg-valid"], "days_left"); got != 5 {
		t.Fatalf("zh valid days_left = %v, want 5", got)
	}
	if _, ok := zhByID["cfg-zero"]["days_left"]; ok {
		t.Fatalf("zh zero row must omit days_left: %+v", zhByID["cfg-zero"])
	}
	if got := i18nNumber(t, zhByID["cfg-expired"], "days_left"); got != -1 {
		t.Fatalf("zh expired days_left = %v, want -1", got)
	}

	zhDetail := map[string]map[string]interface{}{}
	for _, id := range []string{"cfg-valid", "cfg-expired", "cfg-zero"} {
		resp := callI18nHandler(t, http.MethodGet, "/api/v1/sslconfig/detail?id="+id, nil, "", api.GetSslConfigDetailApi)
		var detail map[string]interface{}
		if err := json.Unmarshal(resp.Data, &detail); err != nil {
			t.Fatalf("zh detail %s decode: %v", id, err)
		}
		zhDetail[id] = detail
	}

	for _, lang := range []string{"en_US", "ru_RU"} {
		resp := callI18nHandler(t, http.MethodPost, "/api/v1/sslconfig/list", reqBody, lang, api.GetSslConfigListApi)
		list, total, index, size := parseI18nPageRows(t, resp.Data)
		if total != zhTotal || index != zhIndex || size != zhSize || len(list) != len(zhRows) {
			t.Fatalf("%s sslconfig page metadata changed", lang)
		}
		byID := i18nRowsByID(t, list)
		for id, zhRow := range zhByID {
			gotRow := byID[id]
			zhInfo := i18nString(t, zhRow, "expiration_info")
			wantInfo := i18n.SSLStatus(lang, zhInfo)
			if gotInfo := i18nString(t, gotRow, "expiration_info"); gotInfo != wantInfo || hasHanRune(gotInfo) {
				t.Fatalf("%s list %s expiration_info = %q, want %q (no Han)", lang, id, gotInfo, wantInfo)
			}
			for _, key := range []string{"serial_no", "domains", "valid_to", "days_left"} {
				if !reflect.DeepEqual(gotRow[key], zhRow[key]) {
					t.Fatalf("%s list %s field %s changed: got %v want %v", lang, id, key, gotRow[key], zhRow[key])
				}
			}
			if id == "cfg-valid" && gotRow["days_left"] != float64(5) {
				t.Fatalf("%s list cfg-valid days_left = %v, want 5", lang, gotRow["days_left"])
			}
			if id == "cfg-expired" && gotRow["days_left"] != float64(-1) {
				t.Fatalf("%s list cfg-expired days_left = %v, want -1", lang, gotRow["days_left"])
			}
			if id == "cfg-zero" {
				if _, ok := gotRow["days_left"]; ok {
					t.Fatalf("%s list cfg-zero must omit days_left: %+v", lang, gotRow)
				}
			}
		}

		for _, id := range []string{"cfg-valid", "cfg-expired", "cfg-zero"} {
			dResp := callI18nHandler(t, http.MethodGet, "/api/v1/sslconfig/detail?id="+id, nil, lang, api.GetSslConfigDetailApi)
			var detail map[string]interface{}
			if err := json.Unmarshal(dResp.Data, &detail); err != nil {
				t.Fatalf("%s detail %s decode: %v", lang, id, err)
			}
			zhDetailRow := zhDetail[id]
			zhInfo := i18nString(t, zhDetailRow, "expiration_info")
			wantInfo := i18n.SSLStatus(lang, zhInfo)
			if gotInfo := i18nString(t, detail, "expiration_info"); gotInfo != wantInfo || hasHanRune(gotInfo) {
				t.Fatalf("%s detail %s expiration_info = %q, want %q (no Han)", lang, id, gotInfo, wantInfo)
			}
			for _, key := range []string{"serial_no", "domains", "valid_to", "days_left"} {
				if !reflect.DeepEqual(detail[key], zhDetailRow[key]) {
					t.Fatalf("%s detail %s field %s changed: got %v want %v", lang, id, key, detail[key], zhDetailRow[key])
				}
			}
			if id == "cfg-valid" && detail["days_left"] != float64(5) {
				t.Fatalf("%s detail cfg-valid days_left = %v, want 5", lang, detail["days_left"])
			}
			if id == "cfg-expired" && detail["days_left"] != float64(-1) {
				t.Fatalf("%s detail cfg-expired days_left = %v, want -1", lang, detail["days_left"])
			}
			if id == "cfg-zero" {
				if _, ok := detail["days_left"]; ok {
					t.Fatalf("%s detail cfg-zero must omit days_left: %+v", lang, detail)
				}
			}
		}
	}
}

func TestSslExpireApisI18nHandler(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.SslExpire{})
	validTo := time.Now().Add(5*24*time.Hour + 13*time.Hour)
	const (
		visitZh  = "无法连接到主机 example.com:443"
		statusZh = "证书异常"
	)
	rows := []model.SslExpire{
		{BaseOrm: baseorm.BaseOrm{Id: "exp-valid"}, Domain: "example.com", Port: 443, ValidTo: customtype.JsonTime(validTo), VisitLog: visitZh, Status: statusZh},
		{BaseOrm: baseorm.BaseOrm{Id: "exp-zero"}, Domain: "zero.example.com", Port: 443, VisitLog: visitZh, Status: "未检测"},
	}
	if err := db.Create(&rows).Error; err != nil {
		t.Fatalf("seed ssl expire: %v", err)
	}
	api := &WafSslExpireApi{}
	reqBody := map[string]interface{}{"pageIndex": 1, "pageSize": 10}

	zhResp := callI18nHandler(t, http.MethodPost, "/api/v1/wafhost/sslexpire/list", reqBody, "", api.GetListApi)
	zhRows, zhTotal, zhIndex, zhSize := parseI18nPageRows(t, zhResp.Data)
	if zhTotal != 2 || zhIndex != 1 || zhSize != 10 || len(zhRows) != 2 {
		t.Fatalf("zh sslexpire page metadata unexpected: total=%d index=%d size=%d len=%d", zhTotal, zhIndex, zhSize, len(zhRows))
	}
	zhByID := i18nRowsByID(t, zhRows)
	if got := i18nString(t, zhByID["exp-valid"], "visit_log"); got != visitZh {
		t.Fatalf("zh visit_log = %q, want %q", got, visitZh)
	}
	if got := i18nString(t, zhByID["exp-valid"], "status"); got != statusZh {
		t.Fatalf("zh status = %q, want %q", got, statusZh)
	}
	if got := i18nNumber(t, zhByID["exp-valid"], "days_left"); got != 5 {
		t.Fatalf("zh exp-valid days_left = %v, want 5", got)
	}
	if _, ok := zhByID["exp-zero"]["days_left"]; ok {
		t.Fatalf("zh exp-zero must omit days_left: %+v", zhByID["exp-zero"])
	}

	zhDetails := map[string]map[string]interface{}{}
	for _, id := range []string{"exp-valid", "exp-zero"} {
		resp := callI18nHandler(t, http.MethodGet, "/api/v1/wafhost/sslexpire/detail?id="+id, nil, "", api.GetDetailApi)
		var detail map[string]interface{}
		if err := json.Unmarshal(resp.Data, &detail); err != nil {
			t.Fatalf("zh expire detail %s decode: %v", id, err)
		}
		zhDetails[id] = detail
	}

	for _, lang := range []string{"en_US", "ru_RU"} {
		resp := callI18nHandler(t, http.MethodPost, "/api/v1/wafhost/sslexpire/list", reqBody, lang, api.GetListApi)
		list, total, index, size := parseI18nPageRows(t, resp.Data)
		if total != zhTotal || index != zhIndex || size != zhSize || len(list) != len(zhRows) {
			t.Fatalf("%s sslexpire page metadata changed", lang)
		}
		byID := i18nRowsByID(t, list)
		for id, zhRow := range zhByID {
			gotRow := byID[id]
			for _, key := range []string{"visit_log", "status"} {
				zhVal := i18nString(t, zhRow, key)
				want := i18n.SSLStatus(lang, zhVal)
				got := i18nString(t, gotRow, key)
				if got != want || hasHanRune(got) {
					t.Fatalf("%s list %s %s = %q, want %q (no Han)", lang, id, key, got, want)
				}
			}
			zhInfo := i18nString(t, zhRow, "expiration_info")
			wantInfo := i18n.SSLStatus(lang, zhInfo)
			if gotInfo := i18nString(t, gotRow, "expiration_info"); gotInfo != wantInfo || hasHanRune(gotInfo) {
				t.Fatalf("%s list %s expiration_info = %q, want %q (no Han)", lang, id, gotInfo, wantInfo)
			}
			for _, key := range []string{"domain", "port", "valid_to", "expiration_day", "days_left"} {
				if !reflect.DeepEqual(gotRow[key], zhRow[key]) {
					t.Fatalf("%s list %s field %s changed: got %v want %v", lang, id, key, gotRow[key], zhRow[key])
				}
			}
			if id == "exp-valid" && gotRow["days_left"] != float64(5) {
				t.Fatalf("%s list exp-valid days_left = %v, want 5", lang, gotRow["days_left"])
			}
			if id == "exp-zero" {
				if _, ok := gotRow["days_left"]; ok {
					t.Fatalf("%s list exp-zero must omit days_left: %+v", lang, gotRow)
				}
			}

			dResp := callI18nHandler(t, http.MethodGet, "/api/v1/wafhost/sslexpire/detail?id="+id, nil, lang, api.GetDetailApi)
			var detail map[string]interface{}
			if err := json.Unmarshal(dResp.Data, &detail); err != nil {
				t.Fatalf("%s expire detail %s decode: %v", lang, id, err)
			}
			zhDetail := zhDetails[id]
			for _, key := range []string{"visit_log", "status"} {
				zhVal := i18nString(t, zhDetail, key)
				want := i18n.SSLStatus(lang, zhVal)
				got := i18nString(t, detail, key)
				if got != want || hasHanRune(got) {
					t.Fatalf("%s detail %s %s = %q, want %q (no Han)", lang, id, key, got, want)
				}
			}
			detailZhInfo := i18nString(t, zhDetail, "expiration_info")
			detailWantInfo := i18n.SSLStatus(lang, detailZhInfo)
			if gotInfo := i18nString(t, detail, "expiration_info"); gotInfo != detailWantInfo || hasHanRune(gotInfo) {
				t.Fatalf("%s detail %s expiration_info = %q, want %q (no Han)", lang, id, gotInfo, detailWantInfo)
			}
			for _, key := range []string{"domain", "port", "valid_to", "expiration_day", "days_left"} {
				if !reflect.DeepEqual(detail[key], zhDetail[key]) {
					t.Fatalf("%s detail %s field %s changed: got %v want %v", lang, id, key, detail[key], zhDetail[key])
				}
			}
			if id == "exp-valid" && detail["days_left"] != float64(5) {
				t.Fatalf("%s detail exp-valid days_left = %v, want 5", lang, detail["days_left"])
			}
			if id == "exp-zero" {
				if _, ok := detail["days_left"]; ok {
					t.Fatalf("%s detail exp-zero must omit days_left: %+v", lang, detail)
				}
			}
		}
	}
}

func TestStatRuntimeSysinfoApiI18nHandler(t *testing.T) {
	oldDB := global.GQEQUE_DB
	oldLog := global.GQEQUE_LOG_DB
	oldStats := global.GQEQUE_STATS_DB
	oldMsg := global.GQEQUE_MESSAGE_DB
	oldStart := global.GWAF_RUNTIME_PROCESS_START_TIME
	global.GQEQUE_DB = queue.NewQueue()
	global.GQEQUE_LOG_DB = queue.NewQueue()
	global.GQEQUE_STATS_DB = queue.NewQueue()
	global.GQEQUE_MESSAGE_DB = queue.NewQueue()
	global.GWAF_RUNTIME_PROCESS_START_TIME = time.Now().Add(-2*time.Hour - 3*time.Minute - 4*time.Second)
	t.Cleanup(func() {
		global.GQEQUE_DB = oldDB
		global.GQEQUE_LOG_DB = oldLog
		global.GQEQUE_STATS_DB = oldStats
		global.GQEQUE_MESSAGE_DB = oldMsg
		global.GWAF_RUNTIME_PROCESS_START_TIME = oldStart
	})

	raw := wafStatService.StatHomeRumtimeSysinfo()
	api := &WafStatApi{}

	parseMetrics := func(data json.RawMessage) (map[string]string, []string) {
		t.Helper()
		var list []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal(data, &list); err != nil {
			t.Fatalf("decode metrics %s: %v", string(data), err)
		}
		out := make(map[string]string, len(list))
		names := make([]string, 0, len(list))
		for _, item := range list {
			out[item.Name] = item.Value
			names = append(names, item.Name)
		}
		return out, names
	}

	zhResp := callI18nHandler(t, http.MethodGet, "/api/v1/statrumtimesysinfo", nil, "", api.StatRumtimeSysinfoApi)
	zhMap, zhNames := parseMetrics(zhResp.Data)
	if len(zhMap) != len(raw) {
		t.Fatalf("zh metric count = %d, want %d", len(zhMap), len(raw))
	}
	for _, item := range raw {
		if _, ok := zhMap[item.Name]; !ok {
			t.Fatalf("zh metrics missing raw name %q; names=%v", item.Name, zhNames)
		}
	}
	if v := zhMap["系统已运行时长"]; !strings.Contains(v, "天") || !strings.Contains(v, "时") {
		t.Fatalf("zh system uptime not raw Chinese: %q", v)
	}
	if v := zhMap["程序已运行时长"]; !strings.Contains(v, "天") || !strings.Contains(v, "时") {
		t.Fatalf("zh program uptime not raw Chinese: %q", v)
	}
	zhQueue := zhMap["当前队列数"]
	if !strings.Contains(zhQueue, "主数据") || !strings.Contains(zhQueue, "日志数据") {
		t.Fatalf("zh queue metric not raw Chinese: %q", zhQueue)
	}

	digitRe := regexp.MustCompile(`\d+`)
	for _, lang := range []string{"en_US", "ru_RU"} {
		resp := callI18nHandler(t, http.MethodGet, "/api/v1/statrumtimesysinfo", nil, lang, api.StatRumtimeSysinfoApi)
		gotMap, _ := parseMetrics(resp.Data)
		for _, item := range raw {
			wantName := i18n.RuntimeMetricName(lang, item.Name)
			if wantName == item.Name || hasHanRune(wantName) {
				t.Fatalf("%s metric name not translated: raw=%q localized=%q", lang, item.Name, wantName)
			}
			gotVal, ok := gotMap[wantName]
			if !ok {
				t.Fatalf("%s metric %q (raw %q) missing from response %v", lang, wantName, item.Name, gotMap)
			}
			switch item.Name {
			case "Win7内核":
				if hasHanRune(gotVal) || (gotVal != "Yes" && gotVal != "No" && gotVal != "Да" && gotVal != "Нет") {
					t.Fatalf("%s Win7 kernel value = %q", lang, gotVal)
				}
			case "系统已运行时长", "程序已运行时长":
				if hasHanRune(gotVal) {
					t.Fatalf("%s uptime value still has Han: %q", lang, gotVal)
				}
				if lang == "en_US" {
					for _, token := range []string{" d ", " h ", " min ", " s"} {
						if !strings.Contains(gotVal, token) {
							t.Fatalf("en uptime value missing token %q: %q", token, gotVal)
						}
					}
				} else {
					for _, token := range []string{" дн. ", " ч ", " мин ", " с"} {
						if !strings.Contains(gotVal, token) {
							t.Fatalf("ru uptime value missing token %q: %q", token, gotVal)
						}
					}
				}
			case "当前队列数":
				if hasHanRune(gotVal) {
					t.Fatalf("%s queue metric still has Han: %q", lang, gotVal)
				}
				if wantDigits, gotDigits := digitRe.FindAllString(zhQueue, -1), digitRe.FindAllString(gotVal, -1); !reflect.DeepEqual(gotDigits, wantDigits) {
					t.Fatalf("%s queue digits changed: got %v want %v (value %q)", lang, gotDigits, wantDigits, gotVal)
				}
			case "运行环境":
				if hasHanRune(gotVal) {
					t.Fatalf("%s runtime env still has Han: %q", lang, gotVal)
				}
			case "Goroutine数量", "当前QPS":
				if gotVal != zhMap[item.Name] {
					t.Fatalf("%s %s value changed: got %q want %q", lang, item.Name, gotVal, zhMap[item.Name])
				}
			}
		}
	}
}

func TestConfigBackupSummaryApiI18nHandler(t *testing.T) {
	setupI18nHandlerDB(t, &model.SystemConfig{})
	oldVersion := global.GWAF_RELEASE_VERSION
	global.GWAF_RELEASE_VERSION = "v-test-1.2.3"
	t.Cleanup(func() { global.GWAF_RELEASE_VERSION = oldVersion })

	api := &WafConfigBackupApi{}
	type summaryData struct {
		SamWafVersion string `json:"samwaf_version"`
		Groups        []struct {
			ID    string `json:"id"`
			Title string `json:"title"`
		} `json:"groups"`
		Modules []struct {
			Key  string `json:"key"`
			Name string `json:"name"`
		} `json:"modules"`
		ExcludedCategories []struct {
			Title   string `json:"title"`
			Summary string `json:"summary"`
			Reason  string `json:"reason"`
		} `json:"excluded_categories"`
	}
	parse := func(data json.RawMessage) summaryData {
		t.Helper()
		var out summaryData
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("decode backup summary %s: %v", string(data), err)
		}
		return out
	}

	zh := parse(callI18nHandler(t, http.MethodGet, "/api/v1/configbackup/summary", nil, "", api.GetSummaryApi).Data)
	if zh.SamWafVersion != "v-test-1.2.3" {
		t.Fatalf("zh samwaf_version = %q", zh.SamWafVersion)
	}
	if len(zh.Groups) == 0 || len(zh.Modules) == 0 || len(zh.ExcludedCategories) == 0 {
		t.Fatalf("zh summary unexpectedly empty: groups=%d modules=%d excluded=%d", len(zh.Groups), len(zh.Modules), len(zh.ExcludedCategories))
	}

	for _, lang := range []string{"en_US", "ru_RU"} {
		got := parse(callI18nHandler(t, http.MethodGet, "/api/v1/configbackup/summary", nil, lang, api.GetSummaryApi).Data)
		if got.SamWafVersion != zh.SamWafVersion {
			t.Fatalf("%s samwaf_version changed: %q", lang, got.SamWafVersion)
		}
		if len(got.Groups) != len(zh.Groups) || len(got.Modules) != len(zh.Modules) || len(got.ExcludedCategories) != len(zh.ExcludedCategories) {
			t.Fatalf("%s summary cardinality changed", lang)
		}
		for i := range zh.Groups {
			if got.Groups[i].ID != zh.Groups[i].ID {
				t.Fatalf("%s group id changed at %d: %q", lang, i, got.Groups[i].ID)
			}
			if got.Groups[i].Title == zh.Groups[i].Title || hasHanRune(got.Groups[i].Title) || strings.TrimSpace(got.Groups[i].Title) == "" {
				t.Fatalf("%s group title not localized: %q", lang, got.Groups[i].Title)
			}
		}
		for i := range zh.Modules {
			if got.Modules[i].Key != zh.Modules[i].Key {
				t.Fatalf("%s module key changed at %d: %q", lang, i, got.Modules[i].Key)
			}
			if got.Modules[i].Name == zh.Modules[i].Name || hasHanRune(got.Modules[i].Name) || strings.TrimSpace(got.Modules[i].Name) == "" {
				t.Fatalf("%s module %s name not localized: %q", lang, zh.Modules[i].Key, got.Modules[i].Name)
			}
		}
		for i := range zh.ExcludedCategories {
			gotCat, zhCat := got.ExcludedCategories[i], zh.ExcludedCategories[i]
			for _, pair := range [][2]string{{gotCat.Title, zhCat.Title}, {gotCat.Summary, zhCat.Summary}, {gotCat.Reason, zhCat.Reason}} {
				if pair[0] == pair[1] || hasHanRune(pair[0]) || strings.TrimSpace(pair[0]) == "" {
					t.Fatalf("%s excluded category not localized: got=%q zh=%q", lang, pair[0], pair[1])
				}
			}
		}
	}
}
