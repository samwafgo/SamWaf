package api

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	modelresp "SamWaf/model/response"
	"SamWaf/wafupgradenotice"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestUpgradeNoticeResolveRequestLangRussian(t *testing.T) {
	gin.SetMode(gin.TestMode)

	newCtx := func(target string, headers map[string]string) *gin.Context {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodGet, target, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		c.Request = req
		return c
	}

	if got := resolveRequestLang(newCtx("/x?lang=ru_RU", nil), ""); got != "ru_RU" {
		t.Fatalf("query lang=ru_RU -> %s, want ru_RU", got)
	}
	if got := resolveRequestLang(newCtx("/x", map[string]string{"X-Lang": "ru"}), ""); got != "ru_RU" {
		t.Fatalf("X-Lang: ru -> %s, want ru_RU", got)
	}
	if got := resolveRequestLang(newCtx("/x?lang=en_US", map[string]string{"X-Lang": "ru_RU"}), "ru_RU"); got != "ru_RU" {
		t.Fatalf("explicit req.Lang should win -> %s, want ru_RU", got)
	}
	if got := resolveRequestLang(newCtx("/x", nil), ""); got != "zh_CN" {
		t.Fatalf("default lang -> %s, want zh_CN", got)
	}
}

func TestUpgradeNoticeHandlersI18n(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.UpgradeNoticeRecord{}, &model.SystemConfig{})

	var note wafupgradenotice.Note
	for _, n := range wafupgradenotice.All() {
		if n.Level == wafupgradenotice.LevelHigh &&
			strings.TrimSpace(n.ZH.Title) != "" && strings.TrimSpace(n.ZH.Detail) != "" {
			note = n
			break
		}
	}
	if note.Id == "" {
		t.Fatal("expected a high-level built-in upgrade notice")
	}
	rec := model.UpgradeNoticeRecord{
		BaseOrm:  baseorm.BaseOrm{Id: "upg-i18n-1", Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE},
		NoticeId: note.Id,
		Version:  note.Version,
		Kind:     note.Kind,
		Level:    note.Level,
		Status:   model.UpgradeNoticeStatusPending,
	}
	if err := db.Create(&rec).Error; err != nil {
		t.Fatalf("seed upgrade notice record: %v", err)
	}

	api := &WafUpgradeNoticeApi{}
	checkItem := func(t *testing.T, lang string, got modelresp.UpgradeNoticeItem) {
		t.Helper()
		want := note.Text(lang)
		if got.NoticeId != note.Id {
			t.Fatalf("%s notice_id = %q, want %q", lang, got.NoticeId, note.Id)
		}
		if got.Title != want.Title || got.Detail != want.Detail ||
			got.EffectOn != want.EffectOn || got.EffectOff != want.EffectOff || got.Revert != want.Revert {
			t.Fatalf("%s notice text mismatch:\n got=%+v\nwant=%+v", lang, got, want)
		}
		if lang == "ru_RU" || lang == "en_US" {
			if strings.TrimSpace(got.Title) == "" || strings.TrimSpace(got.Detail) == "" {
				t.Fatalf("%s title/detail must be non-empty: %+v", lang, got)
			}
			for _, field := range []string{got.Title, got.Detail, got.EffectOn, got.EffectOff, got.Revert} {
				if hasHanRune(field) {
					t.Fatalf("%s localized notice text still has Han: %q", lang, field)
				}
			}
		}
	}

	type noticePage struct {
		List  []modelresp.UpgradeNoticeItem `json:"list"`
		Total int64                         `json:"total"`
	}
	decodePage := func(t *testing.T, resp i18nPlainResponse) noticePage {
		t.Helper()
		var page noticePage
		if err := json.Unmarshal(resp.Data, &page); err != nil {
			t.Fatalf("decode upgrade notice page %s: %v", string(resp.Data), err)
		}
		return page
	}
	decodeSummary := func(t *testing.T, resp i18nPlainResponse) modelresp.UpgradeNoticeSummary {
		t.Helper()
		var summary modelresp.UpgradeNoticeSummary
		if err := json.Unmarshal(resp.Data, &summary); err != nil {
			t.Fatalf("decode upgrade notice summary %s: %v", string(resp.Data), err)
		}
		return summary
	}

	listBody := map[string]interface{}{"pageIndex": 1, "pageSize": 10}
	for _, lang := range []string{"ru_RU", "en_US", "zh_CN"} {
		t.Run(lang, func(t *testing.T) {
			listResp := callI18nHandler(t, http.MethodPost, "/api/v1/upgradenotice/list", listBody, lang, api.GetListApi)
			page := decodePage(t, listResp)
			if page.Total != 1 || len(page.List) != 1 {
				t.Fatalf("%s list total=%d len=%d, want 1/1", lang, page.Total, len(page.List))
			}
			checkItem(t, lang, page.List[0])

			summaryResp := callI18nHandler(t, http.MethodGet, "/api/v1/upgradenotice/summary", nil, lang, api.GetSummaryApi)
			summary := decodeSummary(t, summaryResp)
			if summary.TotalCount != 1 || summary.PendingCount != 1 || summary.HighPendingCount != 1 || !summary.NeedPopup {
				t.Fatalf("%s summary counts unexpected: %+v", lang, summary)
			}
			if len(summary.PopupItems) != 1 {
				t.Fatalf("%s summary popup_items len = %d, want 1", lang, len(summary.PopupItems))
			}
			checkItem(t, lang, summary.PopupItems[0])
		})
	}

	// Явный body.lang в POST-запросе тоже выбирает язык (при отсутствии X-Lang).
	bodyLang := callI18nHandler(t, http.MethodPost, "/api/v1/upgradenotice/list",
		map[string]interface{}{"pageIndex": 1, "pageSize": 10, "lang": "ru_RU"}, "", api.GetListApi)
	bodyPage := decodePage(t, bodyLang)
	if len(bodyPage.List) != 1 {
		t.Fatalf("body lang list len = %d, want 1", len(bodyPage.List))
	}
	checkItem(t, "ru_RU", bodyPage.List[0])

	// Явный query.lang для summary.
	queryLang := callI18nHandler(t, http.MethodGet, "/api/v1/upgradenotice/summary?lang=ru_RU", nil, "", api.GetSummaryApi)
	querySummary := decodeSummary(t, queryLang)
	if len(querySummary.PopupItems) != 1 {
		t.Fatalf("query lang summary popup_items len = %d, want 1", len(querySummary.PopupItems))
	}
	checkItem(t, "ru_RU", querySummary.PopupItems[0])
}
