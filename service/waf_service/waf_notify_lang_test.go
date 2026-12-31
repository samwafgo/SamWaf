package waf_service

import (
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/request"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode"
)

func containsHanForNotifyTest(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestNotifyDefaultLangTriplePrecedence(t *testing.T) {
	oldDB := global.GWAF_LOCAL_DB
	global.GWAF_LOCAL_DB = nil
	if got := DefaultNotifyLang(); got != "zh_CN" {
		t.Fatalf("nil DB DefaultNotifyLang=%q, want zh_CN", got)
	}
	global.GWAF_LOCAL_DB = oldDB

	setupNotifySubTestDBs(t)
	oldNoticeTitle := global.GWAF_NOTICE_TITLE
	oldServerName := global.GWAF_CUSTOM_SERVER_NAME
	global.GWAF_NOTICE_TITLE = ""
	global.GWAF_CUSTOM_SERVER_NAME = "SamWaf"
	t.Cleanup(func() {
		global.GWAF_NOTICE_TITLE = oldNoticeTitle
		global.GWAF_CUSTOM_SERVER_NAME = oldServerName
	})

	// 无设置 → zh_CN
	if got := DefaultNotifyLang(); got != "zh_CN" {
		t.Fatalf("missing config DefaultNotifyLang=%q, want zh_CN", got)
	}

	cfg := model.SystemConfig{Item: SystemConfigItemNotifyDefaultLang, Value: "ru_RU"}
	if err := global.GWAF_LOCAL_DB.Create(&cfg).Error; err != nil {
		t.Fatal(err)
	}
	if got := DefaultNotifyLang(); got != "ru_RU" {
		t.Fatalf("configured DefaultNotifyLang=%q, want ru_RU", got)
	}
	cases := []struct {
		name         string
		channelLang  string
		override     string
		wantResolved string
	}{
		{"channel empty falls back to system default", "", "", "ru_RU"},
		{"channel explicit en wins", "en_US", "", "en_US"},
		{"test override zh wins over channel", "en_US", "zh_CN", "zh_CN"},
		{"test override ru wins over empty channel", "", "ru_RU", "ru_RU"},
		{"unknown channel lang falls back to system default", "xx_YY", "", "ru_RU"},
		{"unknown override falls back to system default", "en_US", "xx_YY", "ru_RU"},
	}
	for _, tc := range cases {
		got := ResolveNotifyLangWithOverride(tc.channelLang, tc.override)
		if got != tc.wantResolved {
			t.Fatalf("%s: got %q, want %q", tc.name, got, tc.wantResolved)
		}
		gotChannel := ResolveNotifyLang(model.NotifyChannel{Lang: tc.channelLang})
		if tc.override == "" && gotChannel != tc.wantResolved {
			t.Fatalf("%s: ResolveNotifyLang got %q, want %q", tc.name, gotChannel, tc.wantResolved)
		}
	}

	// 修改系统默认语言后，空渠道语言跟随变化
	if err := global.GWAF_LOCAL_DB.Model(&model.SystemConfig{}).
		Where("item = ?", SystemConfigItemNotifyDefaultLang).Update("value", "en_US").Error; err != nil {
		t.Fatal(err)
	}
	if got := ResolveNotifyLang(model.NotifyChannel{}); got != "en_US" {
		t.Fatalf("after config update ResolveNotifyLang=%q, want en_US", got)
	}
}

func TestNotifyZhStringsByteIdentical(t *testing.T) {
	title, content := FormatUserLoginMessageForLang("zh_CN", "admin", "1.2.3.4", "2026-08-05 10:00:00")
	if title != "用户登录通知" || content != "**用户:** admin\n\n**IP地址:** 1.2.3.4\n\n**登录时间:** 2026-08-05 10:00:00" {
		t.Fatalf("zh user login changed: title=%q content=%q", title, content)
	}
	title, content = FormatIPBanMessageForLang("zh_CN", "1.2.3.4", "CC攻击", "2026-08-05 10:00:00", 30, 0)
	if title != "IP封禁通知" || !strings.Contains(content, "**剩余时间:** 已过期") {
		t.Fatalf("zh ip ban changed: title=%q content=%q", title, content)
	}
	title, content = FormatIPBanMessageForLang("zh_CN", "1.2.3.4", "x", "t", 30, 1770)
	if !strings.Contains(content, "**剩余时间:** 29分30秒") {
		t.Fatalf("zh remaining changed: %q", content)
	}
	title, content = FormatWeeklyReportMessageForLang("zh_CN", 120000, 356, "2026-07-29 ~ 2026-08-04")
	if title != "WAF周报" || !strings.Contains(content, "**拦截率:** 0.30%") {
		t.Fatalf("zh weekly changed: title=%q content=%q", title, content)
	}
	if ChannelTestTitleForLang("zh_CN") != "SamWAF 测试通知" ||
		ChannelTestContentForLang("zh_CN", "2026-01-01 00:00:00") != "这是一条测试消息，发送时间：2026-01-01 00:00:00" ||
		notifyTestPrefixForLang("zh_CN") != "【测试】" {
		t.Fatal("zh channel test strings changed")
	}
	if GetMessageTypeNameForLang(model.MSG_TYPE_ATTACK_INFO, "zh_CN") != "攻击信息" {
		t.Fatalf("zh message type name changed: %q", GetMessageTypeNameForLang(model.MSG_TYPE_ATTACK_INFO, "zh_CN"))
	}
	// 旧包装方法与 ForLang 的 zh 输出一致
	ot, oc := WafNotifySenderServiceApp.FormatAttackInfoMessage("SQL注入", "http://x", "1.2.3.4", "t")
	nt, nc := FormatAttackInfoMessageForLang("zh_CN", "SQL注入", "http://x", "1.2.3.4", "t")
	if ot != nt || oc != nc {
		t.Fatalf("legacy wrapper diverged from zh ForLang: %q/%q vs %q/%q", ot, oc, nt, nc)
	}
	if !containsHanForNotifyTest(ot) || !containsHanForNotifyTest(oc) {
		t.Fatalf("zh output lost Chinese: %q / %q", ot, oc)
	}
}

func TestNotifyEnRuNoHanAllMessageTypes(t *testing.T) {
	types := []string{
		model.MSG_TYPE_RULE_TRIGGER, model.MSG_TYPE_OPERATION_NOTICE, model.MSG_TYPE_USER_LOGIN,
		model.MSG_TYPE_ATTACK_INFO, model.MSG_TYPE_DAILY_REPORT, model.MSG_TYPE_WEEKLY_REPORT,
		model.MSG_TYPE_MONTHLY_REPORT, model.MSG_TYPE_SSL_EXPIRE, model.MSG_TYPE_SYSTEM_ERROR,
		model.MSG_TYPE_IP_BAN, model.MSG_TYPE_ACCESS_LOGIN, model.MSG_TYPE_ACCESS_ABNORMAL,
		model.MSG_TYPE_MANAGE_LOGIN_ABNORMAL,
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		for _, mt := range types {
			name := GetMessageTypeNameForLang(mt, lang)
			if name == "" || containsHanForNotifyTest(name) {
				t.Fatalf("lang=%s type=%s bad name %q", lang, mt, name)
			}
			ev := SampleNotifyEventForLang(mt, lang)
			if ev.DefaultTitle == "" || ev.DefaultContent == "" {
				t.Fatalf("lang=%s type=%s empty default", lang, mt)
			}
			if containsHanForNotifyTest(ev.DefaultTitle) || containsHanForNotifyTest(ev.DefaultContent) {
				t.Fatalf("lang=%s type=%s Han in default: title=%q content=%q", lang, mt, ev.DefaultTitle, ev.DefaultContent)
			}
			if ev.MessageTypeName != name || containsHanForNotifyTest(ev.MessageTypeName) {
				t.Fatalf("lang=%s type=%s event name=%q want %q", lang, mt, ev.MessageTypeName, name)
			}
			for k, v := range ev.Vars {
				if containsHanForNotifyTest(v) {
					t.Fatalf("lang=%s type=%s var %s has Han: %q", lang, mt, k, v)
				}
			}
			for _, v := range GetNotifyTemplateVarsForLang(mt, lang) {
				if v.Desc == "" || containsHanForNotifyTest(v.Desc) || containsHanForNotifyTest(v.Example) {
					t.Fatalf("lang=%s type=%s template var %s not localized: %+v", lang, mt, v.Name, v)
				}
			}
		}
	}

	if ChannelTestTitleForLang("en_US") != "SamWAF test notification" ||
		notifyTestPrefixForLang("en_US") != "[Test] " {
		t.Fatal("en test strings mismatch")
	}
	if ChannelTestTitleForLang("ru_RU") != "Тестовое уведомление SamWAF" ||
		notifyTestPrefixForLang("ru_RU") != "[Тест] " {
		t.Fatal("ru test strings mismatch")
	}
	if containsHanForNotifyTest(notifyTestFooterForLang("en_US")) || containsHanForNotifyTest(notifyTestFooterForLang("ru_RU")) {
		t.Fatal("test footer has Han")
	}

	// 报告摘要事件：localize 重建标题/正文/变量，zh 原样
	ev := buildPeriodicReportSummaryEvent("daily", "rpt-1", "2026-11-11", "ok", 100, 5)
	en := localizeNotifyEvent(ev, "en_US")
	if en.DefaultTitle != "SamWaf Daily report summary" || containsHanForNotifyTest(en.DefaultTitle) ||
		containsHanForNotifyTest(en.DefaultContent) || en.Vars["BlockedRequests"] != "5" || en.Vars["BlockRate"] != "5.00%" {
		t.Fatalf("en periodic localization wrong: %+v", en)
	}
	ru := localizeNotifyEvent(ev, "ru_RU")
	if ru.DefaultTitle != "SamWaf: Суточный отчёт — сводка" || containsHanForNotifyTest(ru.DefaultTitle) ||
		containsHanForNotifyTest(ru.DefaultContent) || ru.Vars["MessageTypeName"] == "" || containsHanForNotifyTest(ru.Vars["MessageTypeName"]) {
		t.Fatalf("ru periodic localization wrong: %+v", ru)
	}
	if ev.DefaultTitle != "SamWaf 日报摘要" || !containsHanForNotifyTest(ev.DefaultTitle) {
		t.Fatalf("zh periodic default changed: %q", ev.DefaultTitle)
	}
	if zhSame := localizeNotifyEvent(ev, "zh_CN"); zhSame.DefaultTitle != ev.DefaultTitle || zhSame.DefaultContent != ev.DefaultContent {
		t.Fatal("zh localizeNotifyEvent must be identity")
	}

	// IP 封禁事件的 Remaining 变量也要本地化
	banEv := WafNotifySenderServiceApp.BuildNotifyEvent(innerbean.IPBanMessageInfo{
		Ip: "1.2.3.4", Reason: "CC", Time: "t", Duration: 30, RemainingSeconds: 1770,
	})
	banRu := localizeNotifyEvent(banEv, "ru_RU")
	if banRu.Vars["Remaining"] != "29 мин 30 с" || containsHanForNotifyTest(banRu.DefaultContent) {
		t.Fatalf("ru ip ban localization wrong: remaining=%q content=%q", banRu.Vars["Remaining"], banRu.DefaultContent)
	}
	banEn := localizeNotifyEvent(banEv, "en_US")
	if banEn.Vars["Remaining"] != "29m 30s" || containsHanForNotifyTest(banEn.DefaultContent) {
		t.Fatalf("en ip ban localization wrong: remaining=%q content=%q", banEn.Vars["Remaining"], banEn.DefaultContent)
	}
}

func TestNotifyChannelLanguageOverrideAndPayloads(t *testing.T) {
	coreDB, _ := setupNotifySubTestDBs(t)
	oldNoticeTitle := global.GWAF_NOTICE_TITLE
	oldServerName := global.GWAF_CUSTOM_SERVER_NAME
	global.GWAF_NOTICE_TITLE = ""
	global.GWAF_CUSTOM_SERVER_NAME = "SamWaf"
	t.Cleanup(func() {
		global.GWAF_NOTICE_TITLE = oldNoticeTitle
		global.GWAF_CUSTOM_SERVER_NAME = oldServerName
	})

	if err := coreDB.Create(&model.SystemConfig{Item: SystemConfigItemNotifyDefaultLang, Value: "ru_RU"}).Error; err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var lastBody string
	var lastPath string
	readLast := func() (string, string) {
		mu.Lock()
		defer mu.Unlock()
		return lastBody, lastPath
	}
	resetLast := func() {
		mu.Lock()
		defer mu.Unlock()
		lastBody, lastPath = "", ""
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastBody = string(body)
		lastPath = r.URL.Path
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(lastPath, "feishu"):
			_, _ = w.Write([]byte(`{"code":0,"msg":"ok"}`))
		case strings.Contains(lastPath, "webhook"):
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
		}
	}))
	t.Cleanup(srv.Close)

	ev := WafNotifySenderServiceApp.BuildNotifyEvent(innerbean.RuleMessageInfo{
		BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "rule_match", Server: "srv-1"},
		Domain:          "example.com", RuleInfo: "sqli", Ip: "1.2.3.4",
	})
	sub := model.NotifySubscription{
		BaseOrm:     baseorm.BaseOrm{Id: "sub-lang-1", Tenant_ID: "tenantA", USER_CODE: "userA"},
		ChannelId:   "ch-lang",
		MessageType: model.MSG_TYPE_RULE_TRIGGER,
		Status:      1,
	}

	// 钉钉：渠道语言 en_US 覆盖系统默认 ru_RU
	resetLast()
	ding := model.NotifyChannel{BaseOrm: baseorm.BaseOrm{Id: "ch-ding-lang"}, Type: "dingtalk", WebhookURL: srv.URL + "/dingtalk", Lang: "en_US", Status: 1}
	WafNotifySenderServiceApp.DispatchEvents(sub, ding, []NotifyEvent{ev}, "lang-ding", 1)
	lastBody, lastPath = readLast()
	if !strings.Contains(lastPath, "dingtalk") || !strings.Contains(lastBody, "Security rule triggered") || containsHanForNotifyTest(lastBody) {
		t.Fatalf("dingtalk en payload wrong: path=%q body=%s", lastPath, lastBody)
	}

	// 飞书：空语言跟随系统默认 ru_RU
	resetLast()
	feishu := model.NotifyChannel{BaseOrm: baseorm.BaseOrm{Id: "ch-feishu-lang"}, Type: "feishu", WebhookURL: srv.URL + "/feishu", Status: 1}
	WafNotifySenderServiceApp.DispatchEvents(sub, feishu, []NotifyEvent{ev}, "lang-feishu", 1)
	lastBody, _ = readLast()
	if !strings.Contains(lastBody, "Сработало правило безопасности") || containsHanForNotifyTest(lastBody) {
		t.Fatalf("feishu ru payload wrong: body=%s", lastBody)
	}

	// 企业微信：渠道 ru_RU
	resetLast()
	wecom := model.NotifyChannel{BaseOrm: baseorm.BaseOrm{Id: "ch-wecom-lang"}, Type: "wechatwork", WebhookURL: srv.URL + "/wecom", Lang: "ru_RU", Status: 1}
	WafNotifySenderServiceApp.DispatchEvents(sub, wecom, []NotifyEvent{ev}, "lang-wecom", 1)
	lastBody, _ = readLast()
	if !strings.Contains(lastBody, "Сработало правило безопасности") || containsHanForNotifyTest(lastBody) {
		t.Fatalf("wechatwork ru payload wrong: body=%s", lastBody)
	}

	// Webhook：保留 JSON 键，只翻译文本值
	resetLast()
	wh := model.NotifyChannel{
		BaseOrm: baseorm.BaseOrm{Id: "ch-wh-lang"}, Type: "webhook", Status: 1, Lang: "ru_RU",
		ConfigJSON: `{"url":"` + srv.URL + `/webhook","method":"POST","content_type":"application/json","body_template":"{\"title\":\"{{.Title}}\",\"message_type\":\"{{.MessageType}}\",\"message_type_name\":\"{{.MessageTypeName}}\",\"content\":\"{{.Content}}\"}"}`,
	}
	WafNotifySenderServiceApp.DispatchEvents(sub, wh, []NotifyEvent{ev}, "lang-wh", 1)
	lastBody, _ = readLast()
	if !strings.Contains(lastBody, `"title":"Сработало правило безопасности"`) ||
		!strings.Contains(lastBody, `"message_type":"rule_trigger"`) ||
		!strings.Contains(lastBody, `"message_type_name":"Срабатывание правила"`) ||
		containsHanForNotifyTest(lastBody) {
		t.Fatalf("webhook ru payload wrong: body=%s", lastBody)
	}

	// TestChannelApi：req.Lang 仅覆盖本次发送语言，不改写库中渠道
	ch := model.NotifyChannel{
		BaseOrm: baseorm.BaseOrm{Id: "ch-test-lang", Tenant_ID: "tenantA", USER_CODE: "userA"},
		Name:    "钉钉测试", Type: "dingtalk", WebhookURL: srv.URL + "/test", Lang: "", Status: 1,
	}
	if err := coreDB.Create(&ch).Error; err != nil {
		t.Fatal(err)
	}
	resetLast()
	if err := WafNotifyChannelServiceApp.TestChannelApi(request.WafNotifyChannelTestReq{Id: ch.Id, Lang: "en_US"}); err != nil {
		t.Fatalf("TestChannelApi en failed: %v", err)
	}
	lastBody, _ = readLast()
	if !strings.Contains(lastBody, "SamWAF test notification") ||
		!strings.Contains(lastBody, "This is a test message, sent at:") ||
		containsHanForNotifyTest(lastBody) {
		t.Fatalf("TestChannelApi en payload wrong: body=%s", lastBody)
	}
	var reloaded model.NotifyChannel
	if err := coreDB.Where("id = ?", ch.Id).First(&reloaded).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.Lang != "" {
		t.Fatalf("TestChannelApi mutated stored lang to %q", reloaded.Lang)
	}

	resetLast()
	if err := WafNotifyChannelServiceApp.TestChannelApi(request.WafNotifyChannelTestReq{Id: ch.Id}); err != nil {
		t.Fatalf("TestChannelApi default ru failed: %v", err)
	}
	lastBody, _ = readLast()
	if !strings.Contains(lastBody, "Тестовое уведомление SamWAF") ||
		!strings.Contains(lastBody, "Это тестовое сообщение, время отправки:") ||
		containsHanForNotifyTest(lastBody) {
		t.Fatalf("TestChannelApi default ru payload wrong: body=%s", lastBody)
	}

	// 订阅测试发送：渠道 en_US → 英文前缀与正文
	enCh := model.NotifyChannel{
		BaseOrm: baseorm.BaseOrm{Id: "ch-sub-test-lang"}, Type: "dingtalk", WebhookURL: srv.URL + "/subtest", Lang: "en_US", Status: 1,
	}
	resetLast()
	if err := WafNotifySenderServiceApp.SendTestToSubscription(sub, enCh, "", ""); err != nil {
		t.Fatalf("SendTestToSubscription en failed: %v", err)
	}
	lastBody, _ = readLast()
	if !strings.Contains(lastBody, "[Test] ") || containsHanForNotifyTest(lastBody) {
		t.Fatalf("SendTestToSubscription en payload wrong: body=%s", lastBody)
	}
}

func TestNotifyChannelMaskSecretPreservesLang(t *testing.T) {
	bean := model.NotifyChannel{Lang: "ru_RU", Secret: "dummy-secret", AccessToken: "dummy-token", HasSecret: true}
	MaskNotifyChannelSecret(&bean)
	if bean.Lang != "ru_RU" || bean.Secret != "" || bean.AccessToken != "" {
		t.Fatalf("MaskNotifyChannelSecret modified Lang or kept secret: %+v", bean)
	}
}

func TestNotifyChannelAddEditPersistLang(t *testing.T) {
	coreDB, _ := setupNotifySubTestDBs(t)
	addReq := request.WafNotifyChannelAddReq{
		Name: "lang-ch", Type: "dingtalk", WebhookURL: "https://example.com/hook", Status: 1, Lang: "en_US",
	}
	if err := WafNotifyChannelServiceApp.AddApi(addReq); err != nil {
		t.Fatalf("AddApi failed: %v", err)
	}
	var channel model.NotifyChannel
	if err := coreDB.Where("name = ?", "lang-ch").First(&channel).Error; err != nil {
		t.Fatalf("load added channel failed: %v", err)
	}
	if channel.Lang != "en_US" {
		t.Fatalf("AddApi lang=%q, want en_US", channel.Lang)
	}
	detail := WafNotifyChannelServiceApp.GetDetailApi(request.WafNotifyChannelDetailReq{Id: channel.Id})
	if detail.Lang != "en_US" {
		t.Fatalf("GetDetailApi lang=%q, want en_US", detail.Lang)
	}

	editReq := request.WafNotifyChannelEditReq{
		Id: channel.Id, Name: "lang-ch", Type: "dingtalk", WebhookURL: "https://example.com/hook", Status: 1, Lang: "ru_RU",
	}
	if err := WafNotifyChannelServiceApp.ModifyApi(editReq); err != nil {
		t.Fatalf("ModifyApi failed: %v", err)
	}
	if err := coreDB.Where("id = ?", channel.Id).First(&channel).Error; err != nil {
		t.Fatal(err)
	}
	if channel.Lang != "ru_RU" {
		t.Fatalf("ModifyApi lang=%q, want ru_RU", channel.Lang)
	}

	// 编辑成空串表示恢复跟随系统默认
	editReq.Lang = ""
	if err := WafNotifyChannelServiceApp.ModifyApi(editReq); err != nil {
		t.Fatalf("ModifyApi clear lang failed: %v", err)
	}
	if err := coreDB.Where("id = ?", channel.Id).First(&channel).Error; err != nil {
		t.Fatal(err)
	}
	if channel.Lang != "" {
		t.Fatalf("ModifyApi clear lang=%q, want empty", channel.Lang)
	}
}

// Реальные китайские входы продюсеров (error_process.go / tamper.go): на en/ru
// не должно остаться ни одного unicode.Han в title/content/теле письма.
func TestNotifyForLangRealChineseFieldsNoHan(t *testing.T) {
	ruleMsg := innerbean.RuleMessageInfo{
		BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "命中保护规则", Server: "SamWaf"},
		Domain:          "example.com",
		RuleInfo:        "目录穿越漏洞",
		Ip:              "1.2.3.4 (中国)",
	}
	tamperMsg := innerbean.RuleMessageInfo{
		BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "网页防篡改", Server: "SamWaf"},
		Domain:          "example.com",
		RuleInfo:        "检测到网页被篡改: index.html",
		Ip:              "1.2.3.4 (中国)",
	}

	type fixture struct {
		name     string
		msg      innerbean.RuleMessageInfo
		wantType string
		wantTail string
		wantOp   string
	}
	fixtures := []fixture{
		{"rule", ruleMsg, "Directory traversal vulnerability", "Directory traversal vulnerability", "Protection rule matched"},
		{"tamper", tamperMsg, "Page tampering detected", "index.html", "Page tamper protection"},
	}
	countries := map[string]string{"en_US": "China", "ru_RU": "Китай"}
	ruType := map[string]string{
		"Directory traversal vulnerability": "Уязвимость обхода каталога",
		"Page tampering detected":           "Обнаружена подмена страницы",
	}
	ruOp := map[string]string{
		"Protection rule matched": "Сработало правило защиты",
		"Page tamper protection":  "Защита от подмены страниц",
	}
	for _, fx := range fixtures {
		for _, lang := range []string{"en_US", "ru_RU"} {
			mt, title, content := FormatRuleMessageForLang(lang, fx.msg)
			if mt != "rule_trigger" || title == "" || content == "" {
				t.Fatalf("%s/%s empty format result: mt=%q title=%q content=%q", fx.name, lang, mt, title, content)
			}
			if containsHanForNotifyTest(title) || containsHanForNotifyTest(content) {
				t.Fatalf("%s/%s Han left: title=%q content=%q", fx.name, lang, title, content)
			}
			wantType := fx.wantType
			wantOp := fx.wantOp
			wantTail := fx.wantTail
			if lang == "ru_RU" {
				wantType = ruType[fx.wantType]
				wantOp = ruOp[fx.wantOp]
				if t, ok := ruType[fx.wantTail]; ok {
					wantTail = t
				}
			}
			if !strings.Contains(content, "1.2.3.4") {
				t.Fatalf("%s/%s lost IP: %q", fx.name, lang, content)
			}
			if !strings.Contains(content, countries[lang]) {
				t.Fatalf("%s/%s lost country %q: %q", fx.name, lang, countries[lang], content)
			}
			if !strings.Contains(content, wantType) {
				t.Fatalf("%s/%s lost rule type %q: %q", fx.name, lang, wantType, content)
			}
			if !strings.Contains(content, wantOp) {
				t.Fatalf("%s/%s lost opera type %q: %q", fx.name, lang, wantOp, content)
			}
			if !strings.Contains(content, wantTail) {
				t.Fatalf("%s/%s lost tail %q: %q", fx.name, lang, wantTail, content)
			}

			// Тело письма через общий рендер с пользовательским шаблоном.
			ev := WafNotifySenderServiceApp.BuildNotifyEvent(fx.msg)
			sub := model.NotifySubscription{
				MessageType:     model.MSG_TYPE_RULE_TRIGGER,
				TitleTemplate:   "{{.MessageTypeName}}",
				ContentTemplate: "{{.OperaType}} / {{.RuleInfo}} / {{.Ip}}",
			}
			mailTitle, mailBody, used := RenderNotifyMessageForLang(sub, "email", ev, lang)
			if used != model.TemplateUsedCustom {
				t.Fatalf("%s/%s template not custom: %q", fx.name, lang, used)
			}
			if containsHanForNotifyTest(mailTitle) || containsHanForNotifyTest(mailBody) {
				t.Fatalf("%s/%s Han in mail: title=%q body=%q", fx.name, lang, mailTitle, mailBody)
			}
			if !strings.Contains(mailBody, "1.2.3.4") || !strings.Contains(mailBody, wantType) || !strings.Contains(mailBody, wantOp) {
				t.Fatalf("%s/%s mail body incomplete: %q", fx.name, lang, mailBody)
			}
		}

		// zh_CN и пустой язык — байт-в-байт как исходные китайские поля.
		legacyMT, legacyTitle, legacyContent := WafNotifySenderServiceApp.FormatRuleMessage(fx.msg)
		for _, lang := range []string{"zh_CN", ""} {
			mt, title, content := FormatRuleMessageForLang(lang, fx.msg)
			if mt != legacyMT || title != legacyTitle || content != legacyContent {
				t.Fatalf("%s/%q zh diverged: got %q/%q/%q want %q/%q/%q", fx.name, lang, mt, title, content, legacyMT, legacyTitle, legacyContent)
			}
			if !containsHanForNotifyTest(content) || !strings.Contains(content, fx.msg.OperaType) ||
				!strings.Contains(content, fx.msg.RuleInfo) || !strings.Contains(content, fx.msg.Ip) {
				t.Fatalf("%s/%q raw Chinese inputs not preserved: %q", fx.name, lang, content)
			}
		}
	}
}

// Все 13 типов событий с реалистичными китайскими полями продюсеров: en/ru без Han.
func TestNotifyAllMessageTypesRealisticChineseFieldsNoHan(t *testing.T) {
	const ts = "2026-08-05 10:00:00"
	type caseInfo struct {
		name string
		info interface{}
	}
	cases := []caseInfo{
		{"rule_trigger", innerbean.RuleMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "命中保护规则", Server: "未命名服务器"},
			Domain:          "example.com", RuleInfo: "目录穿越漏洞", Ip: "1.2.3.4 (中国)",
		}},
		{"operation_notice", innerbean.OperatorMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "SSL证书申请成功", Server: "未命名服务器"},
			OperaCnt:        "SSL证书申请成功 - 域名: example.com, 有效期至: 2027-01-02 00:00:00",
		}},
		{"user_login", innerbean.UserLoginMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "登录信息", Server: "未命名服务器"},
			Username:        "admin", Ip: "1.2.3.4 (中国 浙江省 杭州市 中国电信)", Time: ts,
		}},
		{"manage_login_abnormal", innerbean.UserLoginMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "登录信息", Server: "未命名服务器"},
			Username:        "admin", Ip: "1.2.3.4 (中国 浙江省 杭州市)", Time: ts,
			Abnormal: true, LastIp: "5.6.7.8", LastLocation: "中国 浙江省 杭州市", LastTime: ts,
		}},
		{"attack_info", innerbean.AttackInfoMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "攻击信息", Server: "未命名服务器"},
			Domain:          "example.com", AttackType: "目录穿越漏洞", Url: "https://example.com/a",
			Ip: "1.2.3.4", Location: "中国 浙江省 杭州市 中国电信", Time: ts,
		}},
		{"weekly_report", innerbean.WeeklyReportMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "提示信息", Server: "未命名服务器"},
			TotalRequests:   120000, BlockedRequests: 356, WeekRange: "2026-07-29 ~ 2026-08-04",
		}},
		{"ssl_expire", innerbean.SSLExpireMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "SSL证书过期提醒", Server: "未命名服务器"},
			Domain:          "example.com", ExpireTime: "2026-09-01 00:00:00", DaysLeft: 7,
		}},
		{"system_error", innerbean.SystemErrorMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "登录错误", Server: "未命名服务器"},
			ErrorType:       "登录失败", ErrorMsg: "密码错误超限，IP:1.2.3.4 (中国)", Time: ts,
		}},
		{"ip_ban", innerbean.IPBanMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "CC封禁提醒", Server: "未命名服务器"},
			Ip:              "1.2.3.4 (中国 浙江省)", Reason: "CC攻击，访问频次过高", Duration: 30, RemainingSeconds: 1770, Time: ts,
		}},
		{"access_login", innerbean.AccessMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "统一访问认证", Server: "未命名服务器"},
			EventName:       "登录成功", AccountName: "zhangsan", Host: "oa.example.com", Url: "https://oa.example.com/",
			Ip: "1.2.3.4", Location: "中国 浙江省 杭州市", Message: "登录成功", Time: ts,
		}},
		{"access_abnormal", innerbean.AccessMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "统一访问认证", Server: "未命名服务器"},
			EventName:       "票据重放或伪造", AccountName: "zhangsan", Host: "oa.example.com", Url: "https://oa.example.com/",
			Ip: "1.2.3.4", Location: "中国 浙江省 杭州市", Message: "票据重放或伪造", Time: ts, Abnormal: true,
		}},
	}
	seenTypes := map[string]bool{}
	for _, tc := range cases {
		ev := WafNotifySenderServiceApp.BuildNotifyEvent(tc.info)
		if ev.MessageType == "" {
			t.Fatalf("%s: empty message type", tc.name)
		}
		seenTypes[ev.MessageType] = true
		for _, lang := range []string{"en_US", "ru_RU"} {
			mt, title, content := WafNotifySenderServiceApp.FormatMessageByTypeForLang(tc.info, lang)
			if mt == "" || title == "" || content == "" {
				t.Fatalf("%s/%s empty format", tc.name, lang)
			}
			if containsHanForNotifyTest(title) || containsHanForNotifyTest(content) {
				t.Fatalf("%s/%s Han in default: title=%q content=%q", tc.name, lang, title, content)
			}
			loc := localizeNotifyEvent(ev, lang)
			if containsHanForNotifyTest(loc.DefaultTitle) || containsHanForNotifyTest(loc.DefaultContent) {
				t.Fatalf("%s/%s Han in localized event: title=%q content=%q", tc.name, lang, loc.DefaultTitle, loc.DefaultContent)
			}
			if containsHanForNotifyTest(loc.MessageTypeName) {
				t.Fatalf("%s/%s Han in type name: %q", tc.name, lang, loc.MessageTypeName)
			}
			for k, v := range loc.Vars {
				if containsHanForNotifyTest(v) {
					t.Fatalf("%s/%s Han in var %s: %q", tc.name, lang, k, v)
				}
			}
			// Рендер с шаблоном, выводящим все переменные, тоже без Han.
			sub := model.NotifySubscription{
				MessageType:     ev.MessageType,
				TitleTemplate:   "{{.MessageTypeName}}",
				ContentTemplate: "{{.MessageTypeName}}{{.OperaType}}{{.RuleInfo}}{{.AttackType}}{{.Location}}{{.LastLocation}}{{.Ip}}{{.EventName}}{{.Message}}{{.Reason}}{{.ErrorType}}{{.ErrorMsg}}{{.WeekRange}}{{.ReportRange}}{{.TotalRequests}}{{.ReportID}}",
			}
			emailTitle, emailBody, used := RenderNotifyMessageForLang(sub, "email", ev, lang)
			if used != model.TemplateUsedCustom || containsHanForNotifyTest(emailTitle) || containsHanForNotifyTest(emailBody) {
				t.Fatalf("%s/%s email render wrong: used=%q title=%q body=%q", tc.name, lang, used, emailTitle, emailBody)
			}
		}
	}
	for _, kind := range []string{"daily", "monthly"} {
		ev := buildPeriodicReportSummaryEvent(kind, "rpt-1", "2026-11-11", "ok", 100, 5)
		seenTypes[ev.MessageType] = true
		for _, lang := range []string{"en_US", "ru_RU"} {
			loc := localizeNotifyEvent(ev, lang)
			if containsHanForNotifyTest(loc.DefaultTitle) || containsHanForNotifyTest(loc.DefaultContent) {
				t.Fatalf("%s/%s Han in report: %q / %q", kind, lang, loc.DefaultTitle, loc.DefaultContent)
			}
			for k, v := range loc.Vars {
				if containsHanForNotifyTest(v) {
					t.Fatalf("%s/%s Han in report var %s: %q", kind, lang, k, v)
				}
			}
		}
	}
	if len(seenTypes) != len(AllMessageTypes()) {
		t.Fatalf("covered %d message types, want %d: %v", len(seenTypes), len(AllMessageTypes()), seenTypes)
	}
}

func TestNormalizeNotifyChannelLangAndServiceValidation(t *testing.T) {
	cases := []struct {
		in     string
		want   string
		wantOK bool
	}{
		{"", "", true},
		{"zh", "zh_CN", true},
		{"zh_CN", "zh_CN", true},
		{"en", "en_US", true},
		{"en_US", "en_US", true},
		{"ru", "ru_RU", true},
		{"ru_RU", "ru_RU", true},
		{"xx", "", false},
		{"de_DE", "", false},
	}
	for _, tc := range cases {
		got, ok := NormalizeNotifyChannelLang(tc.in)
		if got != tc.want || ok != tc.wantOK {
			t.Fatalf("NormalizeNotifyChannelLang(%q)=%q,%v want %q,%v", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}

	coreDB, _ := setupNotifySubTestDBs(t)
	if err := WafNotifyChannelServiceApp.AddApi(request.WafNotifyChannelAddReq{
		Name: "ru-ch", Type: "dingtalk", WebhookURL: "https://example.com/hook", Status: 1, Lang: "ru",
	}); err != nil {
		t.Fatalf("AddApi ru failed: %v", err)
	}
	var ch model.NotifyChannel
	if err := coreDB.Where("name = ?", "ru-ch").First(&ch).Error; err != nil {
		t.Fatal(err)
	}
	if ch.Lang != "ru_RU" {
		t.Fatalf("AddApi normalized lang=%q, want ru_RU", ch.Lang)
	}
	if err := WafNotifyChannelServiceApp.ModifyApi(request.WafNotifyChannelEditReq{
		Id: ch.Id, Name: "ru-ch", Type: "dingtalk", WebhookURL: "https://example.com/hook", Status: 1, Lang: "en",
	}); err != nil {
		t.Fatalf("ModifyApi en failed: %v", err)
	}
	if err := coreDB.Where("id = ?", ch.Id).First(&ch).Error; err != nil {
		t.Fatal(err)
	}
	if ch.Lang != "en_US" {
		t.Fatalf("ModifyApi normalized lang=%q, want en_US", ch.Lang)
	}
	if err := WafNotifyChannelServiceApp.AddApi(request.WafNotifyChannelAddReq{
		Name: "bad-ch", Type: "dingtalk", Status: 1, Lang: "xx",
	}); err == nil {
		t.Fatal("AddApi accepted invalid lang xx")
	}
	if err := WafNotifyChannelServiceApp.ModifyApi(request.WafNotifyChannelEditReq{
		Id: ch.Id, Name: "ru-ch", Type: "dingtalk", Status: 1, Lang: "de_DE",
	}); err == nil {
		t.Fatal("ModifyApi accepted invalid lang de_DE")
	}
	if err := coreDB.Where("id = ?", ch.Id).First(&ch).Error; err != nil {
		t.Fatal(err)
	}
	if ch.Lang != "en_US" {
		t.Fatalf("invalid edit mutated lang to %q", ch.Lang)
	}
}
