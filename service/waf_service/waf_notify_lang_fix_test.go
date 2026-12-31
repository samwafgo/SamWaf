package waf_service

import (
	"fmt"
	"strings"
	"testing"

	"SamWaf/innerbean"
)

// Реальные строки-продюсеры из wafenginecore/sslorder.go: en/ru без
// системного Han, домен/дата/ошибка сохранены, generic-ошибки нет; zh байт-в-байт.
func TestNotifyFixSSLProducerStrings(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want []string
	}{
		{"apply success", fmt.Sprintf("SSL证书申请成功 - 域名: %s, 有效期至: %s", "example.com", "2027-01-02"), []string{"example.com", "2027-01-02"}},
		{"apply fail", fmt.Sprintf("SSL证书申请失败 - 域名: %s, 错误: %v", "example.com", "acme: dns timeout"), []string{"example.com", "acme: dns timeout"}},
		{"renew success", fmt.Sprintf("SSL证书续期成功 - 域名: %s, 有效期至: %s", "example.com", "2027-03-04"), []string{"example.com", "2027-03-04"}},
		{"renew fail", fmt.Sprintf("SSL证书续期失败 - 域名: %s, 错误: %v", "example.com", "x509: bad cert"), []string{"example.com", "x509: bad cert"}},
		{"export fail", fmt.Sprintf("SSL证书导出失败 - 域名: %s, 场景: %s, 错误: %v", "example.com", "renew", "permission denied"), []string{"example.com", "renew", "permission denied"}},
	}
	for _, tc := range cases {
		for _, lang := range []string{"en_US", "ru_RU"} {
			out := localizeNotifyFreeText(lang, tc.raw)
			if containsHanForNotifyTest(out) {
				t.Fatalf("%s/%s Han left: %q", tc.name, lang, out)
			}
			if strings.Contains(out, "Operation failed") || strings.Contains(out, "Не удалось выполнить операцию") {
				t.Fatalf("%s/%s generic failure: %q", tc.name, lang, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Fatalf("%s/%s lost %q in %q", tc.name, lang, w, out)
				}
			}

			_, _, content := FormatOperatorMessageForLang(lang, innerbean.OperatorMessageInfo{
				BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "SSL证书申请成功", Server: "未命名服务器"},
				OperaCnt:        tc.raw,
			})
			if containsHanForNotifyTest(content) || strings.Contains(content, "Operation failed") || strings.Contains(content, "Не удалось выполнить операцию") {
				t.Fatalf("%s/%s operator format bad: %q", tc.name, lang, content)
			}
			for _, w := range tc.want {
				if !strings.Contains(content, w) {
					t.Fatalf("%s/%s operator format lost %q in %q", tc.name, lang, w, content)
				}
			}
		}
		if zh := localizeNotifyFreeText("zh_CN", tc.raw); zh != tc.raw {
			t.Fatalf("%s zh free text changed: %q != %q", tc.name, zh, tc.raw)
		}
		msg := innerbean.OperatorMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "SSL证书申请成功", Server: "未命名服务器"},
			OperaCnt:        tc.raw,
		}
		lmt, ltitle, lcontent := WafNotifySenderServiceApp.FormatOperatorMessage(msg)
		zmt, ztitle, zcontent := FormatOperatorMessageForLang("zh_CN", msg)
		if lmt != zmt || ltitle != ztitle || lcontent != zcontent {
			t.Fatalf("%s zh operator diverged: %q/%q/%q vs %q/%q/%q", tc.name, lmt, ltitle, lcontent, zmt, ztitle, zcontent)
		}
	}
}

// RuleInfo с пользовательским хвостом (Han): системный префикс переведён,
// хвост сохранён дословно, generic-ошибки нет.
func TestNotifyFixRuleInfoUserTails(t *testing.T) {
	cases := []struct {
		name     string
		rule     string
		tail     string
		enPrefix string
		ruPrefix string
	}{
		{"sensitive word", "敏感词检测：我的词", "我的词", "Stop-word detected", "Обнаружено стоп-слово"},
		{"custom rule", "自定义规则:公司内网拦截", "公司内网拦截", "Custom rule", "Пользовательское правило"},
	}
	for _, tc := range cases {
		for _, lang := range []string{"en_US", "ru_RU"} {
			prefix := tc.enPrefix
			if lang == "ru_RU" {
				prefix = tc.ruPrefix
			}
			out := localizeNotifyRuleInfo(lang, tc.rule)
			if !strings.Contains(out, prefix) || !strings.Contains(out, tc.tail) {
				t.Fatalf("%s/%s rule info lost prefix/tail: %q", tc.name, lang, out)
			}
			if strings.Contains(out, "Operation failed") || strings.Contains(out, "Не удалось выполнить операцию") {
				t.Fatalf("%s/%s rule info generic failure: %q", tc.name, lang, out)
			}

			_, _, content := FormatRuleMessageForLang(lang, innerbean.RuleMessageInfo{
				BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "命中保护规则", Server: "未命名服务器"},
				Domain:          "example.com",
				RuleInfo:        tc.rule,
				Ip:              "1.2.3.4",
			})
			if !strings.Contains(content, prefix) || !strings.Contains(content, tc.tail) {
				t.Fatalf("%s/%s rule message lost prefix/tail: %q", tc.name, lang, content)
			}
			if strings.Contains(content, "Operation failed") || strings.Contains(content, "Не удалось выполнить операцию") {
				t.Fatalf("%s/%s rule message generic failure: %q", tc.name, lang, content)
			}
		}
		if zh := localizeNotifyRuleInfo("zh_CN", tc.rule); zh != tc.rule {
			t.Fatalf("%s zh rule info changed: %q != %q", tc.name, zh, tc.rule)
		}
	}
}

// wafenginecore/wafengine.go: ErrorType «反向代理环路» и реальный ErrorMsg с Host/IP/числами.
func TestNotifyFixReverseProxyLoopError(t *testing.T) {
	errorMsg := fmt.Sprintf("检测到反向代理环路，已拦截。Host:%s 访客IP:%s 跳数:%d(阈值:%d)，请检查该站点后端是否回指SamWaf自身",
		"www.example.com", "203.0.113.7", 5, 3)
	const errorType = "反向代理环路"
	const ts = "2026-12-30 10:00:00"

	msg := innerbean.SystemErrorMessageInfo{
		BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "反向代理环路拦截", Server: "未命名服务器"},
		ErrorType:       errorType,
		ErrorMsg:        errorMsg,
		Time:            ts,
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		mt, title, content := FormatSystemErrorMessageFromBeanForLang(lang, msg)
		if mt != "system_error" || title == "" || content == "" {
			t.Fatalf("%s empty format: mt=%q title=%q content=%q", lang, mt, title, content)
		}
		if containsHanForNotifyTest(title) || containsHanForNotifyTest(content) {
			t.Fatalf("%s Han left: title=%q content=%q", lang, title, content)
		}
		if strings.Contains(content, "Operation failed") || strings.Contains(content, "Не удалось выполнить операцию") {
			t.Fatalf("%s generic failure: %q", lang, content)
		}
		for _, want := range []string{"www.example.com", "203.0.113.7", "5", "3"} {
			if !strings.Contains(content, want) {
				t.Fatalf("%s lost %q in %q", lang, want, content)
			}
		}
		wantType := "Reverse proxy loop"
		if lang == "ru_RU" {
			wantType = "Цикл обратного прокси"
		}
		if !strings.Contains(content, wantType) {
			t.Fatalf("%s lost error type %q in %q", lang, wantType, content)
		}
	}
	if zh := localizeNotifyFreeText("zh_CN", errorMsg); zh != errorMsg {
		t.Fatalf("zh error msg changed: %q != %q", zh, errorMsg)
	}
	if zh := localizeNotifyFreeText("zh_CN", errorType); zh != errorType {
		t.Fatalf("zh error type changed: %q != %q", zh, errorType)
	}
}

// Реальные литералы аудита/уведомлений единого доступа и HTTP Auth:
// IP и числа сохранены, Han нет, generic-ошибки нет; zh байт-в-байт.
func TestNotifyFixAccessAuditProducerMessages(t *testing.T) {
	cases := []struct {
		name      string
		eventName string
		message   string
		want      []string
	}{
		{"locked", "登录失败次数超限，已锁定", "登录失败次数过多，请 3 分钟后再试", []string{"3"}},
		{"account locked", "登录失败次数超限，已锁定", "该账号登录失败次数过多，请 5 分钟后再试", []string{"5"}},
		{"ticket replay invalid", "票据重放或伪造", "票据无效、已过期或已被使用", nil},
		{"ticket site mismatch", "票据重放或伪造", "票据与当前站点不匹配", nil},
		{"bad return", "回跳地址异常，疑似开放重定向攻击", "回跳地址校验失败，疑似开放重定向尝试", nil},
		{"http auth locked", "网站密码失败超限，已锁定", "网站密码连续输错10次，该IP已锁定3分钟", []string{"10", "3"}},
		{"account unavailable on ticket", "未认证访问被拦截", "换票时账号已不可用：账号已禁用", nil},
		{"otp account unavailable", "登录失败次数超限，已锁定", "二次验证通过但账号已不可用：账号已过有效期", nil},
	}
	for _, tc := range cases {
		msg := innerbean.AccessMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "统一访问认证", Server: "未命名服务器"},
			EventName:       tc.eventName,
			AccountName:     "zhangsan",
			Host:            "oa.example.com",
			Url:             "https://oa.example.com/",
			Ip:              "1.2.3.4",
			Location:        "中国 浙江省 杭州市",
			Message:         tc.message,
			Time:            "2026-12-30 10:00:00",
			Abnormal:        true,
		}
		for _, lang := range []string{"en_US", "ru_RU"} {
			mt, title, content := FormatAccessMessageFromBeanForLang(lang, msg)
			if mt == "" || title == "" || content == "" {
				t.Fatalf("%s/%s empty format", tc.name, lang)
			}
			if containsHanForNotifyTest(title) || containsHanForNotifyTest(content) {
				t.Fatalf("%s/%s Han left: title=%q content=%q", tc.name, lang, title, content)
			}
			if strings.Contains(content, "Operation failed") || strings.Contains(content, "Не удалось выполнить операцию") {
				t.Fatalf("%s/%s generic failure: %q", tc.name, lang, content)
			}
			if !strings.Contains(content, "1.2.3.4") {
				t.Fatalf("%s/%s lost IP: %q", tc.name, lang, content)
			}
			for _, want := range tc.want {
				if !strings.Contains(content, want) {
					t.Fatalf("%s/%s lost %q in %q", tc.name, lang, want, content)
				}
			}

			out := localizeNotifyFreeText(lang, tc.message)
			if containsHanForNotifyTest(out) {
				t.Fatalf("%s/%s message Han left: %q", tc.name, lang, out)
			}
			if strings.Contains(out, "Operation failed") || strings.Contains(out, "Не удалось выполнить операцию") {
				t.Fatalf("%s/%s message generic failure: %q", tc.name, lang, out)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Fatalf("%s/%s message lost %q in %q", tc.name, lang, want, out)
				}
			}
		}
		if zh := localizeNotifyFreeText("zh_CN", tc.message); zh != tc.message {
			t.Fatalf("%s zh message changed: %q != %q", tc.name, zh, tc.message)
		}
	}
}

// api/waf_login.go: ErrorMsg «密码错误超限，IP:... (中国,浙江省,杭州市,,,)» —
// IP и локализованный регион сохранены, Han и generic-ошибки нет.
func TestNotifyFixLoginErrorMsgGeo(t *testing.T) {
	raw := fmt.Sprintf("密码错误超限，IP:%s (%s)", "203.0.113.9", strings.Join([]string{"中国", "浙江省", "杭州市", "", ""}, ","))
	for _, lang := range []string{"en_US", "ru_RU"} {
		wantCountry := "China"
		if lang == "ru_RU" {
			wantCountry = "Китай"
		}
		out := localizeNotifyFreeText(lang, raw)
		if containsHanForNotifyTest(out) {
			t.Fatalf("%s Han left: %q", lang, out)
		}
		if strings.Contains(out, "Operation failed") || strings.Contains(out, "Не удалось выполнить операцию") {
			t.Fatalf("%s generic failure: %q", lang, out)
		}
		if !strings.Contains(out, "203.0.113.9") || !strings.Contains(out, wantCountry) {
			t.Fatalf("%s lost IP/country: %q", lang, out)
		}
	}
	if zh := localizeNotifyFreeText("zh_CN", raw); zh != raw {
		t.Fatalf("zh login error changed: %q != %q", zh, raw)
	}
}

// Реальный формат Ip из wafenginecore/error_process.go и tamper.go:
// fmt.Sprintf("%s (%s)", ip, utils.GetCountry(ip)) даёт «IP ([中国 ...])».
// Скобки снимаются, страна/регион/провайдер переводятся, Unknown не появляется.
func TestNotifyFixIPWithBracketGeo(t *testing.T) {
	publicIP := fmt.Sprintf("%s (%s)", "223.5.5.5", []string{"中国", "华东", "浙江省", "杭州市", "电信"})
	privateIP := fmt.Sprintf("%s (%s)", "192.168.1.5", []string{"内网"})
	if !strings.Contains(publicIP, "[中国") || !strings.HasSuffix(publicIP, "电信])") {
		t.Fatalf("unexpected producer IP format: %q", publicIP)
	}
	if !strings.Contains(privateIP, "[内网]") {
		t.Fatalf("unexpected private IP format: %q", privateIP)
	}

	for _, lang := range []string{"en_US", "ru_RU"} {
		wantCountry := "China"
		wantLAN := "Local network"
		if lang == "ru_RU" {
			wantCountry = "Китай"
			wantLAN = "Локальная сеть"
		}

		gotPublic := localizeNotifyIPForLang(lang, publicIP)
		if containsHanForNotifyTest(gotPublic) || strings.ContainsAny(gotPublic, "[]") {
			t.Fatalf("%s public IP bad: %q", lang, gotPublic)
		}
		if strings.Contains(gotPublic, "Unknown") || strings.Contains(gotPublic, "Неизвестно") {
			t.Fatalf("%s public IP became Unknown: %q", lang, gotPublic)
		}
		if !strings.HasPrefix(gotPublic, "223.5.5.5 (") || !strings.Contains(gotPublic, wantCountry) || !strings.Contains(gotPublic, "China Telecom") {
			t.Fatalf("%s public IP lost IP/country/ISP: %q", lang, gotPublic)
		}

		gotPrivate := localizeNotifyIPForLang(lang, privateIP)
		if containsHanForNotifyTest(gotPrivate) || strings.ContainsAny(gotPrivate, "[]") || strings.Contains(gotPrivate, "Unknown") || strings.Contains(gotPrivate, "Неизвестно") {
			t.Fatalf("%s private IP bad: %q", lang, gotPrivate)
		}
		if !strings.HasPrefix(gotPrivate, "192.168.1.5 (") || !strings.Contains(gotPrivate, wantLAN) {
			t.Fatalf("%s private IP lost IP/LAN: %q", lang, gotPrivate)
		}

		// Через полный формат RuleMessageInfo.
		_, _, content := FormatRuleMessageForLang(lang, innerbean.RuleMessageInfo{
			BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "命中保护规则", Server: "未命名服务器"},
			Domain:          "example.com",
			RuleInfo:        "目录穿越漏洞",
			Ip:              publicIP,
		})
		if containsHanForNotifyTest(content) || strings.Contains(content, "Unknown") || strings.Contains(content, "Неизвестно") || strings.ContainsAny(content, "[]") {
			t.Fatalf("%s rule message IP bad: %q", lang, content)
		}
		if !strings.Contains(content, "223.5.5.5") || !strings.Contains(content, wantCountry) {
			t.Fatalf("%s rule message lost IP/country: %q", lang, content)
		}

		// Частичный успех: неизвестный город не сбрасывает найденную страну в Unknown.
		partial := fmt.Sprintf("%s (%s)", "223.5.5.5", []string{"中国", "某不存在的镇"})
		gotPartial := localizeNotifyIPForLang(lang, partial)
		if containsHanForNotifyTest(gotPartial) || strings.Contains(gotPartial, "Unknown") || strings.Contains(gotPartial, "Неизвестно") {
			t.Fatalf("%s partial IP bad: %q", lang, gotPartial)
		}
		if !strings.Contains(gotPartial, "223.5.5.5") || !strings.Contains(gotPartial, wantCountry) {
			t.Fatalf("%s partial IP lost IP/country: %q", lang, gotPartial)
		}
	}

	if zh := localizeNotifyIPForLang("zh_CN", publicIP); zh != publicIP {
		t.Fatalf("zh public IP changed: %q != %q", zh, publicIP)
	}
	if zh := localizeNotifyIPForLang("zh_CN", privateIP); zh != privateIP {
		t.Fatalf("zh private IP changed: %q != %q", zh, privateIP)
	}
	_, _, zhContent := FormatRuleMessageForLang("zh_CN", innerbean.RuleMessageInfo{
		BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "命中保护规则", Server: "未命名服务器"},
		Domain:          "example.com",
		RuleInfo:        "目录穿越漏洞",
		Ip:              publicIP,
	})
	if !strings.Contains(zhContent, publicIP) {
		t.Fatalf("zh rule message IP changed: %q", zhContent)
	}
}

// Неизвестный системный Han: нейтральная метка (не «неудача»), не-Han параметры
// сохранены; пользовательские имена Server/OperaCnt/правил сохраняются как есть.
func TestNotifyFixFallbackNeutralAndUserNames(t *testing.T) {
	if got := localizeNotifyFreeText("en_US", "某个未知的系统事件"); got != "Notification" {
		t.Fatalf("en unknown got %q, want Notification", got)
	}
	if got := localizeNotifyFreeText("ru_RU", "某个未知的系统事件"); got != "Уведомление" {
		t.Fatalf("ru unknown got %q, want Уведомление", got)
	}

	mixed := "某个未知系统事件 example.com 42"
	en := localizeNotifyFreeText("en_US", mixed)
	if containsHanForNotifyTest(en) || strings.Contains(en, "Operation failed") ||
		!strings.Contains(en, "example.com") || !strings.Contains(en, "42") {
		t.Fatalf("en mixed fallback bad: %q", en)
	}
	ru := localizeNotifyFreeText("ru_RU", mixed)
	if containsHanForNotifyTest(ru) || strings.Contains(ru, "Не удалось выполнить операцию") ||
		!strings.Contains(ru, "example.com") || !strings.Contains(ru, "42") {
		t.Fatalf("ru mixed fallback bad: %q", ru)
	}

	_, title, content := FormatOperatorMessageForLang("en_US", innerbean.OperatorMessageInfo{
		BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "提示信息", Server: "我的服务器"},
		OperaCnt:        "公司内网拦截规则",
	})
	if title == "" || !strings.Contains(content, "我的服务器") || !strings.Contains(content, "公司内网拦截规则") {
		t.Fatalf("custom server/operation name not preserved: title=%q content=%q", title, content)
	}
	if strings.Contains(content, "Operation failed") {
		t.Fatalf("custom server/operation name produced generic failure: %q", content)
	}

	_, _, ruleContent := FormatRuleMessageForLang("ru_RU", innerbean.RuleMessageInfo{
		BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "命中保护规则", Server: "我的服务器"},
		Domain:          "example.com",
		RuleInfo:        "公司内网拦截规则",
		Ip:              "1.2.3.4",
	})
	if !strings.Contains(ruleContent, "我的服务器") || !strings.Contains(ruleContent, "公司内网拦截规则") {
		t.Fatalf("custom rule name/server not preserved: %q", ruleContent)
	}
	if strings.Contains(ruleContent, "Не удалось выполнить операцию") || strings.Contains(ruleContent, "Operation failed") {
		t.Fatalf("custom rule name/server generic failure: %q", ruleContent)
	}

	vars := map[string]string{
		"Server":   "我的服务器",
		"OperaCnt": "公司内网拦截规则",
		"RuleInfo": "公司内网拦截规则",
		"Message":  "某个未知的系统事件 example.com",
	}
	localizeNotifyVars(vars, "en_US")
	if vars["Server"] != "我的服务器" || vars["OperaCnt"] != "公司内网拦截规则" || vars["RuleInfo"] != "公司内网拦截规则" {
		t.Fatalf("vars user data changed: %+v", vars)
	}
	if containsHanForNotifyTest(vars["Message"]) || !strings.Contains(vars["Message"], "example.com") || strings.Contains(vars["Message"], "Operation failed") {
		t.Fatalf("vars unknown system message bad: %q", vars["Message"])
	}
}
