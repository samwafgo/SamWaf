package i18n

import (
	"slices"
	"strings"
	"testing"
	"unicode"
)

func labelHasHan(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Han, r) })
}

func assertNoHanLabel(t *testing.T, label, s string) {
	t.Helper()
	if labelHasHan(s) {
		t.Fatalf("%s still has Han: %q", label, s)
	}
}

func TestRuleLabelKnownMarkers(t *testing.T) {
	// реальные системные маркеры RULE (движок/спецзащита/события/капча).
	noHanCases := []string{
		"目录穿越漏洞", "SQL注入", "XSS跨站注入", "扫描工具", "防盗链保护",
		"【全局】触发IP频次访问限制", "【局部】触发IP频次访问限制", "【全局】URL黑名单",
		"RCE:存在OS命令注入", "RCE:存在OS命令注入(反混淆)", "RCE:存在PHP rce攻击",
		"RCE:未知", "OWASP:942100", "OWASP:942100(引擎内置拦截)",
		"OWASP:949110(请求体超限)",
		"观察模式:疑似SQL注入", "观察模式:疑似目录穿越漏洞",
		"静态文件安全检查: 访问敏感文件", "静态文件安全检查: 访问敏感路径",
		"图形验证码行为校验未通过:点击次数异常",
		"图形验证码行为校验未通过: 检测到自动化环境特征",
		"AI检测:异常请求", "AI检测:命令执行", "AI检测:注入攻击",
		"CC人机验证", "CC人机验证-免挑战期内放行", "CC人机验证-本轮已通过",
		"CC紧急模式", "CC紧急模式-免挑战期内放行", "CC观察",
		"命中验证码排除URL，本次未挑战",
		"专项防护:SAMWAF-100001", "专项防护:SAMWAF-100002(观察)",
		"专项防护:SAMWAF-100003（脱敏）", "专项防护:SAMWAF-100004",
		"专项防护:SAMWAF-200001(脱敏)", "专项防护:SAMWAF-300001观察",
		"专项防护:SAMWAF-300002", "专项防护: Fastjson反序列化",
		"专项防护: 敏感凭证响应泄露", "专项防护:JNDI/Log4Shell注入",
		"验证通过", "ACME证书校验", "正常", "黑名单", "白名单",
		"CC封禁", "规则封禁", "统一访问认证", "反向代理环路",
	}
	for _, lang := range []string{langEN, langRU} {
		for _, raw := range noHanCases {
			got := RuleLabel(lang, raw)
			assertNoHanLabel(t, lang+" "+raw, got)
			if got == raw {
				if raw == "OWASP:942100" {
					continue
				}
				t.Fatalf("%s: marker %q was not translated", lang, raw)
			}
			wantFilterHit := RuleFilterValues(got)
			if !slices.Contains(wantFilterHit, raw) {
				t.Fatalf("%s: RuleFilterValues(%q) = %v, want stored %q", lang, got, wantFilterHit, raw)
			}
		}
	}

	// пользовательский хвост остаётся как есть, префикс переводится.
	userTails := []struct {
		raw      string
		contains string
	}{
		{"敏感词检测：我的词", "我的词"},
		{"敏感词检测：词一,词二", "词一,词二"},
		{"自定义规则放行:my rule", "my rule"},
		{"自定义规则记录:用户规则,", "用户规则"},
		{"CC人机验证:myrule", "myrule"},
		{"触发CC防护规则:mycc", "mycc"},
		{"CC人机验证:myrule / 命中验证码排除URL，本次未挑战", "myrule"},
		{"人机验证来源:myrule", "myrule"},
	}
	for _, lang := range []string{langEN, langRU} {
		for _, tc := range userTails {
			got := RuleLabel(lang, tc.raw)
			if !strings.Contains(got, tc.contains) {
				t.Fatalf("%s: user tail lost for %q: got %q", lang, tc.raw, got)
			}
			vals := RuleFilterValues(got)
			if !slices.Contains(vals, trimRuleTrailingComma(tc.raw)) {
				t.Fatalf("%s: RuleFilterValues(%q) = %v, want %q", lang, got, vals, trimRuleTrailingComma(tc.raw))
			}
		}
	}
}

func TestRuleLabelZhIsBase(t *testing.T) {
	all := []string{
		"目录穿越漏洞", "SQL注入", "RCE:存在OS命令注入", "OWASP:942100(引擎内置拦截)",
		"敏感词检测：词", "自定义规则放行:user", "观察模式:疑似SQL注入",
		"专项防护:SAMWAF-100001(观察)", "专项防护: Fastjson反序列化",
		"SQL注入,目录穿越漏洞,", "CC人机验证:foo",
	}
	for _, raw := range all {
		want := raw
		if strings.HasSuffix(raw, ",") {
			want = strings.TrimSuffix(raw, ",")
		}
		if got := RuleLabel(langZH, raw); got != want {
			t.Fatalf("zh_CN %q = %q, want %q", raw, got, want)
		}
	}
	// пустой/неизвестный/некитайский текст не ломается
	for _, lang := range []string{langEN, langRU} {
		if got := RuleLabel(lang, "custom user rule"); got != "custom user rule" {
			t.Fatalf("%s passthrough changed: %q", lang, got)
		}
	}
}

func TestRuleLabelAllRuleTermsNoHan(t *testing.T) {
	for _, e := range ruleTermEntries {
		if !labelHasHan(e.Zh) {
			continue
		}
		for _, lang := range []string{langEN, langRU} {
			got := RuleLabel(lang, e.Zh)
			assertNoHanLabel(t, lang+" "+e.Zh, got)
			if slices.Contains(RuleFilterValues(got), e.Zh) == false {
				t.Fatalf("%s: filter of %q (%q) misses %q", lang, got, e.Zh, e.Zh)
			}
		}
	}
}

func TestRuleLabelSpecialProtectionAllIDs(t *testing.T) {
	if len(specialProtectionEntries) != 7 {
		t.Fatalf("expected 7 special protection rules, got %d", len(specialProtectionEntries))
	}
	for _, e := range specialProtectionEntries {
		inputs := []string{
			"专项防护:" + e.ID,
			"专项防护: " + e.ID,
			"专项防护:" + e.Name.Zh,
			"专项防护: " + e.Name.Zh,
		}
		for _, lang := range []string{langEN, langRU} {
			wantName := e.Name.En
			if lang == langRU {
				wantName = e.Name.Ru
			}
			for _, in := range inputs {
				got := RuleLabel(lang, in)
				if !strings.Contains(got, wantName) {
					t.Fatalf("%s %q = %q, want name %q", lang, in, got, wantName)
				}
				assertNoHanLabel(t, lang+" "+in, got)
				if vals := RuleFilterValues(got); !slices.Contains(vals, in) {
					t.Fatalf("%s filter(%q) = %v, want %q", lang, got, vals, in)
				}
			}
			for _, sfx := range []struct{ zh, loc string }{
				{"观察", "Observe"}, {"脱敏", "Masked"},
			} {
				if lang == langRU {
					if sfx.zh == "观察" {
						sfx.loc = "Наблюдение"
					} else {
						sfx.loc = "Маскирование"
					}
				}
				in := "专项防护:" + e.ID + "(" + sfx.zh + ")"
				got := RuleLabel(lang, in)
				if !strings.Contains(got, wantName) || !strings.Contains(got, sfx.loc) {
					t.Fatalf("%s %q = %q", lang, in, got)
				}
				if vals := RuleFilterValues(got); !slices.Contains(vals, in) {
					t.Fatalf("%s filter(%q) = %v, want %q", lang, got, vals, in)
				}
			}
		}
	}
}

func TestRuleFilterValuesTrailingCommaAndUnknown(t *testing.T) {
	for _, marker := range []string{"SQL注入", "SQL注入,", "目录穿越漏洞,", "触发IP频次访问限制,"} {
		for _, lang := range []string{langZH, langEN, langRU} {
			label := RuleLabel(lang, marker)
			if slices.Contains(RuleFilterValues(label), marker) == false {
				t.Fatalf("%s: filter(%q) misses %q", lang, label, marker)
			}
		}
	}
	// Unknown/custom rules may be stored with the engine's trailing comma
	// ("custom user rule,"), so the filter keeps both raw and comma variants.
	if got := RuleFilterValues("不存在的神秘规则"); !slices.Equal(got, []string{"不存在的神秘规则", "不存在的神秘规则,"}) {
		t.Fatalf("unknown filter changed: %v", got)
	}
	if got := RuleFilterValues("custom user rule"); !slices.Equal(got, []string{"custom user rule", "custom user rule,"}) {
		t.Fatalf("unknown ascii filter changed: %v", got)
	}
}

func TestRuleFilterPrefix(t *testing.T) {
	cases := map[string]string{
		"OWASP:":             "OWASP:",
		"owasp":              "OWASP:",
		"Special protection": "专项防护:",
		"专项防护":               "专项防护:",
		"Специальная защита": "专项防护:",
		"RCE":                "RCE:",
		"Stop-word detected": "敏感词检测",
		"敏感词检测":              "敏感词检测",
		"Custom rule allow":  "自定义规则放行",
		"Наблюдение CC":      "CC观察",
		"CC challenge":       "CC人机验证",
		"Watch mode":         "观察模式",
		"AI detection":       "AI检测",
		"OWASP:942100":       "",
		"SQL injection":      "",
		"专项防护:SAMWAF-100001": "",
		"敏感词检测：词":            "",
		"Static file security check: Sensitive file access": "",
	}
	for in, want := range cases {
		if got := RuleFilterPrefix(in); got != want {
			t.Fatalf("RuleFilterPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestActionLabelsCodesFilters(t *testing.T) {
	markers := []struct {
		raw  string
		code string
	}{
		{"放行", "pass"},
		{"通过", "pass"},
		{"阻止", "block"},
		{"禁止", "forbid"},
		{"客户端断开", "close"},
	}
	for _, m := range markers {
		if got := ActionCode(m.raw); got != m.code {
			t.Fatalf("ActionCode(%q) = %q, want %q", m.raw, got, m.code)
		}
		for _, lang := range []string{langZH, langEN, langRU} {
			label := ActionLabel(lang, m.raw)
			if lang == langZH {
				if label != m.raw {
					t.Fatalf("zh ActionLabel(%q) = %q", m.raw, label)
				}
			} else {
				assertNoHanLabel(t, lang+" action "+m.raw, label)
			}
			vals := ActionFilterValues(label)
			if !slices.Contains(vals, m.raw) {
				t.Fatalf("%s ActionFilterValues(%q) = %v, want %q", lang, label, vals, m.raw)
			}
		}
	}
	for _, code := range []string{"pass", "block", "forbid", "close", "other"} {
		if got := ActionCode(code); got != code {
			t.Fatalf("ActionCode(%q) = %q", code, got)
		}
	}
	blockInputs := []string{"block", "Заблокировано", "Blocked", "阻止", "拦截"}
	for _, in := range blockInputs {
		if !slices.Contains(ActionFilterValues(in), "阻止") {
			t.Fatalf("ActionFilterValues(%q) misses 阻止: %v", in, ActionFilterValues(in))
		}
	}
	if !slices.Contains(ActionFilterValues("pass"), "放行") || !slices.Contains(ActionFilterValues("pass"), "通过") {
		t.Fatalf("ActionFilterValues(pass) must cover both 放行 and 通过")
	}
	if got := ActionCode("unknown-weird"); got != "other" {
		t.Fatalf("unknown action code = %q", got)
	}
	if got := ActionLabel(langEN, "未知动作"); got != "未知动作" {
		t.Fatalf("unknown Chinese action should pass through: %q", got)
	}
}

func TestStatusGuestMaskedPrefix(t *testing.T) {
	statusCases := map[string]struct{ en, ru string }{
		"阻止访问":   {"Access blocked", "Доступ заблокирован"},
		"连接关闭":   {"Connection closed", "Соединение закрыто"},
		"200 OK": {"200 OK", "200 OK"},
	}
	for raw, want := range statusCases {
		if got := StatusLabel(langZH, raw); got != raw {
			t.Fatalf("zh StatusLabel(%q) = %q", raw, got)
		}
		if got := StatusLabel(langEN, raw); got != want.en {
			t.Fatalf("en StatusLabel(%q) = %q, want %q", raw, got, want.en)
		}
		if got := StatusLabel(langRU, raw); got != want.ru {
			t.Fatalf("ru StatusLabel(%q) = %q, want %q", raw, got, want.ru)
		}
	}
	guestCases := map[string]struct{ en, ru string }{
		"正常访客":      {"Normal visitor", "Обычный посетитель"},
		"可疑用户":      {"Suspicious user", "Подозрительный пользователь"},
		"触发敏感词":     {"Stop-word triggered", "Сработало стоп-слово"},
		"Googlebot": {"Googlebot", "Googlebot"},
	}
	for raw, want := range guestCases {
		if got := GuestLabel(langZH, raw); got != raw {
			t.Fatalf("zh GuestLabel(%q) = %q", raw, got)
		}
		if got := GuestLabel(langEN, raw); got != want.en {
			t.Fatalf("en GuestLabel(%q) = %q, want %q", raw, got, want.en)
		}
		if got := GuestLabel(langRU, raw); got != want.ru {
			t.Fatalf("ru GuestLabel(%q) = %q, want %q", raw, got, want.ru)
		}
	}
	if got := MaskedBodyPrefix(langZH); got != "【已脱敏】" {
		t.Fatalf("zh masked prefix = %q", got)
	}
	if got := MaskedBodyPrefix(""); got != "【已脱敏】" {
		t.Fatalf("default masked prefix = %q", got)
	}
	if got := MaskedBodyPrefix(langEN); got != "[Redacted]" {
		t.Fatalf("en masked prefix = %q", got)
	}
	if got := MaskedBodyPrefix(langRU); got != "【Скрыто】" {
		t.Fatalf("ru masked prefix = %q", got)
	}
}

func TestGeoDetailLabelAllRegionsAndISP(t *testing.T) {
	if len(geoRegions) != 34 {
		t.Fatalf("expected 34 regions, got %d", len(geoRegions))
	}
	seen := map[string]bool{}
	for _, e := range geoRegions {
		seen[e.Zh] = true
		inputs := append([]string{e.Zh, e.En, e.Ru}, geoRegionVariants[e.Zh]...)
		for _, in := range inputs {
			if got := GeoDetailLabel(langZH, in); got != in {
				t.Fatalf("zh GeoDetailLabel(%q) = %q", in, got)
			}
			en := GeoDetailLabel(langEN, in)
			if en != e.En {
				t.Fatalf("en GeoDetailLabel(%q) = %q, want %q", in, en, e.En)
			}
			assertNoHanLabel(t, "en geo "+in, en)
			ru := GeoDetailLabel(langRU, in)
			if ru != e.Ru {
				t.Fatalf("ru GeoDetailLabel(%q) = %q, want %q", in, ru, e.Ru)
			}
			assertNoHanLabel(t, "ru geo "+in, ru)
		}
	}
	if len(seen) != 34 {
		t.Fatalf("duplicate region names: %d unique", len(seen))
	}
	for _, isp := range []string{"阿里云", "腾讯云", "华为云", "中国电信", "中国联通", "中国移动"} {
		for _, lang := range []string{langEN, langRU} {
			got := GeoDetailLabel(lang, isp)
			assertNoHanLabel(t, lang+" isp "+isp, got)
			if got == isp {
				t.Fatalf("%s ISP %q not translated", lang, isp)
			}
		}
	}
	for _, lang := range []string{langEN, langRU} {
		if got := GeoDetailLabel(lang, "Moscow"); got != "Moscow" {
			t.Fatalf("unknown region changed: %q", got)
		}
		if got := GeoDetailLabel(lang, "未知地点"); got != "" {
			t.Fatalf("unknown Han value must become empty to avoid Han in UI: %q", got)
		}
	}
}

func TestCustomAndMultiRuleFilterRoundTrip(t *testing.T) {
	// Unknown custom rule stored by engine with trailing comma: "Block my API,"
	label := RuleLabel("en_US", "Block my API,")
	if label != "Block my API" {
		t.Fatalf("custom label = %q", label)
	}
	vals := RuleFilterValues(label)
	found := false
	for _, v := range vals {
		if v == "Block my API," {
			found = true
		}
	}
	if !found {
		t.Errorf("filter values for custom label %q missing stored comma form: %v", label, vals)
	}

	// Engine joins multiple matched rules with "," and trailing comma.
	stored := "SQL注入,目录穿越漏洞,"
	en := RuleLabel("en_US", stored)
	if en == "" || hasHanLabel(en) || !strings.Contains(en, "SQL injection") || !strings.Contains(en, ", ") {
		t.Errorf("multi-rule en label = %q", en)
	}
	ru := RuleLabel("ru_RU", stored)
	if ru == "" || hasHanLabel(ru) {
		t.Errorf("multi-rule ru label = %q", ru)
	}
	vals = RuleFilterValues(en)
	for _, want := range []string{stored, "SQL注入,目录穿越漏洞", "SQL注入,", "目录穿越漏洞,"} {
		found = false
		for _, v := range vals {
			if v == want {
				found = true
			}
		}
		if !found {
			t.Errorf("multi-rule filter values %v missing %q", vals, want)
		}
	}
}
