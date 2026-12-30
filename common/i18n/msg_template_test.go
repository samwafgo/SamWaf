package i18n

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
)

func TestMessageFormatTemplatesAllCatalogVerbs(t *testing.T) {
	examples := map[string][]any{
		"%s端口 %d 已被占用":           {"TCP", 8080},
		"【%s】只接受 %s 文件，请确认后重新上传": {"plugin", "zip"},
		"单次最多批量删除 %d 个文件":        {100},
		"已删除 %d 条":               {3},
		"已取消 %d 条标记":             {4},
		"已标记 %d 条":               {5},
		"当前访问IP(%s)不在新白名单中，保存后将无法访问管理端，请先将自己的IP加入白名单": {"203.0.113.7"},
		"当前访问域名(%s)不在新白名单中，保存后将无法访问管理端，请先将当前域名加入白名单":  {"admin.example.com"},
		"成功删除 %d 个文件":            {2},
		"成功删除 %d 个文件，失败 %d 个":    {2, 1},
		"成功删除 %d 条敏感词记录":         {6},
		"成功删除 %d 条记录":            {7},
		"成功删除所有检测方向为 %s 的敏感词":    {"in"},
		"成功清理 %d 条过期规则":          {8},
		"批量删除失败，共 %d 个文件未删除":     {9},
		"批量标记失败(已处理%d条): %s":     {3, "SQLSTATE 42P01"},
		"批量添加完成：新增 %d 条，跳过 %d 条": {10, 2},
		"批量添加成功，共封禁 %d 个IP":      {11},
		"文件 %s 删除成功":             {"a.txt"},
		"更新成功，但 %s 过宽：这种网段无法用来判定代理头里的哪个IP是客户端，代理头将不被采信、仍按网络层IP识别（IP白名单与登录失败锁定也按它判定）。容器/内网部署请改填上游代理的地址或 private": {"10.0.0.0/8"},
		"检测到运行在容器(%v)中，已阻止应用内升级。":                 {"docker"},
		"获取ZeroSSL EAB凭证失败: %s":                   {"timeout"},
		"读取目录失败: %v":                              {"/tmp/x"},
		"非法的CIDR: %s":                             {"10.0.0.0/33"},
		"非法的IP: %s":                               {"1.2.3.4"},
		"非法的来源(需形如 https://example.com[:端口]): %s": {"https://a.example.com"},
		// Дополнительный каталог валидации/retention/ip-lookup (msg_validation_extra.go).
		"后端域名不能包含端口号，请将端口填写到「后端端口」中，例如 http://%s": {"example.com"},
		"可信代理网段不合法: %s": {"10.0.0.0/8"},
		"中心库尚未拉取到 [%s] 的回源段，且未填写可信代理网段：这样来源校验会全部失败，WAF 只能取到 CDN 回源节点的IP，一旦触发封禁会误封整个节点导致全站不可访问。请到【CDN回源IP】页开启自动拉取或立即拉取一次；若该厂商不开放回源段API(如 EdgeOne/阿里云免费版)，请把控制台里的回源IP段填到「可信代理网段」": {"aliyun"},
		"排除清单无法识别的IP模式: %s":                            {"1.2.3"},
		"可用磁盘空间不足，无法安全执行 VACUUM：需要至少 %v MB，当前仅剩 %v MB": {24.7, 3.2},
		"当前数据库驱动 %s 不支持在线空间压缩":                         {"mysql"},
		"未找到表 %s 对应的保留策略":                              {"logs"},
		"统计库 VACUUM 失败: %w":                            {"boom"},
		"PostgreSQL VACUUM 失败: %w":                     {"boom"},
		"VACUUM 失败: %w":                                {"boom"},
		"wal_checkpoint 失败: %w":                        {"boom"},
		"表不在清理白名单内: %q":                                {"users"},
		"非法天数字段: %q":                                   {"x"},
		"非法天数字段类型: %q":                                 {"x"},
		"非法排序字段: %q":                                   {"x"},
		"非法排序方向: %q":                                   {"x"},
		"获取分库列表失败: %s":                                 {"timeout"},
		"不支持的回源SNI模式: %s":                              {"x"},
		"不支持的gRPC回源方式: %s（仅支持 auto/h2c/tls_h2）":        {"http2"},
		"不是合法的IP地址或网段：%s":                              {"bad"},
		"同步完成，成功 %d 个":                                 {3},
		"同步完成，成功 %d 个，失败 %d 个":                         {3, 1},
		"添加成功：已从 %d 个渠道剔除 %d 条，WAF 层已即时生效，系统防火墙正在后台重建": {2, 5},
		"添加成功，但**未匹配到任何威胁情报条目**：该地址属于网段 %s，需要排除整段才会生效": {"1.2.3.0/24"},
		"已删除归档文件 %s（含 %d 个关联文件）":                       {"local_log_202001.db", 1},
		"已丢分区表 %s": {"web_logs_202001"},
	}

	var keys []string
	for key := range msgCatalog {
		if _, verbs, ok := parseFormatPattern(key); ok && len(verbs) > 0 {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	if len(keys) != 52 {
		t.Fatalf("catalog keys with format verbs = %d, want 52: %v", len(keys), keys)
	}
	if len(examples) != len(keys) {
		t.Fatalf("examples = %d, keys = %d", len(examples), len(keys))
	}
	for key := range examples {
		if _, ok := msgCatalog[key]; !ok {
			t.Errorf("example key not in catalog: %q", key)
		}
	}

	for _, key := range keys {
		args, ok := examples[key]
		if !ok {
			t.Errorf("missing example args for %q", key)
			continue
		}
		var formatted string
		if strings.Contains(key, "%w") {
			formatted = fmt.Errorf(key, errors.New(fmt.Sprint(args[0]))).Error()
		} else {
			formatted = fmt.Sprintf(key, args...)
		}
		if got := Message(langZH, formatted); got != formatted {
			t.Errorf("zh formatted %q: got %q, want raw", formatted, got)
		}
		for _, lang := range []string{langEN, langRU} {
			got := Message(lang, formatted)
			if got == "" {
				t.Errorf("%s %q: empty result", lang, formatted)
				continue
			}
			if hasHan(got) {
				t.Errorf("%s %q: Han in result: %q", lang, formatted, got)
			}
			if got == formatted {
				t.Errorf("%s %q: returned raw Chinese", lang, formatted)
			}
			if got == genericMessage(lang) {
				t.Errorf("%s %q: fell back to generic", lang, formatted)
			}
			for _, arg := range args {
				s := fmt.Sprint(arg)
				if !strings.Contains(got, s) {
					t.Errorf("%s %q: result %q lost argument %q", lang, formatted, got, s)
				}
			}
		}
	}

	// Без совпадения с %-шаблоном голый короткий ключ не должен давать
	// "Updated successfully: Operation failed".
	for _, lang := range []string{langEN, langRU} {
		out := Message(lang, "更新成功，但 неизвестный хвост")
		if hasHan(out) {
			t.Errorf("%s short unknown: Han in %q", lang, out)
		}
		if strings.HasPrefix(out, "Updated successfully: Operation failed") ||
			strings.HasPrefix(out, "Обновлено: Не удалось выполнить операцию") {
			t.Errorf("%s bare key matched as prefix: %q", lang, out)
		}
	}
	// Реальное отформатированное сообщение переводится полностью.
	realMsg := fmt.Sprintf("更新成功，但 %s 过宽：这种网段无法用来判定代理头里的哪个IP是客户端，代理头将不被采信、仍按网络层IP识别（IP白名单与登录失败锁定也按它判定）。容器/内网部署请改填上游代理的地址或 private", "10.0.0.0/8")
	for _, lang := range []string{langEN, langRU} {
		out := Message(lang, realMsg)
		if out == genericMessage(lang) || hasHan(out) || !strings.Contains(out, "10.0.0.0/8") {
			t.Errorf("%s real 过宽 message: got %q", lang, out)
		}
	}
}

func TestMessageSuffixPrefixRealExamples(t *testing.T) {
	cases := []struct {
		lang, raw string
		wantSub   []string
		wantExact string
	}{
		{langEN, "1.2.3.4 移除成功", []string{"1.2.3.4", "removed successfully"}, "1.2.3.4 removed successfully"},
		{langRU, "1.2.3.4 移除成功", []string{"1.2.3.4", "успешно удалено"}, "1.2.3.4 успешно удалено"},
		{langEN, "192.168.1.5 不存在", []string{"192.168.1.5", "does not exist"}, "192.168.1.5 does not exist"},
		{langRU, "192.168.1.5 不存在", []string{"192.168.1.5", "не существует"}, "192.168.1.5 не существует"},
		{langEN, "1.2.3.4 不存在", []string{"1.2.3.4", "does not exist"}, "1.2.3.4 does not exist"},
		{langEN, "目标主机 abc-123 不存在", []string{"abc-123", "does not exist"}, "Target host abc-123 does not exist"},
		{langRU, "目标主机 abc-123 不存在", []string{"abc-123", "не существует"}, "Целевой хост abc-123 не существует"},
		{langEN, "目标主机 10.0.0.1", []string{"10.0.0.1"}, "Target host 10.0.0.1"},
		{langRU, "目标主机 10.0.0.1", []string{"10.0.0.1"}, "Целевой хост 10.0.0.1"},
		{langEN, "解析失败: sql: no rows", []string{"sql: no rows"}, "Parse failed: sql: no rows"},
		{langEN, "无法获取证书到期信息：timeout", []string{"timeout"}, "Unable to get certificate expiration information: timeout"},
		{langEN, "无法获取证书到期信息：timeout,请点击新建发起申请", []string{"timeout", "please click Create"}, ""},
		{langEN, "文件替换失败: /etc/x，请查看运行状态", []string{"/etc/x", "please check the running status"}, ""},
		{langRU, "文件替换失败: /etc/x，请查看运行状态", []string{"/etc/x", "проверьте статус работы"}, ""},
	}
	for _, tc := range cases {
		got := Message(tc.lang, tc.raw)
		if got == "" || hasHan(got) {
			t.Errorf("%s %q: got %q", tc.lang, tc.raw, got)
			continue
		}
		if got == genericMessage(tc.lang) || strings.Contains(got, genericMessage(tc.lang)) {
			t.Errorf("%s %q: generic in %q", tc.lang, tc.raw, got)
		}
		if strings.HasPrefix(got, "Updated successfully: Operation failed") || strings.Contains(got, "Operation failed") || strings.Contains(got, "Не удалось выполнить") {
			t.Errorf("%s %q: generic phrase in %q", tc.lang, tc.raw, got)
		}
		for _, sub := range tc.wantSub {
			if !strings.Contains(got, sub) {
				t.Errorf("%s %q: result %q missing %q", tc.lang, tc.raw, got, sub)
			}
		}
		if tc.wantExact != "" && got != tc.wantExact {
			t.Errorf("%s %q: got %q, want %q", tc.lang, tc.raw, got, tc.wantExact)
		}
	}

	// Если остаток префикса — неизвестный Han, generic после префикса не добавляется.
	for _, lang := range []string{langEN, langRU} {
		out := Message(lang, "解析失败: 完全未知错误")
		if hasHan(out) {
			t.Errorf("%s unknown Han prefix detail: Han in %q", lang, out)
		}
		if strings.Contains(out, genericMessage(lang)) {
			t.Errorf("%s unknown Han prefix detail: generic appended: %q", lang, out)
		}
	}
}
