package wafbackup

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/utils"
	"SamWaf/wafdb"
	"SamWaf/wafsec"
	"encoding/json"
	"fmt"
	"runtime"
	"strconv"
	"strings"
)

var (
	dataEncryptFn  = wafsec.DataEncrypt
	dataDecryptFn  = wafsec.DataDecrypt
	dataKeyReadyFn = wafsec.DataKeyReady
)

// secretRuleIndex 把 wafdb.ExportSecretColumnRules 索引为 tableLower -> rules。
func secretRuleIndex() map[string][]wafdb.SecretColumnRule {
	rules := wafdb.ExportSecretColumnRules()
	idx := make(map[string][]wafdb.SecretColumnRule, len(rules))
	for _, r := range rules {
		t := strings.ToLower(r.Table)
		idx[t] = append(idx[t], r)
	}
	return idx
}

func rowMatchesRule(row map[string]any, rule wafdb.SecretColumnRule) bool {
	if rule.FilterCol == "" {
		return true
	}
	v, ok := getStringCI(row, rule.FilterCol)
	if !ok {
		return false
	}
	for _, fv := range rule.FilterValues {
		if strings.EqualFold(v, fv) {
			return true
		}
	}
	return false
}

// decryptSecretRowForExport 在导出阶段解开每实例 DEK 密文，写入受备份口令保护的载荷。
// includeSecrets=false 时对命中规则的敏感列置空（不泄露敏感密钥）。
func decryptSecretRowForExport(table string, row map[string]any, rules []wafdb.SecretColumnRule, includeSecrets bool) (hasSecret bool, err error) {
	if len(rules) == 0 {
		return false, nil
	}
	legacyKey := global.GWAF_COMMUNICATION_KEY
	for _, rule := range rules {
		if !rowMatchesRule(row, rule) {
			continue
		}
		for _, col := range rule.Cols {
			actualKey, val, ok := getStringWithKeyCI(row, col)
			if !ok || val == "" {
				continue
			}
			hasSecret = true
			if !includeSecrets {
				row[actualKey] = ""
				continue
			}
			if wafsec.IsDataKeyCiphertext(val) {
				plain, derr := dataDecryptFn(val, legacyKey)
				if derr != nil {
					return true, fmt.Errorf("表 %s 列 %s DEK 解密失败: %w", table, actualKey, derr)
				}
				row[actualKey] = plain
			} else if !rule.LegacyPlaintext {
				// 存量旧通讯密钥 CBC 密文
				b, derr := wafsec.AesDecrypt(val, legacyKey)
				if derr == nil && len(b) > 0 {
					row[actualKey] = string(b)
				}
			}
		}
	}
	return hasSecret, nil
}

// encryptSecretRowForImport 在导入阶段用目标机 DEK 重新加密所有敏感列。
func encryptSecretRowForImport(table string, row map[string]any, rules []wafdb.SecretColumnRule) error {
	if len(rules) == 0 {
		return nil
	}
	for _, rule := range rules {
		if !rowMatchesRule(row, rule) {
			continue
		}
		for _, col := range rule.Cols {
			actualKey, val, ok := getStringWithKeyCI(row, col)
			if !ok || val == "" {
				continue
			}
			if !dataKeyReadyFn() {
				return fmt.Errorf("目标机数据密钥未就绪，无法加密表 %s 列 %s", table, actualKey)
			}
			enc, err := dataEncryptFn(val)
			if err != nil {
				return fmt.Errorf("表 %s 列 %s 目标机 DEK 加密失败: %w", table, actualKey, err)
			}
			row[actualKey] = enc
		}
	}
	return nil
}

// RowSanitizeOutcome 表示单行安全校验后的处置结果。
type RowSanitizeOutcome struct {
	Skip     bool
	Warnings []string
}

// sanitizeRowForImport 对来自不可信备份文件的行执行安全校验与降级保护。
// previewOnly=true 与实际 apply 共用同一套校验逻辑，确保预检所见即所得。
func sanitizeRowForImport(table string, row map[string]any) RowSanitizeOutcome {
	var out RowSanitizeOutcome
	switch strings.ToLower(table) {
	case "rules":
		ruleContent, _ := getStringCI(row, "rule_content")
		ruleName, _ := getStringCI(row, "rule_name")
		if strings.TrimSpace(ruleContent) != "" {
			rh := &utils.RuleHelper{}
			if err := rh.CheckRuleAvailable(ruleContent); err != nil {
				out.Skip = true
				out.Warnings = append(out.Warnings, fmt.Sprintf("自定义规则「%s」GRL 语法/安全校验未通过，已跳过: %v", ruleName, err))
				return out
			}
		}

	case "hosts":
		hostName, _ := getStringCI(row, "host")
		if k, rawJSON, ok := getStringWithKeyCI(row, "static_site_json"); ok && strings.TrimSpace(rawJSON) != "" {
			var sc model.StaticSiteConfig
			if err := json.Unmarshal([]byte(rawJSON), &sc); err == nil && sc.IsEnableStaticSite == 1 && strings.TrimSpace(sc.StaticSitePath) != "" {
				if _, verr := utils.ValidateStaticRoot(sc.StaticSitePath); verr != nil {
					sc.IsEnableStaticSite = 0
					if patched, merr := json.Marshal(sc); merr == nil {
						row[k] = string(patched)
					}
					out.Warnings = append(out.Warnings, fmt.Sprintf("网站 %s 的静态目录 %q 不在本机允许目录内，导入时已自动关闭静态伺服开关（请核对 conf/config.yml 后手工开启）", hostName, sc.StaticSitePath))
				}
			}
		}
		if certPath, ok := getStringCI(row, "certfile"); ok && strings.TrimSpace(certPath) != "" {
			out.Warnings = append(out.Warnings, fmt.Sprintf("网站 %s 引用了本机证书路径，导入后请核对目标机证书文件或改用证书夹绑定", hostName))
		}

	case "host_path_rules":
		ruleName, _ := getStringCI(row, "rule_name")
		targetType, _ := getIntCI(row, "target_type")
		if targetType == model.PathRuleTargetStatic {
			if staticRoot, ok := getStringCI(row, "static_root"); ok && strings.TrimSpace(staticRoot) != "" {
				if _, verr := utils.ValidateStaticRoot(staticRoot); verr != nil {
					out.Skip = true
					out.Warnings = append(out.Warnings, fmt.Sprintf("路径路由「%s」静态目录 %q 不在本机允许目录内，已跳过导入", ruleName, staticRoot))
					return out
				}
			}
		}

	case "ssl_configs":
		// 禁止借助备份包自动向目标机任意路径落盘导出证书私钥：默认清空导出路径并提示。
		cleared := false
		for _, col := range []string{"export_cert_path", "export_key_path"} {
			if k, v, ok := getStringWithKeyCI(row, col); ok && strings.TrimSpace(v) != "" {
				row[k] = ""
				cleared = true
			}
		}
		if cleared {
			domains, _ := getStringCI(row, "domains")
			out.Warnings = append(out.Warnings, fmt.Sprintf("SSL 证书（%s）包含旧机落盘导出路径，导入时已自动清空；如需落盘请在目标机证书夹重新配置", domains))
		}

	case "notify_channels":
		name, _ := getStringCI(row, "name")
		if webhook, ok := getStringCI(row, "webhook_url"); ok && strings.TrimSpace(webhook) != "" {
			if allowed, reason := utils.IsAllowedOutboundURL(webhook); !allowed {
				out.Skip = true
				out.Warnings = append(out.Warnings, fmt.Sprintf("通知渠道「%s」的 Webhook 地址未通过本机外联守卫，已跳过: %s", name, reason))
				return out
			}
		}

	case "threat_ip_channel":
		name, _ := getStringCI(row, "name")
		if u, ok := getStringCI(row, "url"); ok && strings.TrimSpace(u) != "" {
			if allowed, reason := utils.IsAllowedOutboundURL(u); !allowed {
				out.Skip = true
				out.Warnings = append(out.Warnings, fmt.Sprintf("威胁情报渠道「%s」拉取地址未通过本机外联守卫，已跳过: %s", name, reason))
				return out
			}
		}

	case "batch_tasks":
		name, _ := getStringCI(row, "batch_task_name")
		srcType, _ := getStringCI(row, "batch_source_type")
		src, _ := getStringCI(row, "batch_source")
		switch strings.ToLower(strings.TrimSpace(srcType)) {
		case "url", "remote":
			if strings.TrimSpace(src) != "" {
				if allowed, reason := utils.IsAllowedOutboundURL(src); !allowed {
					out.Skip = true
					out.Warnings = append(out.Warnings, fmt.Sprintf("批量任务「%s」远端地址未通过本机外联守卫，已跳过: %s", name, reason))
					return out
				}
			}
		case "local":
			trimmed := strings.TrimSpace(src)
			if trimmed != "" {
				// 跨系统迁移防御：Windows 下以 "/" 开头的 Unix 绝对路径不得被当成相对路径拼到 data/import 下。
				if runtime.GOOS == "windows" && strings.HasPrefix(trimmed, "/") {
					out.Skip = true
					out.Warnings = append(out.Warnings, fmt.Sprintf("批量任务「%s」本地路径 %q 为非本机格式绝对路径，已跳过", name, trimmed))
					return out
				}
				if err := utils.PrecheckBatchLocalPath(trimmed); err != nil {
					out.Skip = true
					out.Warnings = append(out.Warnings, fmt.Sprintf("批量任务「%s」本地路径未通过允许目录校验，已跳过: %v", name, err))
					return out
				}
			}
		}

	case "system_configs":
		item, _ := getStringCI(row, "item")
		val, _ := getStringCI(row, "value")
		if msg, ok := validateSystemConfigForImport(item, val); !ok {
			out.Skip = true
			out.Warnings = append(out.Warnings, fmt.Sprintf("系统参数「%s」校验未通过，已跳过: %s", item, msg))
			return out
		}

	case "firewall_ip_block":
		ip, _ := getStringCI(row, "ip")
		ip = strings.TrimSpace(ip)
		if ok, msg := utils.IsValidIPOrNetwork(ip); !ok {
			out.Skip = true
			out.Warnings = append(out.Warnings, fmt.Sprintf("系统防火墙封禁条目 %q 格式非法，已跳过: %s", ip, msg))
			return out
		}
		if utils.IsBlockAllIPPattern(ip) {
			out.Skip = true
			out.Warnings = append(out.Warnings, fmt.Sprintf("系统防火墙封禁条目 %q 覆盖全网段，已拒绝导入", ip))
			return out
		}

	case "tunnels":
		name, _ := getStringCI(row, "name")
		sslOn, _ := getIntCI(row, "ssl_status")
		if sslOn == 1 {
			cert, _ := getStringCI(row, "ssl_certificate")
			if strings.TrimSpace(cert) != "" {
				out.Warnings = append(out.Warnings, fmt.Sprintf("隧道「%s」启用了本地 SSL 证书路径，导入后请核对目标机路径是否有效", name))
			}
		}
	}
	return out
}

func validateSystemConfigForImport(item, value string) (string, bool) {
	switch item {
	case "log_fold_per_minute":
		if v, err := strconv.ParseInt(value, 10, 64); err != nil || v < 0 || v > 100000 {
			return "同类安全事件折叠必须是 0~100000 的整数", false
		}
	case "attack_tag_exclude":
		if bad, ok := validateAttackTagExcludeLocal(value); !ok {
			return fmt.Sprintf("排除标签不合法: %q", bad), false
		}
	}
	return "", true
}

func validateAttackTagExcludeLocal(value string) (string, bool) {
	count := 0
	for _, t := range strings.Split(value, ",") {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if len(t) > 255 || strings.ContainsAny(t, "'\"`;\\") || strings.Contains(t, "--") || strings.Contains(t, "/*") || strings.Contains(t, "*/") {
			return t, false
		}
		for _, r := range t {
			if r < 0x20 || r == 0x7f {
				return t, false
			}
		}
		count++
		if count > 30 {
			return t, false
		}
	}
	return "", true
}

func getStringCI(row map[string]any, lowerCol string) (string, bool) {
	_, v, ok := getStringWithKeyCI(row, lowerCol)
	return v, ok
}

func getStringWithKeyCI(row map[string]any, lowerCol string) (string, string, bool) {
	for k, v := range row {
		if strings.ToLower(k) == lowerCol {
			if v == nil {
				return k, "", true
			}
			if s, ok := v.(string); ok {
				return k, s, true
			}
			return k, fmt.Sprintf("%v", v), true
		}
	}
	return "", "", false
}

func getIntCI(row map[string]any, lowerCol string) (int64, bool) {
	for k, v := range row {
		if strings.ToLower(k) == lowerCol {
			if v == nil {
				return 0, true
			}
			n, err := toInt64(v)
			if err != nil {
				return 0, false
			}
			return n, true
		}
	}
	return 0, false
}

func setValCI(row map[string]any, lowerCol string, newVal any) bool {
	for k := range row {
		if strings.ToLower(k) == lowerCol {
			row[k] = newVal
			return true
		}
	}
	return false
}
