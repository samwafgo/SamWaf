package wafowasp

import (
	"SamWaf/common/zlog"
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3"
)

const (
	// MaxCustomExtBytes 单个用户自定义扩展 .conf 文件体积上限（256 KB）
	MaxCustomExtBytes = 256 * 1024
	// customDisabledSuffix 停用态文件后缀（Coraza 仅加载 *.conf，停用不丢失内容）
	customDisabledSuffix = ".disabled"
)

var (
	// 用户自定义扩展文件名白名单：30-*.conf ~ 99-*.conf，避免触碰系统托管的 05-/10-/20-
	customExtNameRe = regexp.MustCompile(`^[3-9][0-9]-[A-Za-z0-9_-]{1,48}\.conf$`)

	// 禁止在用户自定义 SecLang 扩展中使用的宿主机/全局引擎越权指令
	forbiddenSecLangDirectiveRe = regexp.MustCompile(`(?i)^\s*(Include|IncludeOptional|SecAuditLog|SecDebugLog|SecDataDir|SecTmpDir|SecUploadDir|SecRuleEngine)\b`)

	// 禁止在 @pmFromFile / @ipMatchFromFile 中使用上级目录穿越或绝对路径
	fromFileOpRe = regexp.MustCompile(`(?i)@(?:pmFromFile|ipMatchFromFile)\s+([^\s"']+)`)
)

// IsSystemOverrideFile 判断文件名是否属于 SamWaf 自动托管的系统文件（Web 只读）。
func IsSystemOverrideFile(name string) bool {
	switch name {
	case OverrideTuningFile, OverrideDisabledFile, OverrideCustomFile:
		return true
	default:
		return false
	}
}

// ValidateCustomExtFilename 校验用户自定义扩展文件名，防路径穿越及覆盖系统托管文件。
func ValidateCustomExtFilename(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("文件名不能为空")
	}
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return fmt.Errorf("文件名不允许包含路径分隔符或 ..")
	}
	if IsSystemOverrideFile(name) {
		return fmt.Errorf("%s 为系统自动托管文件，禁止手工修改，请使用 30-*.conf ~ 99-*.conf 命名", name)
	}
	if !customExtNameRe.MatchString(name) {
		return fmt.Errorf("文件名不合法，须符合 30-*.conf ~ 99-*.conf 规范（仅允许字母、数字、下划线与连字符）")
	}
	return nil
}

// ValidateCustomExtContent 对用户自定义 SecLang 扩展内容做静态安全与 ID 段校验。
func ValidateCustomExtContent(content string) error {
	if len(content) > MaxCustomExtBytes {
		return fmt.Errorf("规则内容超过上限（最大 %d KB）", MaxCustomExtBytes/1024)
	}

	var nonComment strings.Builder
	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 64*1024), MaxCustomExtBytes+4096)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := forbiddenSecLangDirectiveRe.FindStringSubmatch(trimmed); len(m) == 2 {
			return fmt.Errorf("第 %d 行包含禁止使用的指令 %s（自定义扩展禁止修改全局引擎状态或读取/写入宿主机路径）", lineNo, m[1])
		}
		if fm := fromFileOpRe.FindStringSubmatch(trimmed); len(fm) == 2 {
			arg := fm[1]
			if strings.Contains(arg, "..") || strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, `\`) ||
				(len(arg) >= 2 && arg[1] == ':') {
				return fmt.Errorf("第 %d 行文件引用参数 %q 不合法，禁止路径穿越或绝对路径", lineNo, arg)
			}
		}
		nonComment.WriteString(line)
		nonComment.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("读取内容失败: %w", err)
	}

	// 检查规则 ID 是否落在 CRS 或 SamWaf 内部保留段
	seen := make(map[int]bool)
	for _, m := range reID.FindAllStringSubmatch(nonComment.String(), -1) {
		if len(m) != 2 {
			continue
		}
		id, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		if seen[id] {
			return fmt.Errorf("文件内存在重复规则 ID: %d", id)
		}
		seen[id] = true
		if id >= 900000 && id <= 989999 {
			return fmt.Errorf("规则 ID %d 落在内置 CRS 保留段（900000–989999），请改用用户推荐段 100000–199999 或 992000–999999（如需修改内置规则请走「规则管理 → 改写」）", id)
		}
		if (id >= 950001 && id <= 950006) || (id >= 990001 && id <= 991199) {
			return fmt.Errorf("规则 ID %d 落在 SamWaf 系统保留段（950001–950006 / 990001–991199），请改用 100000–199999 或 992000–999999", id)
		}
	}
	return nil
}

// CustomExtFileInfo overrides/ 目录下文件展示模型（含系统托管只读文件与用户扩展文件）。
type CustomExtFileInfo struct {
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	ReadOnly      bool   `json:"read_only"`
	SystemManaged bool   `json:"system_managed"`
	RuleCount     int    `json:"rule_count"`
	Size          int64  `json:"size"`
	ModTime       int64  `json:"mtime"`
	Content       string `json:"content"`
}

// ListOverrideFiles 列出 data/owasp/overrides/ 下的系统托管文件与用户自定义扩展文件（含停用态 .conf.disabled）。
func (m *OwaspManager) ListOverrideFiles() ([]CustomExtFileInfo, error) {
	dir := m.OverridesDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []CustomExtFileInfo{}, nil
		}
		return nil, err
	}

	out := make([]CustomExtFileInfo, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		rawName := e.Name()
		enabled := true
		displayName := rawName
		if strings.HasSuffix(rawName, ".conf"+customDisabledSuffix) {
			enabled = false
			displayName = strings.TrimSuffix(rawName, customDisabledSuffix)
		} else if filepath.Ext(rawName) != ".conf" {
			continue
		}

		absPath := filepath.Join(dir, rawName)
		info, err := e.Info()
		if err != nil {
			continue
		}
		data, err := os.ReadFile(absPath)
		if err != nil {
			continue
		}
		sysManaged := IsSystemOverrideFile(displayName)
		readOnly := sysManaged || !customExtNameRe.MatchString(displayName)
		ruleCount := 0
		if parsed, err := parseRules(strings.NewReader(string(data)), "overrides/"+displayName); err == nil {
			ruleCount = len(parsed)
		}

		out = append(out, CustomExtFileInfo{
			Name:          displayName,
			Enabled:       enabled,
			ReadOnly:      readOnly,
			SystemManaged: sysManaged,
			RuleCount:     ruleCount,
			Size:          info.Size(),
			ModTime:       info.ModTime().Unix(),
			Content:       string(data),
		})
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// buildCandidateWAFLocked 在不落盘的前提下，用候选 overrides 变更构建完整 Coraza 实例以做预编译校验。
// candidateOverrides 的 key 为 overrides/ 下的文件名（如 "30-local.conf"）：
//   - value != nil：使用该字符串内容替代磁盘文件（含新增文件）
//   - value == nil：模拟该文件不存在/已停用
func (m *OwaspManager) buildCandidateWAFLocked(candidateOverrides map[string]*string) (coraza.WAF, error) {
	root := m.OwaspRoot()
	corazaConf := filepath.Join(root, "coraza.conf")
	if _, err := os.Stat(corazaConf); err != nil {
		return nil, fmt.Errorf("coraza.conf not found at %s: %w", corazaConf, err)
	}

	cfg := coraza.NewWAFConfig().WithDirectivesFromFile(corazaConf)

	setupConf := filepath.Join(root, "coreruleset", "crs-setup.conf")
	if _, err := os.Stat(setupConf); err == nil {
		cfg = cfg.WithDirectivesFromFile(setupConf)
	}

	cfg = loadDirConfs(cfg, m.samwafHooksDir("before"))

	tuningConf := filepath.Join(m.OverridesDir(), OverrideTuningFile)
	if v, has := candidateOverrides[OverrideTuningFile]; has {
		if v != nil {
			cfg = cfg.WithDirectives(*v)
		}
	} else if _, err := os.Stat(tuningConf); err == nil {
		cfg = cfg.WithDirectivesFromFile(tuningConf)
	}

	rulesGlob := filepath.Join(root, "coreruleset", "rules", "*.conf")
	cfg = cfg.WithDirectivesFromFile(rulesGlob)
	cfg = loadDirConfs(cfg, m.samwafHooksDir("after"))

	// 收集后置 overrides 文件名并按字典序合并磁盘与候选集
	nameSet := make(map[string]string) // baseName -> absPath (空表示仅来自候选)
	if overrides, err := listOverrideConfs(m.OverridesDir()); err == nil {
		for _, p := range overrides {
			base := filepath.Base(p)
			if base == OverrideTuningFile {
				continue
			}
			nameSet[base] = p
		}
	}
	for name, content := range candidateOverrides {
		if name == OverrideTuningFile {
			continue
		}
		if content == nil {
			delete(nameSet, name)
		} else if _, exists := nameSet[name]; !exists {
			nameSet[name] = ""
		}
	}

	names := make([]string, 0, len(nameSet))
	for name := range nameSet {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		if content, has := candidateOverrides[name]; has {
			if content != nil {
				cfg = cfg.WithDirectives(*content)
			}
			continue
		}
		if absPath := nameSet[name]; absPath != "" {
			cfg = cfg.WithDirectivesFromFile(absPath)
		}
	}

	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, fmt.Errorf("Coraza 预编译失败: %w", err)
	}
	return waf, nil
}

// ValidateCustomExt 仅预检（静态安全校验 + 完整 Coraza 预编译），不写磁盘、不切换实例。
func (m *OwaspManager) ValidateCustomExt(filename, content string) error {
	if err := ValidateCustomExtFilename(filename); err != nil {
		return err
	}
	if err := ValidateCustomExtContent(content); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, err := m.buildCandidateWAFLocked(map[string]*string{filename: &content})
	return err
}

// SaveCustomExtAndReload 先验编译通过后再原子写盘并热切换活跃 WAF 实例。
func (m *OwaspManager) SaveCustomExtAndReload(filename, content string) error {
	if err := ValidateCustomExtFilename(filename); err != nil {
		return err
	}
	if err := ValidateCustomExtContent(content); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// 先验编译：失败时磁盘零变更
	newWAF, err := m.buildCandidateWAFLocked(map[string]*string{filename: &content})
	if err != nil {
		return err
	}

	enabledPath := filepath.Join(m.OverridesDir(), filename)
	disabledPath := enabledPath + customDisabledSuffix
	if err := atomicWriteFile(enabledPath, []byte(content)); err != nil {
		return fmt.Errorf("写入扩展文件失败: %w", err)
	}
	// 若此前处于停用态，保存即启用并清理旧的 .disabled 副本
	_ = os.Remove(disabledPath)

	m.current.Swap(&WafOWASP{
		IsActive: m.active.Load(),
		WAF:      newWAF,
		logger:   &CustomLogger{},
	})
	InvalidateRuleCache()
	if m.overrides != nil {
		m.overrides.AppendAuditLog(AuditLogEntry{
			Action:     AuditCustomSaved,
			SourceFile: "overrides/" + filename,
			Note:       "保存用户自定义扩展规则并热重载",
		})
	}
	zlog.Info("OwaspManager", "custom extension saved and reloaded: "+filename)
	return nil
}

// ToggleCustomExtAndReload 启停单个用户自定义扩展文件（.conf ↔ .conf.disabled），写前先验编译。
func (m *OwaspManager) ToggleCustomExtAndReload(filename string, enabled bool) error {
	if err := ValidateCustomExtFilename(filename); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	enabledPath := filepath.Join(m.OverridesDir(), filename)
	disabledPath := enabledPath + customDisabledSuffix

	var candidate map[string]*string
	if enabled {
		// 若已在启用态，直接返回
		if _, err := os.Stat(enabledPath); err == nil {
			return nil
		}
		data, err := os.ReadFile(disabledPath)
		if err != nil {
			return fmt.Errorf("未找到已停用的扩展文件 %s", filename)
		}
		content := string(data)
		if err := ValidateCustomExtContent(content); err != nil {
			return err
		}
		candidate = map[string]*string{filename: &content}
	} else {
		// 若已在停用态，直接返回
		if _, err := os.Stat(disabledPath); err == nil {
			return nil
		}
		if _, err := os.Stat(enabledPath); err != nil {
			return fmt.Errorf("未找到扩展文件 %s", filename)
		}
		candidate = map[string]*string{filename: nil}
	}

	newWAF, err := m.buildCandidateWAFLocked(candidate)
	if err != nil {
		return err
	}

	if enabled {
		if err := os.Rename(disabledPath, enabledPath); err != nil {
			return fmt.Errorf("启用扩展文件失败: %w", err)
		}
	} else {
		if err := os.Rename(enabledPath, disabledPath); err != nil {
			return fmt.Errorf("停用扩展文件失败: %w", err)
		}
	}

	m.current.Swap(&WafOWASP{
		IsActive: m.active.Load(),
		WAF:      newWAF,
		logger:   &CustomLogger{},
	})
	InvalidateRuleCache()
	if m.overrides != nil {
		state := "停用"
		if enabled {
			state = "启用"
		}
		m.overrides.AppendAuditLog(AuditLogEntry{
			Action:     AuditCustomToggled,
			SourceFile: "overrides/" + filename,
			Note:       state + "用户自定义扩展文件并热重载",
		})
	}
	return nil
}

// DeleteCustomExtAndReload 删除用户自定义扩展文件并热重载。
func (m *OwaspManager) DeleteCustomExtAndReload(filename string) error {
	if err := ValidateCustomExtFilename(filename); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	enabledPath := filepath.Join(m.OverridesDir(), filename)
	disabledPath := enabledPath + customDisabledSuffix
	_, errEn := os.Stat(enabledPath)
	_, errDis := os.Stat(disabledPath)
	if os.IsNotExist(errEn) && os.IsNotExist(errDis) {
		return fmt.Errorf("扩展文件 %s 不存在", filename)
	}

	newWAF, err := m.buildCandidateWAFLocked(map[string]*string{filename: nil})
	if err != nil {
		return err
	}

	_ = os.Remove(enabledPath)
	_ = os.Remove(disabledPath)

	m.current.Swap(&WafOWASP{
		IsActive: m.active.Load(),
		WAF:      newWAF,
		logger:   &CustomLogger{},
	})
	InvalidateRuleCache()
	if m.overrides != nil {
		m.overrides.AppendAuditLog(AuditLogEntry{
			Action:     AuditCustomDeleted,
			SourceFile: "overrides/" + filename,
			Note:       "删除用户自定义扩展文件并热重载",
		})
	}
	return nil
}
