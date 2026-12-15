package wafspecial

import (
	"SamWaf/common/zlog"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const (
	RuleFileName    = "builtin.yaml"
	VersionFileName = "version"
	LockFileName    = "lock.txt"
)

var (
	diskMu      sync.Mutex
	ruleDataDir string
)

// RuleDir 返回当前专项规则磁盘目录（默认 data/samwafspecrule）
func RuleDir() string {
	diskMu.Lock()
	defer diskMu.Unlock()
	if ruleDataDir == "" {
		return filepath.Join("data", "samwafspecrule")
	}
	return ruleDataDir
}

// IsLocked 检测目录下是否存在 lock.txt（存在时禁止启动覆写与在线升级）
func IsLocked(dir string) bool {
	if dir == "" {
		dir = RuleDir()
	}
	_, err := os.Stat(filepath.Join(dir, LockFileName))
	return err == nil
}

// ReadLocalVersion 读取本地规则版本号（优先 version 文件，其次当前快照版本）
func ReadLocalVersion(dir string) string {
	if dir == "" {
		dir = RuleDir()
	}
	if b, err := os.ReadFile(filepath.Join(dir, VersionFileName)); err == nil {
		if v := strings.TrimSpace(string(b)); v != "" {
			return v
		}
	}
	if snap := CurrentSnapshot(); snap != nil {
		return snap.PackVersion
	}
	return basePack.Version
}

// CompareRuleVersion 按点分数字段比较日期版号（如 2026.12.15.2 > 2026.12.15.1）。
// 返回值：>0 表示 a > b，0 表示相等，<0 表示 a < b。
func CompareRuleVersion(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		var va, vb int
		if i < len(pa) {
			va, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			vb, _ = strconv.Atoi(pb[i])
		}
		if va != vb {
			if va > vb {
				return 1
			}
			return -1
		}
	}
	return strings.Compare(a, b)
}

// InitFromDir 启动时初始化 data/samwafspecrule 目录：
//   - 若存在 lock.txt：不覆写磁盘文件，直接从磁盘加载；
//   - 若无 lock.txt：按「版本取高」策略，仅当磁盘缺失或磁盘版本低于二进制内置版本时释放内置规则；
//   - 磁盘 YAML 加载失败时 fail-safe 回退到二进制内置规则，并记 ERROR 日志。
func InitFromDir(dir string) error {
	diskMu.Lock()
	if strings.TrimSpace(dir) != "" {
		ruleDataDir = dir
	} else if ruleDataDir == "" {
		ruleDataDir = filepath.Join("data", "samwafspecrule")
	}
	targetDir := ruleDataDir
	diskMu.Unlock()

	if err := os.MkdirAll(targetDir, 0755); err != nil {
		zlog.Error("wafspecial: 创建规则目录失败，使用二进制内置版", "dir", targetDir, "err", err.Error())
		return err
	}

	yamlPath := filepath.Join(targetDir, RuleFileName)
	verPath := filepath.Join(targetDir, VersionFileName)
	locked := IsLocked(targetDir)

	needExtract := false
	if !locked {
		if _, err := os.Stat(yamlPath); os.IsNotExist(err) {
			needExtract = true
		} else {
			diskVer := ""
			if vb, err := os.ReadFile(verPath); err == nil {
				diskVer = strings.TrimSpace(string(vb))
			}
			if diskVer == "" || CompareRuleVersion(basePack.Version, diskVer) > 0 {
				needExtract = true
			}
		}
	}

	if needExtract {
		if err := writeFileAtomic(yamlPath, builtinYAML); err != nil {
			zlog.Error("wafspecial: 释放内置规则文件失败，继续使用二进制内置版", "path", yamlPath, "err", err.Error())
			return err
		}
		_ = writeFileAtomic(verPath, []byte(basePack.Version+"\n"))
	}

	if err := ReloadFromDisk(); err != nil {
		zlog.Error("wafspecial: 加载磁盘规则失败，已自动回退到二进制内置规则", "dir", targetDir, "err", err.Error())
		return err
	}
	return nil
}

// ReloadFromDisk 从 data/samwafspecrule/builtin.yaml 重新加载并原子热更新全局规则快照。
func ReloadFromDisk() error {
	dir := RuleDir()
	yamlPath := filepath.Join(dir, RuleFileName)
	raw, err := os.ReadFile(yamlPath)
	if err != nil {
		zlog.Error("wafspecial: 读取本地规则文件失败", "path", yamlPath, "err", err.Error())
		return fmt.Errorf("读取本地规则文件失败")
	}
	return ApplyRawYAML(raw)
}

// ApplyRawYAML 预编译校验 YAML 后原子替换全局规则库，同时保留用户已配置的全局策略与升级接管策略。
func ApplyRawYAML(raw []byte) error {
	pack, compiled, err := loadRulePack(raw)
	if err != nil {
		return err
	}
	if err := ValidateRulePack(pack); err != nil {
		return err
	}
	diskMu.Lock()
	basePack = pack
	baseCompiled = compiled
	diskMu.Unlock()

	cur := CurrentSnapshot()
	var policy map[string]string
	upPolicy := UpgradePolicyRecommended
	if cur != nil {
		policy = cur.GlobalPolicy
		upPolicy = cur.UpgradePolicy
	}
	SetGlobalPolicy(policy, upPolicy)
	return nil
}

func writeFileAtomic(dst string, data []byte) error {
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		// Windows 跨覆盖兜底
		_ = os.Remove(dst)
		if err2 := os.Rename(tmp, dst); err2 != nil {
			_ = os.Remove(tmp)
			return err2
		}
	}
	return nil
}
