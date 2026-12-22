package wafbot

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
	PackFileName    = "builtin.yaml"
	VersionFileName = "version"
	LockFileName    = "lock.txt"
)

var (
	diskMu      sync.Mutex
	packDataDir string
)

// PackDir 返回当前爬虫包磁盘目录（默认 data/samwafbotpack）
func PackDir() string {
	diskMu.Lock()
	defer diskMu.Unlock()
	if packDataDir == "" {
		return filepath.Join("data", "samwafbotpack")
	}
	return packDataDir
}

// IsLocked 检测目录下是否存在 lock.txt（存在时禁止启动覆写与在线升级）
func IsLocked(dir string) bool {
	if dir == "" {
		dir = PackDir()
	}
	_, err := os.Stat(filepath.Join(dir, LockFileName))
	return err == nil
}

// ReadLocalVersion 读取本地爬虫包版本号（优先 version 文件，其次当前快照版本）
func ReadLocalVersion(dir string) string {
	if dir == "" {
		dir = PackDir()
	}
	if b, err := os.ReadFile(filepath.Join(dir, VersionFileName)); err == nil {
		if v := strings.TrimSpace(string(b)); v != "" {
			return v
		}
	}
	if snap := CurrentSnapshot(); snap != nil && snap.PackVersion != "" {
		return snap.PackVersion
	}
	basePackMu.RLock()
	v := basePack.Version
	basePackMu.RUnlock()
	return v
}

// ComparePackVersion 按点分数字段比较日期版号（如 2026.12.22.2 > 2026.12.22.1）。
func ComparePackVersion(a, b string) int {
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

// InitFromDir 启动时初始化 data/samwafbotpack 目录（与 wafspecial.InitFromDir 同构）：
//   - 若存在 lock.txt：不覆写磁盘文件，直接从磁盘加载；
//   - 若无 lock.txt：按「版本取高」策略，仅当磁盘缺失或磁盘版本低于二进制内置版本时释放内置包；
//   - 磁盘 YAML 加载失败时 fail-safe 回退到二进制内置包，并记 ERROR 日志。
func InitFromDir(dir string) error {
	diskMu.Lock()
	if strings.TrimSpace(dir) != "" {
		packDataDir = dir
	} else if packDataDir == "" {
		packDataDir = filepath.Join("data", "samwafbotpack")
	}
	targetDir := packDataDir
	diskMu.Unlock()

	if err := os.MkdirAll(targetDir, 0755); err != nil {
		zlog.Error("wafbot: 创建爬虫包目录失败，使用二进制内置版", "dir", targetDir, "err", err.Error())
		return err
	}

	yamlPath := filepath.Join(targetDir, PackFileName)
	verPath := filepath.Join(targetDir, VersionFileName)
	locked := IsLocked(targetDir)

	basePackMu.RLock()
	builtinVer := basePack.Version
	basePackMu.RUnlock()

	needExtract := false
	if !locked {
		if _, err := os.Stat(yamlPath); os.IsNotExist(err) {
			needExtract = true
		} else {
			diskVer := ""
			if vb, err := os.ReadFile(verPath); err == nil {
				diskVer = strings.TrimSpace(string(vb))
			}
			if diskVer == "" || ComparePackVersion(builtinVer, diskVer) > 0 {
				needExtract = true
			}
		}
	}

	if needExtract {
		if err := writeFileAtomic(yamlPath, builtinPackYAML); err != nil {
			zlog.Error("wafbot: 释放内置爬虫包失败，继续使用二进制内置版", "path", yamlPath, "err", err.Error())
			return err
		}
		_ = writeFileAtomic(verPath, []byte(builtinVer+"\n"))
	}

	if err := ReloadFromDisk(); err != nil {
		zlog.Error("wafbot: 加载磁盘爬虫包失败，已自动回退到二进制内置版", "dir", targetDir, "err", err.Error())
		return err
	}
	return nil
}

// ReloadFromDisk 从 data/samwafbotpack/builtin.yaml 重新加载并原子热更新快照。
func ReloadFromDisk() error {
	dir := PackDir()
	yamlPath := filepath.Join(dir, PackFileName)
	raw, err := os.ReadFile(yamlPath)
	if err != nil {
		zlog.Error("wafbot: 读取本地爬虫包文件失败", "path", yamlPath, "err", err.Error())
		return fmt.Errorf("读取本地爬虫包文件失败")
	}
	return ApplyRawYAML(raw)
}

// ApplyRawYAML 预编译强校验 YAML 后原子替换全局爬虫底座，保留用户本地覆盖层，并通知威胁情报排除联动。
func ApplyRawYAML(raw []byte) error {
	pack, err := parseBotPackYAML(raw)
	if err != nil {
		return err
	}
	if err := ValidateBotPack(pack); err != nil {
		return err
	}
	basePackMu.Lock()
	basePack = pack
	changed := rebuildSnapshotLocked(true)
	basePackMu.Unlock()
	if changed {
		notifyOfficialCIDRsChanged()
	}
	return nil
}

func writeFileAtomic(dst string, data []byte) error {
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(dst)
		if err2 := os.Rename(tmp, dst); err2 != nil {
			_ = os.Remove(tmp)
			return err2
		}
	}
	return nil
}
