package wafbackup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

const (
	snapshotSubDir    = "data/config_backups"
	maxLocalSnapshots = 5
)

var validSnapshotNameRe = regexp.MustCompile(`^pre_import_\d{8}_\d{6}(_\d{3})?\.samwafconfig$`)

// SnapshotInfo 描述本机自动回滚快照的列表项。
type SnapshotInfo struct {
	FileName    string `json:"file_name"`
	CreatedAt   string `json:"created_at"`
	SizeBytes   int64  `json:"size_bytes"`
	Note        string `json:"note"`
	ModuleCount int    `json:"module_count"`
	TotalRows   int    `json:"total_rows"`
	SamWafVer   string `json:"samwaf_version"`
}

// SnapshotDir 返回本机快照目录的规范绝对路径。
func SnapshotDir(baseDir string) string {
	return filepath.Join(filepath.Clean(baseDir), snapshotSubDir)
}

// IsValidSnapshotName 严格校验快照文件名，禁止任何路径分隔符或穿越。
func IsValidSnapshotName(name string) bool {
	return validSnapshotNameRe.MatchString(name)
}

// SaveLocalSnapshot 把本地 DEK 加密快照原子写入 data/config_backups/（0600 权限），并滚动清理超出上限的旧快照。
func SaveLocalSnapshot(baseDir string, data []byte) (string, error) {
	if len(data) == 0 {
		return "", errors.New("快照内容为空")
	}
	dir := SnapshotDir(baseDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("创建快照目录失败: %w", err)
	}

	now := time.Now()
	name := fmt.Sprintf("pre_import_%s.samwafconfig", now.Format("20060102_150405"))
	fullPath := filepath.Join(dir, name)
	if _, err := os.Stat(fullPath); err == nil {
		name = fmt.Sprintf("pre_import_%s_%03d.samwafconfig", now.Format("20060102_150405"), now.Nanosecond()/1e6)
		fullPath = filepath.Join(dir, name)
	}

	tmpPath := fullPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return "", fmt.Errorf("写入临时快照失败: %w", err)
	}
	if err := os.Rename(tmpPath, fullPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("落盘快照失败: %w", err)
	}

	pruneOldSnapshots(dir, maxLocalSnapshots)
	return name, nil
}

// ListLocalSnapshots 按时间倒序列出当前保留的本机自动快照。
func ListLocalSnapshots(baseDir string) ([]SnapshotInfo, error) {
	dir := SnapshotDir(baseDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []SnapshotInfo{}, nil
		}
		return nil, err
	}
	out := make([]SnapshotInfo, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !IsValidSnapshotName(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		fullPath := filepath.Join(dir, e.Name())
		item := SnapshotInfo{
			FileName:  e.Name(),
			CreatedAt: info.ModTime().Format("2006-01-02 15:04:05"),
			SizeBytes: info.Size(),
		}
		if raw, rerr := os.ReadFile(fullPath); rerr == nil {
			if m, ierr := InspectArchive(raw); ierr == nil {
				item.Note = m.Note
				item.SamWafVer = m.SamWafVersion
				item.ModuleCount = len(m.Modules)
				for _, c := range m.Modules {
					item.TotalRows += c
				}
			}
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].FileName > out[j].FileName
	})
	return out, nil
}

// ReadLocalSnapshot 按白名单文件名读取本机快照原始字节。
func ReadLocalSnapshot(baseDir, fileName string) ([]byte, error) {
	if !IsValidSnapshotName(fileName) {
		return nil, errors.New("快照文件名非法")
	}
	fullPath := filepath.Join(SnapshotDir(baseDir), fileName)
	data, err := os.ReadFile(fullPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New("指定快照不存在或已被清理")
		}
		return nil, err
	}
	return data, nil
}

// DeleteLocalSnapshot 按白名单文件名删除本机快照。
func DeleteLocalSnapshot(baseDir, fileName string) error {
	if !IsValidSnapshotName(fileName) {
		return errors.New("快照文件名非法")
	}
	fullPath := filepath.Join(SnapshotDir(baseDir), fileName)
	if err := os.Remove(fullPath); err != nil {
		if os.IsNotExist(err) {
			return errors.New("指定快照不存在")
		}
		return err
	}
	return nil
}

func pruneOldSnapshots(dir string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && IsValidSnapshotName(e.Name()) {
			names = append(names, e.Name())
		}
	}
	if len(names) <= keep {
		return
	}
	// 文件名含 YYYYMMDD_HHMMSS，字典序即时间序（旧→新）。
	sort.Strings(names)
	for i := 0; i < len(names)-keep; i++ {
		_ = os.Remove(filepath.Join(dir, names[i]))
	}
}
