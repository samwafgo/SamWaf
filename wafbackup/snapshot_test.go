package wafbackup

import (
	"SamWaf/wafsec"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalSnapshotLifecycleAndPathSafety(t *testing.T) {
	dir := t.TempDir()
	// 初始化临时目录的真实 DEK 供本地快照测试使用
	if err := wafsec.InitDataKey(dir, filepath.Join(dir, "data", ".keys", "data_key")); err != nil {
		t.Fatalf("InitDataKey: %v", err)
	}

	// 写入 7 份快照，验证自动滚动只保留最新 5 份
	for i := 1; i <= 7; i++ {
		raw, err := EncodeLocalDEKArchive(
			Manifest{SamWafVersion: "v1.3.26", Note: fmt.Sprintf("snap-%d", i), Modules: map[string]int{"hosts": i}},
			Payload{Meta: PayloadMeta{GlobalHostCode: "g1"}, Tables: map[string][]map[string]any{}},
		)
		if err != nil {
			t.Fatalf("EncodeLocalDEKArchive: %v", err)
		}
		snapDir := SnapshotDir(dir)
		_ = os.MkdirAll(snapDir, 0700)
		name := fmt.Sprintf("pre_import_20261201_16000%d.samwafconfig", i)
		if err := os.WriteFile(filepath.Join(snapDir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
		pruneOldSnapshots(snapDir, maxLocalSnapshots)
	}

	list, err := ListLocalSnapshots(dir)
	if err != nil {
		t.Fatalf("ListLocalSnapshots: %v", err)
	}
	if len(list) != maxLocalSnapshots {
		t.Fatalf("期望保留 %d 份快照，实际 %d", maxLocalSnapshots, len(list))
	}
	if list[0].Note != "snap-7" {
		t.Fatalf("最新快照应排第一，实际 %+v", list[0])
	}

	// 读取并解开最新快照
	raw, err := ReadLocalSnapshot(dir, list[0].FileName)
	if err != nil {
		t.Fatalf("ReadLocalSnapshot: %v", err)
	}
	m, _, err := DecodeLocalDEKArchive(raw)
	if err != nil || m.Note != "snap-7" {
		t.Fatalf("DecodeLocalDEKArchive 失败: m=%+v err=%v", m, err)
	}

	// 路径穿越文件名必须被拒
	for _, bad := range []string{"../local.db", `..\config.yml`, "arbitrary.samwafconfig", "pre_import_20261201_160001.samwafconfig/../../x"} {
		if _, err := ReadLocalSnapshot(dir, bad); err == nil {
			t.Fatalf("非法快照文件名 %q 应被拒绝", bad)
		}
		if err := DeleteLocalSnapshot(dir, bad); err == nil {
			t.Fatalf("删除非法文件名 %q 应被拒绝", bad)
		}
	}

	// 正常删除
	if err := DeleteLocalSnapshot(dir, list[0].FileName); err != nil {
		t.Fatalf("DeleteLocalSnapshot: %v", err)
	}
}
