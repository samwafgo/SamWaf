package wafwebcache

import (
	"SamWaf/cache"
	"SamWaf/global"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func ensureMaxSizeTestEnv() {
	if global.GCACHE_WAFCACHE == nil {
		global.GCACHE_WAFCACHE = cache.InitWafCache()
	}
}

// TestStoreMemory_MaxSize 验证内存缓存 maxSize 限制：超限不存，<=0 视为无限制。
func TestStoreMemory_MaxSize(t *testing.T) {
	ensureMaxSizeTestEnv()
	hostCode := fmt.Sprintf("maxsize_mem_%d", time.Now().UnixNano())
	data := bytes.Repeat([]byte("a"), 2048) // ~0.00195MB
	key := "limit_key"
	keyWithin := "within_limit_key"
	keyUnlimited := "unlimited_key"
	keyNegative := "negative_key"

	storeMemory(hostCode, key, data, 10, 0.001)
	if got := loadFormMemory(hostCode, key); got != nil {
		t.Fatalf("超过 maxSize 的数据不应被存储，实际加载到 %d 字节", len(got))
	}

	// 正向：maxSize=1.0MiB 内的 2KiB 数据必须真实保存并可读回
	storeMemory(hostCode, keyWithin, data, 10, 1.0)
	got := loadFormMemory(hostCode, keyWithin)
	if got == nil {
		t.Fatalf("未超过 maxSize 的数据应被存储")
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("未超过 maxSize 加载的数据不一致，期望 %d 字节，实际 %d 字节", len(data), len(got))
	}

	storeMemory(hostCode, keyUnlimited, data, 10, 0)
	got = loadFormMemory(hostCode, keyUnlimited)
	if got == nil {
		t.Fatalf("maxSize=0 应无限制存储")
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("maxSize=0 加载的数据不一致，期望 %d 字节，实际 %d 字节", len(data), len(got))
	}

	storeMemory(hostCode, keyNegative, data, 10, -1)
	got = loadFormMemory(hostCode, keyNegative)
	if got == nil {
		t.Fatalf("maxSize<0 应无限制存储")
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("maxSize<0 加载的数据不一致，期望 %d 字节，实际 %d 字节", len(data), len(got))
	}
}

// TestStoreFile_MaxSize 验证文件缓存 maxSize 限制：超限不落盘，<=0 视为无限制。
func TestStoreFile_MaxSize(t *testing.T) {
	dir := t.TempDir()
	hostCode := fmt.Sprintf("maxsize_file_%d", time.Now().UnixNano())
	data := bytes.Repeat([]byte("a"), 2048) // ~0.00195MB
	key := "limit_key"
	keyWithin := "within_limit_key"
	keyUnlimited := "unlimited_key"
	keyNegative := "negative_key"

	storeFile(hostCode, key, data, dir, 60, 0.001)
	if got := loadFormFile(hostCode, key, dir); got != nil {
		t.Fatalf("超过 maxSize 的文件不应被存储，实际加载到 %d 字节", len(got))
	}
	entries, err := os.ReadDir(filepath.Join(dir, hostCode))
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("ReadDir failed: %v", err)
	}
	if err == nil && len(entries) != 0 {
		t.Fatalf("expected no cache files written, got %d entries", len(entries))
	}

	// 正向：maxSize=1.0MiB 内的 2KiB 数据必须真实落盘且内容一致
	storeFile(hostCode, keyWithin, data, dir, 60, 1.0)
	got := loadFormFile(hostCode, keyWithin, dir)
	if got == nil {
		t.Fatalf("未超过 maxSize 的文件应被存储")
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("未超过 maxSize 加载的文件数据不一致，期望 %d 字节，实际 %d 字节", len(data), len(got))
	}
	matches, err := filepath.Glob(filepath.Join(dir, hostCode, keyWithin+".*.cache"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("应恰好落盘一个缓存文件，匹配 %v，err=%v", matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatalf("读取缓存文件失败: %v", err)
	}
	if !bytes.Equal(raw, data) {
		t.Fatalf("落盘文件内容与载荷不一致，期望 %d 字节，实际 %d 字节", len(data), len(raw))
	}

	storeFile(hostCode, keyUnlimited, data, dir, 60, 0)
	got = loadFormFile(hostCode, keyUnlimited, dir)
	if got == nil {
		t.Fatalf("maxSize=0 应无限制存储文件")
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("maxSize=0 加载的文件数据不一致，期望 %d 字节，实际 %d 字节", len(data), len(got))
	}

	storeFile(hostCode, keyNegative, data, dir, 60, -1)
	got = loadFormFile(hostCode, keyNegative, dir)
	if got == nil {
		t.Fatalf("maxSize<0 应无限制存储文件")
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("maxSize<0 加载的文件数据不一致，期望 %d 字节，实际 %d 字节", len(data), len(got))
	}
}
