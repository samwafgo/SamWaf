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
	keyUnlimited := "unlimited_key"
	keyNegative := "negative_key"

	storeMemory(hostCode, key, data, 10, 0.001)
	if got := loadFormMemory(hostCode, key); got != nil {
		t.Fatalf("超过 maxSize 的数据不应被存储，实际加载到 %d 字节", len(got))
	}

	storeMemory(hostCode, keyUnlimited, data, 10, 0)
	got := loadFormMemory(hostCode, keyUnlimited)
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
	keyUnlimited := "unlimited_key"

	storeFile(hostCode, key, data, dir, 60, 0.001)
	if got := loadFormFile(hostCode, key, dir); got != nil {
		t.Fatalf("超过 maxSize 的文件不应被存储，实际加载到 %d 字节", len(got))
	}
	entries, err := os.ReadDir(filepath.Join(dir, hostCode))
	if err == nil && len(entries) != 0 {
		t.Fatalf("超过 maxSize 时不应写入缓存文件，目录中存在 %d 个条目", len(entries))
	}

	storeFile(hostCode, keyUnlimited, data, dir, 60, 0)
	got := loadFormFile(hostCode, keyUnlimited, dir)
	if got == nil {
		t.Fatalf("maxSize=0 应无限制存储文件")
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("maxSize=0 加载的文件数据不一致，期望 %d 字节，实际 %d 字节", len(data), len(got))
	}
}
