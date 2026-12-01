package api

import (
	"SamWaf/cache"
	"SamWaf/cache/cachetest"
	"SamWaf/enums"
	"SamWaf/global"
	"SamWaf/model/common/response"
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/gin-gonic/gin"
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 响应结构体定义
type WafFileResponse struct {
	Code int             `json:"code"`
	Data json.RawMessage `json:"data"`
	Msg  string          `json:"msg"`
}

type FileListData struct {
	Files []map[string]interface{} `json:"files"`
	Total int                      `json:"total"`
}

// TestCanDeleteFile 测试文件删除权限判断
func TestCanDeleteFile(t *testing.T) {
	api := &WafFileApi{}

	testCases := []struct {
		fileName string
		relPath  string
		expected bool
		desc     string
	}{
		{"local_log.db", "local_log.db", true, "local_log文件应该可以删除"},
		{"local_log_backup.db", "backup/local_log_backup.db", true, "local_log备份文件应该可以删除"},
		{"local.db", "local.db", false, "主数据库文件不应该删除"},
		{"local_stats.db", "local_stats.db", false, "统计数据库文件不应该删除"},
		{"test.log", "logs/test.log", false, "普通日志文件不应该删除"},
		{"cache.tmp", "temp/cache.tmp", false, "临时文件不应该删除"},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			result := api.canDeleteFile(tc.fileName, tc.relPath)
			if result != tc.expected {
				t.Errorf("%s: 期望 %v，实际 %v", tc.desc, tc.expected, result)
			}
		})
	}
}

// TestGetFileDescription 测试文件描述获取
func TestGetFileDescription(t *testing.T) {
	api := &WafFileApi{}

	testCases := []struct {
		fileName string
		relPath  string
		expected string
		desc     string
	}{
		{"local.db", "local.db", "主数据库文件，存储WAF配置和规则", "主数据库文件描述"},
		{"local_stats.db", "local_stats.db", "统计数据库文件，存储访问统计信息", "统计数据库文件描述"},
		{"local_log.db", "local_log.db", "日志数据库文件，存储访问日志和攻击记录", "日志数据库文件描述"},
		{"backup.db", "backup/backup.db", "数据库备份文件", "备份文件描述"},
		{"rule.conf", "owasp/rule.conf", "OWASP规则集文件", "OWASP文件描述"},
		{"captcha.png", "captcha/captcha.png", "验证码相关文件", "验证码文件描述"},
		{"cert.crt", "ssl/cert.crt", "SSL证书文件", "SSL证书文件描述"},
		{"ip2region.xdb", "ip2region.xdb", "IP地理位置数据库", "IP数据库文件描述"},
		{"unknown.txt", "unknown.txt", "数据文件", "未知文件类型描述"},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			result := api.getFileDescription(tc.fileName, tc.relPath)
			if result != tc.expected {
				t.Errorf("%s: 期望 '%s'，实际 '%s'", tc.desc, tc.expected, result)
			}
		})
	}
}

// TestFormatFileSize 测试文件大小格式化
func TestFormatFileSize(t *testing.T) {
	api := &WafFileApi{}

	testCases := []struct {
		size     int64
		expected string
		desc     string
	}{
		{512, "512 B", "字节级别"},
		{1024, "1.0 KB", "1KB"},
		{1536, "1.5 KB", "1.5KB"},
		{1048576, "1.0 MB", "1MB"},
		{1073741824, "1.0 GB", "1GB"},
		{2147483648, "2.0 GB", "2GB"},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			result := api.formatFileSize(tc.size)
			if result != tc.expected {
				t.Errorf("%s: 期望 '%s'，实际 '%s'", tc.desc, tc.expected, result)
			}
		})
	}
}

// setupTestDataDir 创建测试用的data目录结构
func setupTestDataDir(t *testing.T) string {
	// 创建临时目录
	tempDir, err := ioutil.TempDir("", "samwaf_test_data")
	if err != nil {
		t.Fatalf("创建临时目录失败：%v", err)
	}

	// 创建测试文件
	testFiles := []struct {
		path    string
		content string
	}{
		{"local.db", "test database content"},
		{"local_log.db", "test log database content"},
		{"local_stats.db", "test stats database content"},
		{"backup/backup_20240101.db", "backup content"},
		{"owasp/rules.conf", "owasp rules"},
		{"captcha/image.png", "captcha image data"},
		{"ssl/cert.crt", "certificate content"},
		{"logs/app.log", "application logs"},
	}

	for _, file := range testFiles {
		filePath := filepath.Join(tempDir, file.path)
		dir := filepath.Dir(filePath)

		// 创建目录
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatalf("创建目录失败 %s: %v", dir, err)
		}

		// 创建文件
		if err := ioutil.WriteFile(filePath, []byte(file.content), 0644); err != nil {
			t.Fatalf("创建文件失败 %s: %v", filePath, err)
		}
	}

	return tempDir
}

// cleanupTestDataDir 清理测试目录
func cleanupTestDataDir(tempDir string) {
	os.RemoveAll(tempDir)
}

// TestDataFilesCacheRoundTrip 文件列表缓存值在两种缓存后端下都必须能正确往返：
// 缓存值是结构体，JSON 类后端(Redis)经 JSON 存取，读侧用 GetAs 还原。
func TestDataFilesCacheRoundTrip(t *testing.T) {
	stores := map[string]cache.CacheStore{
		"内存后端":     func() cache.CacheStore { return cache.InitWafCache() }(),
		"JSON泛型后端": cachetest.NewJSONRoundTrip(),
	}
	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			old := global.GCACHE_WAFCACHE
			global.GCACHE_WAFCACHE = store
			t.Cleanup(func() { global.GCACHE_WAFCACHE = old })

			want := dataFilesCache{Files: []FileInfo{
				{ID: "id1", Name: "local_log_20240101.db", FullPath: `/data/local_log_20240101.db`, CanDelete: true, SizeBytes: 100},
			}, Total: 1}
			store.SetWithTTl(enums.CACHE_FILE_INFO, want, 30*time.Minute)

			got, ok := loadDataFilesCache()
			if !ok {
				t.Fatal("缓存命中时应读到文件列表")
			}
			if got.Total != 1 || len(got.Files) != 1 {
				t.Fatalf("缓存往返后结构不对：%+v", got)
			}
			f := got.Files[0]
			if f.ID != "id1" || f.Name != "local_log_20240101.db" || f.FullPath != `/data/local_log_20240101.db` || !f.CanDelete || f.SizeBytes != 100 {
				t.Fatalf("缓存往返后文件信息不一致：%+v", f)
			}

			store.Remove(enums.CACHE_FILE_INFO)
			if _, ok := loadDataFilesCache(); ok {
				t.Fatal("缓存未命中时应返回 false")
			}
		})
	}
}

// TestDeleteFileByIdReadsCacheAcrossBackends 删除流程要能从两种后端的缓存里正确读出列表。
// 查一个不存在的 ID：流程应走到「未找到指定ID的文件」业务错误（code=-1），
// 而不是在缓存读取处断言 panic（gin Recovery 会把它变成 HTTP 500）。
func TestDeleteFileByIdReadsCacheAcrossBackends(t *testing.T) {
	stores := map[string]cache.CacheStore{
		"内存后端":     func() cache.CacheStore { return cache.InitWafCache() }(),
		"JSON泛型后端": cachetest.NewJSONRoundTrip(),
	}
	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			old := global.GCACHE_WAFCACHE
			global.GCACHE_WAFCACHE = store
			t.Cleanup(func() { global.GCACHE_WAFCACHE = old })

			store.SetWithTTl(enums.CACHE_FILE_INFO, dataFilesCache{Files: []FileInfo{
				{ID: "id1", Name: "local_log_20240101.db", FullPath: `/data/local_log_20240101.db`, CanDelete: true},
			}, Total: 1}, 30*time.Minute)

			gin.SetMode(gin.TestMode)
			r := gin.Default()
			r.DELETE("/file", new(WafFileApi).DeleteFileByIdApi)

			req := httptest.NewRequest(http.MethodDelete, "/file?id=not-exist", nil)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP 状态应为 200，实际 %d（缓存读取 panic 会被 Recovery 变成 500）", rec.Code)
			}
			var body WafFileResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("响应解析失败：%v", err)
			}
			if body.Code != response.ERROR || body.Msg != "未找到指定ID的文件" {
				t.Fatalf("应走到「未找到指定ID的文件」业务分支，实际 code=%d msg=%s", body.Code, body.Msg)
			}
		})
	}
}

// BenchmarkGetDataFilesApi 性能测试
func BenchmarkGetDataFilesApi(b *testing.B) {
	// 创建测试目录
	tempDir := setupTestDataDirForBench(b)
	defer cleanupTestDataDir(tempDir)

	// 创建Gin引擎
	r := gin.Default()
	r.GET("/api/v1/file/data_files", new(WafFileApi).GetDataFilesApi)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, _ := http.NewRequest(http.MethodGet, "/api/v1/file/data_files", nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
	}
}

// setupTestDataDirForBench 为性能测试创建更多文件
func setupTestDataDirForBench(b *testing.B) string {
	tempDir, err := ioutil.TempDir("", "samwaf_bench_data")
	if err != nil {
		b.Fatalf("创建临时目录失败：%v", err)
	}

	// 创建更多测试文件用于性能测试
	for i := 0; i < 100; i++ {
		filePath := filepath.Join(tempDir, fmt.Sprintf("test_file_%d.log", i))
		if err := ioutil.WriteFile(filePath, []byte("test content"), 0644); err != nil {
			b.Fatalf("创建文件失败 %s: %v", filePath, err)
		}
	}

	return tempDir
}

func runBatchDeleteReq(t *testing.T, ids []string) WafFileResponse {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("is_openapi", true)
		c.Next()
	})
	r.POST("/api/v1/file/batch_delete", new(WafFileApi).BatchDeleteFilesApi)

	payload, err := json.Marshal(BatchDeleteFilesReq{IDs: ids})
	if err != nil {
		t.Fatalf("序列化请求失败: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/file/batch_delete", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("期望 HTTP 200，实际 %d，body=%s", rec.Code, rec.Body.String())
	}
	var body WafFileResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("解析响应失败: %v", err)
	}
	return body
}

// TestBatchDeleteFiles_SuccessAndCacheInvalidation 验证内存/JSON双缓存后端下批量删除、去重与缓存清理。
func TestBatchDeleteFiles_SuccessAndCacheInvalidation(t *testing.T) {
	stores := map[string]cache.CacheStore{
		"内存后端":     func() cache.CacheStore { return cache.InitWafCache() }(),
		"JSON泛型后端": cachetest.NewJSONRoundTrip(),
	}
	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			oldCache := global.GCACHE_WAFCACHE
			global.GCACHE_WAFCACHE = store
			t.Cleanup(func() { global.GCACHE_WAFCACHE = oldCache })

			dataDir := t.TempDir()
			oldDataDirFn := getFileManageDataDir
			getFileManageDataDir = func() string { return dataDir }
			t.Cleanup(func() { getFileManageDataDir = oldDataDirFn })

			f1 := filepath.Join(dataDir, "local_log_202601.db")
			f2 := filepath.Join(dataDir, "local_log_202602.db")
			keep := filepath.Join(dataDir, "local.db")
			for _, p := range []string{f1, f2, keep} {
				if err := os.WriteFile(p, []byte("test"), 0644); err != nil {
					t.Fatalf("写入测试文件失败: %v", err)
				}
			}

			// 先走 GetDataFilesApi 写入缓存
			gin.SetMode(gin.TestMode)
			r := gin.New()
			fileApi := new(WafFileApi)
			r.GET("/api/v1/file/data_files", fileApi.GetDataFilesApi)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/file/data_files?is_force=true", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("获取列表失败: %d", rec.Code)
			}

			id1 := fileApi.generateFileID(f1)
			id2 := fileApi.generateFileID(f2)
			// 传入重复 ID + 空白字符串验证清洗去重
			resp := runBatchDeleteReq(t, []string{id1, " ", id2, id1})
			if resp.Code != response.SUCCESS {
				t.Fatalf("期望成功，实际 code=%d msg=%s", resp.Code, resp.Msg)
			}
			var data BatchDeleteFilesResp
			if err := json.Unmarshal(resp.Data, &data); err != nil {
				t.Fatalf("解析批量响应失败: %v", err)
			}
			if data.DeletedCount != 2 || data.FailedCount != 0 || len(data.DeletedIDs) != 2 {
				t.Fatalf("批量删除统计不对: %+v", data)
			}
			if _, err := os.Stat(f1); !os.IsNotExist(err) {
				t.Fatalf("f1 应已被删除")
			}
			if _, err := os.Stat(f2); !os.IsNotExist(err) {
				t.Fatalf("f2 应已被删除")
			}
			if _, err := os.Stat(keep); err != nil {
				t.Fatalf("不可删除文件 local.db 不应受影响: %v", err)
			}
			if _, ok := loadDataFilesCache(); ok {
				t.Fatalf("批量删除后应清理 CACHE_FILE_INFO 缓存")
			}
		})
	}
}

// TestBatchDeleteFiles_MixedPartialAndForbidden 验证混合可删/不可删/不存在 ID 时部分成功且严格拦截不可删项。
func TestBatchDeleteFiles_MixedPartialAndForbidden(t *testing.T) {
	oldCache := global.GCACHE_WAFCACHE
	store := cache.InitWafCache()
	global.GCACHE_WAFCACHE = store
	t.Cleanup(func() { global.GCACHE_WAFCACHE = oldCache })

	dataDir := t.TempDir()
	oldDataDirFn := getFileManageDataDir
	getFileManageDataDir = func() string { return dataDir }
	t.Cleanup(func() { getFileManageDataDir = oldDataDirFn })

	deletable := filepath.Join(dataDir, "local_log_old.db")
	protected := filepath.Join(dataDir, "local.db")
	for _, p := range []string{deletable, protected} {
		if err := os.WriteFile(p, []byte("x"), 0644); err != nil {
			t.Fatalf("写入测试文件失败: %v", err)
		}
	}

	fileApi := new(WafFileApi)
	delID := fileApi.generateFileID(deletable)
	protID := fileApi.generateFileID(protected)
	store.SetWithTTl(enums.CACHE_FILE_INFO, dataFilesCache{
		Files: []FileInfo{
			{ID: delID, Name: "local_log_old.db", Path: "local_log_old.db", FullPath: deletable, CanDelete: true},
			{ID: protID, Name: "local.db", Path: "local.db", FullPath: protected, CanDelete: false},
		},
		Total: 2,
	}, 30*time.Minute)

	resp := runBatchDeleteReq(t, []string{delID, protID, "missing-id"})
	if resp.Code != response.SUCCESS {
		t.Fatalf("部分成功应返回 SUCCESS，实际 code=%d msg=%s", resp.Code, resp.Msg)
	}
	var data BatchDeleteFilesResp
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		t.Fatalf("解析批量响应失败: %v", err)
	}
	if data.DeletedCount != 1 || data.FailedCount != 2 {
		t.Fatalf("期望删除 1 失败 2，实际: %+v", data)
	}
	if _, err := os.Stat(deletable); !os.IsNotExist(err) {
		t.Fatalf("可删除文件应已删除")
	}
	if _, err := os.Stat(protected); err != nil {
		t.Fatalf("不可删除文件不应被删除: %v", err)
	}
}

// TestBatchDeleteFiles_GuardTamperedCacheAndPathTraversal 护栏测试：即使缓存标记被篡改或路径逃逸，后端二次复核必须拒绝。
func TestBatchDeleteFiles_GuardTamperedCacheAndPathTraversal(t *testing.T) {
	oldCache := global.GCACHE_WAFCACHE
	store := cache.InitWafCache()
	global.GCACHE_WAFCACHE = store
	t.Cleanup(func() { global.GCACHE_WAFCACHE = oldCache })

	rootDir := t.TempDir()
	dataDir := filepath.Join(rootDir, "data")
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		t.Fatalf("创建 dataDir 失败: %v", err)
	}
	oldDataDirFn := getFileManageDataDir
	getFileManageDataDir = func() string { return dataDir }
	t.Cleanup(func() { getFileManageDataDir = oldDataDirFn })

	protected := filepath.Join(dataDir, "local.db")
	outside := filepath.Join(rootDir, "local_log_outside.db")
	for _, p := range []string{protected, outside} {
		if err := os.WriteFile(p, []byte("keep"), 0644); err != nil {
			t.Fatalf("写入测试文件失败: %v", err)
		}
	}

	store.SetWithTTl(enums.CACHE_FILE_INFO, dataFilesCache{
		Files: []FileInfo{
			// 篡改 CanDelete=true 试图删 local.db
			{ID: "tampered-protected", Name: "local.db", Path: "local.db", FullPath: protected, CanDelete: true},
			// 路径指向 dataDir 外部的 local_log 文件
			{ID: "escape-outside", Name: "local_log_outside.db", Path: "../local_log_outside.db", FullPath: outside, CanDelete: true},
		},
		Total: 2,
	}, 30*time.Minute)

	resp := runBatchDeleteReq(t, []string{"tampered-protected", "escape-outside"})
	if resp.Code != response.ERROR {
		t.Fatalf("全部被安全拦截时应返回 ERROR，实际 code=%d msg=%s", resp.Code, resp.Msg)
	}
	if _, err := os.Stat(protected); err != nil {
		t.Fatalf("local.db 不应被删除: %v", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("data 目录外文件不应被删除: %v", err)
	}
}

// TestBatchDeleteFiles_ValidationErrors 验证空列表、超上限与缓存缺失校验。
func TestBatchDeleteFiles_ValidationErrors(t *testing.T) {
	oldCache := global.GCACHE_WAFCACHE
	store := cache.InitWafCache()
	global.GCACHE_WAFCACHE = store
	t.Cleanup(func() { global.GCACHE_WAFCACHE = oldCache })

	t.Run("空列表", func(t *testing.T) {
		resp := runBatchDeleteReq(t, []string{})
		if resp.Code != response.ERROR || resp.Msg != "文件ID列表不能为空" {
			t.Fatalf("空列表校验不符: code=%d msg=%s", resp.Code, resp.Msg)
		}
	})

	t.Run("超过上限", func(t *testing.T) {
		ids := make([]string, maxBatchDeleteFileCount+1)
		for i := range ids {
			ids[i] = fmt.Sprintf("id-%d", i)
		}
		resp := runBatchDeleteReq(t, ids)
		if resp.Code != response.ERROR {
			t.Fatalf("超上限应返回 ERROR，实际 code=%d msg=%s", resp.Code, resp.Msg)
		}
	})

	t.Run("缓存过期", func(t *testing.T) {
		resp := runBatchDeleteReq(t, []string{"any-id"})
		if resp.Code != response.ERROR || resp.Msg != "文件信息不存在或已过期，请重新获取文件列表" {
			t.Fatalf("缓存缺失提示不符: code=%d msg=%s", resp.Code, resp.Msg)
		}
	})
}
