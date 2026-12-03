package middleware

import (
	"SamWaf/cache"
	"SamWaf/global"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestReplayProtectTimeWindowAndNonce(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store, err := cache.NewCacheStore("memory", nil)
	if err != nil {
		t.Fatal(err)
	}
	oldCache, oldReplay := global.GCACHE_WAFCACHE, global.GCONFIG_ENABLE_REPLAY_PROTECT
	defer func() {
		global.GCACHE_WAFCACHE, global.GCONFIG_ENABLE_REPLAY_PROTECT = oldCache, oldReplay
	}()
	global.GCACHE_WAFCACHE = store
	global.GCONFIG_ENABLE_REPLAY_PROTECT = 1

	r := gin.New()
	r.Use(ReplayProtect())
	r.POST("/api/v1/login", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"code": 0, "msg": "ok"})
	})

	doReq := func(ts int64, nonce string) (int, string) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/login", nil)
		req.Header.Set(replayTimeHeader, strconv.FormatInt(ts, 10))
		req.Header.Set(replayNonceHeader, nonce)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var resp struct {
			Code int    `json:"code"`
			Msg  string `json:"msg"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("解析响应失败: %v body=%s", err, rec.Body.String())
		}
		return resp.Code, resp.Msg
	}

	now := time.Now().Unix()

	// 1. 正常时间窗口内放行
	if code, msg := doReq(now, "nonce-valid-000001"); code != 0 {
		t.Fatalf("正常时间请求应放行，实际 code=%d msg=%s", code, msg)
	}

	// 2. 相同 nonce 重放被拒
	if code, msg := doReq(now, "nonce-valid-000001"); code == 0 || !strings.Contains(msg, "重复请求") {
		t.Fatalf("重复 nonce 应被拒绝，实际 code=%d msg=%s", code, msg)
	}

	// 3. 客户端慢于服务端超过 5 分钟
	if code, msg := doReq(now-360, "nonce-past-0000001"); code == 0 || !strings.Contains(msg, "请求已过期") || !strings.Contains(msg, "时间偏差超过5分钟") {
		t.Fatalf("过期请求应返回明确的时间偏差提示，实际 code=%d msg=%s", code, msg)
	}

	// 4. 客户端快于服务端超过 5 分钟
	if code, msg := doReq(now+360, "nonce-future-00001"); code == 0 || !strings.Contains(msg, "请求已过期") || !strings.Contains(msg, "时间偏差超过5分钟") {
		t.Fatalf("超前时间请求应返回明确的时间偏差提示，实际 code=%d msg=%s", code, msg)
	}
}
