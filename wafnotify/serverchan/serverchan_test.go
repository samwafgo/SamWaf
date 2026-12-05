package serverchan

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

// 复现渠道测试的标题：[<12位容器ID>] SamWAF 测试通知
// 旧实现按字节截前 32 字节，"知" 只剩 E7，Server酱入库报 1366。
func TestClampTitleKeepsWholeRunes(t *testing.T) {
	cases := []string{
		"[28c42919efe3] SamWAF 测试通知",
		"【测试】安全规则触发通知",
		"[a-very-long-instance-name-here] 服务器入侵防火墙告警",
		"纯中文标题用来验证截断边界是否落在字符边界上并且不会损坏编码",
	}

	for _, in := range cases {
		got := clampTitle(in)
		if !utf8.ValidString(got) {
			t.Fatalf("截断后不是合法 UTF-8: %q", got)
		}
		if utf8.RuneCountInString(got) > maxTitleRunes {
			t.Fatalf("截断后仍超长: %d 字符, %q", utf8.RuneCountInString(got), got)
		}
		if in == got {
			continue
		}
		// 截断结果必须是原串的前缀，且不能切碎字符
		if !strings.HasPrefix(in, got) {
			t.Fatalf("截断结果不是原串前缀: in=%q got=%q", in, got)
		}
		if next := in[len(got):]; next != "" && !utf8.ValidString(next[:min(4, len(next))]) {
			t.Fatalf("切在了字符中间: got=%q 剩余=%q", got, next)
		}
	}
}

func TestClampTitleShortInputUntouched(t *testing.T) {
	in := "SamWAF 测试通知"
	if got := clampTitle(in); got != in {
		t.Fatalf("未超长时不应改动: got=%q want=%q", got, in)
	}
}

func TestTruncateBytesStaysOnRuneBoundary(t *testing.T) {
	// 构造一个正好切在汉字中间的字节上限
	in := strings.Repeat("测", 100)
	for max := 1; max <= 20; max++ {
		got := truncateBytes(in, max)
		if !utf8.ValidString(got) {
			t.Fatalf("max=%d 截出了非法 UTF-8: %q", max, got)
		}
		if len(got) > max {
			t.Fatalf("max=%d 结果超长: %d", max, len(got))
		}
	}
}

func TestTruncateSanitizesInvalidUTF8(t *testing.T) {
	bad := "abc\xe7" // 半个 UTF-8 字符（Server酱报错里那个字节）
	for _, got := range []string{clampTitle(bad), truncateBytes(bad, maxDespBytes)} {
		if !utf8.ValidString(got) {
			t.Fatalf("未净化非法字节: %q", got)
		}
	}
}

// 反向验证：把缺陷注入回旧写法，确认上面的用例确实能抓到它
func TestRegressionOldByteTruncationIsInvalid(t *testing.T) {
	old := func(title string) string {
		if len(title) > 32 {
			return title[:32]
		}
		return title
	}
	in := "[28c42919efe3] SamWAF 测试通知"
	if utf8.ValidString(old(in)) {
		t.Fatalf("用例已失去区分度：旧字节截断在本例未切碎字符，换更长的中文前缀")
	}
	if old(in) == clampTitle(in) {
		t.Fatal("用例已失去区分度：新旧实现结果相同")
	}
}

func TestNewServerChanNotifierRouting(t *testing.T) {
	cases := []struct {
		name        string
		sendKey     string
		wantSendKey string
		wantURL     string
	}{
		{
			name:        "ServerChan Max 保留大小写路由",
			sendKey:     "scx-12345-AbCdEfGhIjKlMnOpQrStUvWx",
			wantSendKey: "scx-12345-AbCdEfGhIjKlMnOpQrStUvWx",
			wantURL:     "https://12345.max.ft07.com/scx-12345-AbCdEfGhIjKlMnOpQrStUvWx.send",
		},
		{
			name:        "ServerChan Max 前后空白自动裁剪",
			sendKey:     "  scx-12345-AbCdEfGhIjKlMnOpQrStUvWx\t\n ",
			wantSendKey: "scx-12345-AbCdEfGhIjKlMnOpQrStUvWx",
			wantURL:     "https://12345.max.ft07.com/scx-12345-AbCdEfGhIjKlMnOpQrStUvWx.send",
		},
		{
			name:        "ServerChan Max 20位UID边界",
			sendKey:     "scx-12345678901234567890-AbCdEf",
			wantSendKey: "scx-12345678901234567890-AbCdEf",
			wantURL:     "https://12345678901234567890.max.ft07.com/scx-12345678901234567890-AbCdEf.send",
		},
		{
			name:        "ServerChan3 sctp 路由",
			sendKey:     "sctp12345tAbCdEf",
			wantSendKey: "sctp12345tAbCdEf",
			wantURL:     "https://12345.push.ft07.com/send/sctp12345tAbCdEf.send",
		},
		{
			name:        "ServerChan3 前后空白自动裁剪",
			sendKey:     "  sctp12345tAbCdEf  ",
			wantSendKey: "sctp12345tAbCdEf",
			wantURL:     "https://12345.push.ft07.com/send/sctp12345tAbCdEf.send",
		},
		{
			name:        "ServerChan Turbo 默认路由",
			sendKey:     "SCT12345TAbCdEf",
			wantSendKey: "SCT12345TAbCdEf",
			wantURL:     "https://sctapi.ftqq.com/SCT12345TAbCdEf.send",
		},
		{
			name:        "ServerChan Turbo 前后空白自动裁剪",
			sendKey:     " SCT12345TAbCdEf\n",
			wantSendKey: "SCT12345TAbCdEf",
			wantURL:     "https://sctapi.ftqq.com/SCT12345TAbCdEf.send",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			notifier, err := NewServerChanNotifier(tc.sendKey)
			if err != nil {
				t.Fatalf("NewServerChanNotifier failed: %v", err)
			}
			if notifier.SendKey != tc.wantSendKey {
				t.Fatalf("SendKey = %q, want %q", notifier.SendKey, tc.wantSendKey)
			}
			if notifier.ApiURL != tc.wantURL {
				t.Fatalf("ApiURL = %q, want %q", notifier.ApiURL, tc.wantURL)
			}
		})
	}
}

func TestNewServerChanNotifierInvalidKeys(t *testing.T) {
	cases := []struct {
		name    string
		sendKey string
	}{
		{name: "空字符串", sendKey: ""},
		{name: "纯空白", sendKey: "   \t\n"},
		{name: "Max UID为0", sendKey: "scx-0-abc"},
		{name: "Max UID前导0", sendKey: "scx-01-abc"},
		{name: "Max UID非数字", sendKey: "scx-abc-def"},
		{name: "Max 缺少Token", sendKey: "scx-1-"},
		{name: "Max 缺少第二段分隔符", sendKey: "scx-1"},
		{name: "Max 仅前缀", sendKey: "scx-"},
		{name: "Max UID超过20位", sendKey: "scx-123456789012345678901-abc"},
		{name: "Max 含换行符", sendKey: "scx-12345-abc\ndef"},
		{name: "SC3 仅前缀", sendKey: "sctp"},
		{name: "SC3 非数字UID", sendKey: "sctpabc"},
		{name: "SC3 缺少t分隔符", sendKey: "sctp12345"},
		{name: "SC3 缺少UID数字", sendKey: "sctptAbCdEf"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			notifier, err := NewServerChanNotifier(tc.sendKey)
			if err == nil {
				t.Fatalf("期望返回错误，但成功构造了 notifier (ApiURL=%q)", notifier.ApiURL)
			}
			if notifier != nil {
				t.Fatalf("出错时 notifier 应为 nil，实际: %+v", notifier)
			}
			trimmed := strings.TrimSpace(tc.sendKey)
			if trimmed != "" && strings.Contains(err.Error(), trimmed) {
				t.Fatalf("错误信息不应泄露原始 SendKey: %q", err.Error())
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestServerChanSendDispatchesExactURLAndPayload(t *testing.T) {
	cases := []struct {
		name    string
		sendKey string
		wantURL string
	}{
		{
			name:    "Max",
			sendKey: "scx-12345-AbCdEfGhIjKlMnOpQrStUvWx",
			wantURL: "https://12345.max.ft07.com/scx-12345-AbCdEfGhIjKlMnOpQrStUvWx.send",
		},
		{
			name:    "SC3",
			sendKey: "sctp12345tAbCdEf",
			wantURL: "https://12345.push.ft07.com/send/sctp12345tAbCdEf.send",
		},
		{
			name:    "Turbo",
			sendKey: "SCT12345TAbCdEf",
			wantURL: "https://sctapi.ftqq.com/SCT12345TAbCdEf.send",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			notifier, err := NewServerChanNotifier(tc.sendKey)
			if err != nil {
				t.Fatalf("NewServerChanNotifier failed: %v", err)
			}

			var capturedMethod, capturedURL, capturedContentType string
			var capturedForm url.Values
			notifier.httpClient = &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					capturedMethod = req.Method
					capturedURL = req.URL.String()
					capturedContentType = req.Header.Get("Content-Type")
					rawBody, readErr := io.ReadAll(req.Body)
					if readErr != nil {
						return nil, readErr
					}
					capturedForm, readErr = url.ParseQuery(string(rawBody))
					if readErr != nil {
						return nil, readErr
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader(`{"code":0,"message":"success","data":{"pushid":"1","readkey":"ok"}}`)),
					}, nil
				}),
			}

			if err := notifier.SendMarkdown("SamWAF 告警", "**攻击类型:** SQL注入"); err != nil {
				t.Fatalf("SendMarkdown failed: %v", err)
			}
			if capturedMethod != http.MethodPost {
				t.Fatalf("method = %q, want POST", capturedMethod)
			}
			if capturedURL != tc.wantURL {
				t.Fatalf("URL = %q, want %q", capturedURL, tc.wantURL)
			}
			if capturedContentType != "application/x-www-form-urlencoded" {
				t.Fatalf("Content-Type = %q, want application/x-www-form-urlencoded", capturedContentType)
			}
			if capturedForm.Get("title") != "SamWAF 告警" {
				t.Fatalf("title = %q, want %q", capturedForm.Get("title"), "SamWAF 告警")
			}
			if capturedForm.Get("desp") != "**攻击类型:** SQL注入" {
				t.Fatalf("desp = %q, want %q", capturedForm.Get("desp"), "**攻击类型:** SQL注入")
			}
		})
	}
}

func TestServerChanSendWithOptionsViaMockServer(t *testing.T) {
	var capturedMethod, capturedPath, capturedContentType string
	var capturedForm url.Values

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedMethod = r.Method
		capturedPath = r.URL.Path
		capturedContentType = r.Header.Get("Content-Type")
		rawBody, _ := io.ReadAll(r.Body)
		capturedForm, _ = url.ParseQuery(string(rawBody))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{}}`))
	}))
	t.Cleanup(srv.Close)

	sendKey := "scx-12345-AbCdEfGhIjKlMnOpQrStUvWx"
	notifier, err := NewServerChanNotifier(sendKey)
	if err != nil {
		t.Fatalf("NewServerChanNotifier failed: %v", err)
	}
	notifier.ApiURL = srv.URL + "/" + sendKey + ".send"
	notifier.httpClient = srv.Client()

	err = notifier.SendWithOptions("WAF 通知", "正文内容", map[string]string{
		"short":   "卡片摘要",
		"tags":    "waf|alert",
		"noip":    "1",
		"channel": "9|66",
		"openid":  "test-openid",
	})
	if err != nil {
		t.Fatalf("SendWithOptions failed: %v", err)
	}
	if capturedMethod != http.MethodPost {
		t.Fatalf("method = %q, want POST", capturedMethod)
	}
	if capturedPath != "/"+sendKey+".send" {
		t.Fatalf("path = %q, want %q", capturedPath, "/"+sendKey+".send")
	}
	if capturedContentType != "application/x-www-form-urlencoded" {
		t.Fatalf("Content-Type = %q", capturedContentType)
	}
	if capturedForm.Get("title") != "WAF 通知" || capturedForm.Get("desp") != "正文内容" {
		t.Fatalf("unexpected form title/desp: %v", capturedForm)
	}
	if capturedForm.Get("short") != "卡片摘要" || capturedForm.Get("tags") != "waf|alert" ||
		capturedForm.Get("noip") != "1" || capturedForm.Get("channel") != "9|66" || capturedForm.Get("openid") != "test-openid" {
		t.Fatalf("unexpected options form: %v", capturedForm)
	}
}

func TestServerChanSendErrorDoesNotLeakSendKey(t *testing.T) {
	sendKey := "scx-12345-AbCdEfGhIjKlMnOpQrStUvWx"
	notifier, err := NewServerChanNotifier(sendKey)
	if err != nil {
		t.Fatalf("NewServerChanNotifier failed: %v", err)
	}
	notifier.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("dial tcp: connection refused")
		}),
	}

	err = notifier.SendText("测试标题", "测试内容")
	if err == nil {
		t.Fatal("期望返回网络错误，但 err 为 nil")
	}
	if strings.Contains(err.Error(), sendKey) || strings.Contains(err.Error(), "max.ft07.com") {
		t.Fatalf("网络错误不应泄露 SendKey 或完整 URL: %q", err.Error())
	}
}
