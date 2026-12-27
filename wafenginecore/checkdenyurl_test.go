package wafenginecore

import (
	"SamWaf/common/zlog"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/detection"
	"SamWaf/model/wafenginmodel"
	"net/http"
	"net/url"
	"testing"
)

func TestCheckDenyURL(t *testing.T) {
	t.Parallel()

	//初始化日志
	zlog.InitZLog(global.GWAF_LOG_DEBUG_ENABLE, "json")
	// 初始化 WAF 引擎
	waf := &WafEngine{}
	waf.InitRouting()

	// 设置全局主机
	global.GWAF_GLOBAL_HOST_NAME = "全局网站"
	waf.rt().HostTarget[global.GWAF_GLOBAL_HOST_NAME] = &wafenginmodel.HostSafe{
		Host: model.Hosts{
			GUARD_STATUS: 1, // 启用防护
		},
		UrlBlockLists: []model.URLBlockList{
			{
				CompareType: "等于",
				Url:         "/admin",
			},
			{
				CompareType: "前缀匹配",
				Url:         "/api/v1",
			},
			{
				CompareType: "后缀匹配",
				Url:         ".php",
			},
			{
				CompareType: "包含匹配",
				Url:         "password",
			},
		},
	}

	// 创建本地主机配置
	localHost := &wafenginmodel.HostSafe{
		Host: model.Hosts{
			GUARD_STATUS: 1, // 启用防护
		},
		UrlBlockLists: []model.URLBlockList{
			{
				CompareType: "等于",
				Url:         "/local/admin",
			},
			{
				CompareType: "前缀匹配",
				Url:         "/local/api",
			},
			{
				CompareType: "后缀匹配",
				Url:         ".aspx",
			},
			{
				CompareType: "包含匹配",
				Url:         "secret",
			},
		},
	}

	// 测试用例
	testCases := []struct {
		name          string
		url           string
		expectedBlock bool
		expectedTitle string
		isGlobalRule  bool
	}{
		// 本地规则测试 - 大小写匹配
		{
			name:          "本地规则 - 等于匹配 (大小写相同)",
			url:           "/local/admin",
			expectedBlock: true,
			expectedTitle: "URL黑名单",
			isGlobalRule:  false,
		},
		{
			name:          "本地规则 - 等于匹配 (大小写不同)",
			url:           "/LOCAL/ADMIN",
			expectedBlock: true,
			expectedTitle: "URL黑名单",
			isGlobalRule:  false,
		},
		{
			name:          "本地规则 - 前缀匹配 (大小写不同)",
			url:           "/LOCAL/API/users",
			expectedBlock: true,
			expectedTitle: "URL黑名单",
			isGlobalRule:  false,
		},
		{
			name:          "本地规则 - 后缀匹配 (大小写不同)",
			url:           "/page.ASPX",
			expectedBlock: true,
			expectedTitle: "URL黑名单",
			isGlobalRule:  false,
		},
		{
			name:          "本地规则 - 包含匹配 (大小写不同)",
			url:           "/get-SECRET-data",
			expectedBlock: true,
			expectedTitle: "URL黑名单",
			isGlobalRule:  false,
		},

		// 全局规则测试
		{
			name:          "全局规则 - 等于匹配 (大小写不同)",
			url:           "/ADMIN",
			expectedBlock: true,
			expectedTitle: "【全局】URL黑名单",
			isGlobalRule:  true,
		},
		{
			name:          "全局规则 - 前缀匹配 (大小写不同)",
			url:           "/API/v1/users",
			expectedBlock: true,
			expectedTitle: "【全局】URL黑名单",
			isGlobalRule:  true,
		},
		{
			name:          "全局规则 - 后缀匹配 (大小写不同)",
			url:           "/script.PHP",
			expectedBlock: true,
			expectedTitle: "【全局】URL黑名单",
			isGlobalRule:  true,
		},
		{
			name:          "全局规则 - 包含匹配 (大小写不同)",
			url:           "/reset-PASSWORD",
			expectedBlock: true,
			expectedTitle: "【全局】URL黑名单",
			isGlobalRule:  true,
		},

		// 不匹配的测试
		{
			name:          "不匹配任何规则",
			url:           "/normal/page",
			expectedBlock: false,
			expectedTitle: "",
			isGlobalRule:  false,
		},
	}

	for _, tc := range testCases {
		tc := tc // 防止闭包问题
		t.Run(tc.name, func(t *testing.T) {
			// 创建请求和WebLog
			req, _ := http.NewRequest("GET", "http://example.com"+tc.url, nil)
			weblog := &innerbean.WebLog{
				URL: tc.url,
			}

			// 创建空的表单值
			formValues := url.Values{}

			// 调用测试函数
			var result detection.Result
			if tc.isGlobalRule {
				// 测试全局规则 - 使用空的本地主机配置，确保只测试全局规则
				emptyLocalHost := &wafenginmodel.HostSafe{
					Host: model.Hosts{
						GUARD_STATUS: 1,
					},
					// 不设置任何URL黑名单
				}
				result = waf.CheckDenyURL(req, weblog, formValues, emptyLocalHost, waf.rt().HostTarget[global.GWAF_GLOBAL_HOST_NAME])
			} else {
				// 测试本地规则 - 使用禁用的全局主机配置，确保只测试本地规则
				disabledGlobalHost := &wafenginmodel.HostSafe{
					Host: model.Hosts{
						GUARD_STATUS: 0, // 禁用全局防护
					},
				}
				result = waf.CheckDenyURL(req, weblog, formValues, localHost, disabledGlobalHost)
			}

			// 验证结果
			if result.IsBlock != tc.expectedBlock {
				t.Errorf("期望阻止状态为 %v，但得到 %v", tc.expectedBlock, result.IsBlock)
			}

			if tc.expectedBlock && result.Title != tc.expectedTitle {
				t.Errorf("期望标题为 %s，但得到 %s", tc.expectedTitle, result.Title)
			}
		})
	}

	// 添加组合测试 - 同时测试本地规则和全局规则
	t.Run("组合测试 - 本地规则和全局规则", func(t *testing.T) {
		// 创建一个既匹配本地规则又匹配全局规则的URL
		url := "/local/api/password"
		req, _ := http.NewRequest("GET", "http://example.com"+url, nil)
		weblog := &innerbean.WebLog{
			URL: url,
		}

		// 调用测试函数
		result := waf.CheckDenyURL(req, weblog, nil, localHost, waf.rt().HostTarget[global.GWAF_GLOBAL_HOST_NAME])

		// 验证结果 - 应该匹配本地规则（因为本地规则优先）
		if !result.IsBlock {
			t.Errorf("期望阻止状态为 true，但得到 false")
		}

		if result.Title != "URL黑名单" {
			t.Errorf("期望标题为 URL黑名单，但得到 %s", result.Title)
		}
	})
}

// URL 黑名单同时比对原始请求目标与规范化后的路径
func TestCheckDenyURLNormalized(t *testing.T) {
	t.Parallel()

	zlog.InitZLog(global.GWAF_LOG_DEBUG_ENABLE, "json")
	waf := &WafEngine{}
	waf.InitRouting()

	localHost := &wafenginmodel.HostSafe{
		Host: model.Hosts{GUARD_STATUS: 1},
		UrlBlockLists: []model.URLBlockList{
			{CompareType: "前缀匹配", Url: "/admin"},
			{CompareType: "等于", Url: "/download?file=a.zip"},
			{CompareType: "包含匹配", Url: "debug=1"},
			{CompareType: "后缀匹配", Url: ".bak"},
			{CompareType: "等于", Url: "/manage"},
			{CompareType: "包含匹配", Url: "action=delete"},
		},
	}
	disabledGlobalHost := &wafenginmodel.HostSafe{Host: model.Hosts{GUARD_STATUS: 0}}

	testCases := []struct {
		name   string
		target string
		want   bool
	}{
		{"前缀黑名单 - 普通路径命中", "/admin/secret", true},
		{"前缀黑名单 - 大小写不同命中", "/ADMIN/secret", true},
		{"点段路径命中前缀黑名单", "/x/../admin/secret", true},
		{"重复斜杠命中前缀黑名单", "//admin/secret", true},
		{"带段参数的点段命中前缀黑名单", "/public/..;/admin/secret", true},
		{"带段参数的黑名单路径命中", "/admin;x=1/secret", true},
		{"含非法转义时仍多轮解码命中黑名单", "/%2561dmin/x%25zz", true},
		{"等于规则命中带结尾斜杠的路径", "/manage/", true},
		{"包含规则命中编码后的查询参数名", "/x?%61ction=delete", true},
		{"等于规则不命中子路径", "/manage/x", false},
		{"编码字母命中前缀黑名单", "/%61dmin/secret", true},
		{"编码点段命中前缀黑名单", "/public/%2e%2e/admin/secret", true},
		{"二次编码点段命中前缀黑名单", "/public/%252e%252e/admin/secret", true},
		{"反斜杠点段命中前缀黑名单", `/public\..\admin`, true},
		{"含问号的等于规则命中原始请求目标", "/download?file=a.zip", true},
		{"含问号的等于规则命中点段路径加查询串", "/x/../download?file=a.zip", true},
		{"包含规则命中查询串", "/page?debug=1", true},
		{"后缀规则命中编码后缀", "/db%2ebak", true},
		{"不匹配任何规则", "/normal/page", false},
		{"含问号的等于规则查询串不同不命中", "/download?file=b.zip", false},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest("GET", "http://example.com"+tc.target, nil)
			if err != nil {
				t.Fatalf("构造请求失败: %v", err)
			}
			weblog := &innerbean.WebLog{URL: tc.target}
			result := waf.CheckDenyURL(req, weblog, url.Values{}, localHost, disabledGlobalHost)
			if result.IsBlock != tc.want {
				t.Errorf("%s: 期望阻止状态为 %v，但得到 %v", tc.target, tc.want, result.IsBlock)
			}
			if tc.want && result.Title != "URL黑名单" {
				t.Errorf("期望标题为 URL黑名单，但得到 %s", result.Title)
			}
		})
	}

	// r 为空时回退解析 weblog.URL
	t.Run("请求为空时按日志URL解析", func(t *testing.T) {
		weblog := &innerbean.WebLog{URL: "/x/../admin"}
		if !waf.CheckDenyURL(nil, weblog, nil, localHost, disabledGlobalHost).IsBlock {
			t.Errorf("期望命中黑名单")
		}
	})
}

// 全局 URL 黑名单同样比对规范化后的路径
func TestCheckDenyURLNormalizedGlobal(t *testing.T) {
	t.Parallel()

	zlog.InitZLog(global.GWAF_LOG_DEBUG_ENABLE, "json")
	waf := &WafEngine{}
	waf.InitRouting()
	global.GWAF_GLOBAL_HOST_NAME = "全局网站"
	waf.rt().HostTarget[global.GWAF_GLOBAL_HOST_NAME] = &wafenginmodel.HostSafe{
		Host: model.Hosts{GUARD_STATUS: 1},
		UrlBlockLists: []model.URLBlockList{
			{CompareType: "前缀匹配", Url: "/admin"},
		},
	}
	emptyLocalHost := &wafenginmodel.HostSafe{Host: model.Hosts{GUARD_STATUS: 1}}

	for _, target := range []string{"/admin/a", "/x/../admin/a", "//admin/a", "/%61dmin/a"} {
		req, _ := http.NewRequest("GET", "http://example.com"+target, nil)
		weblog := &innerbean.WebLog{URL: target}
		result := waf.CheckDenyURL(req, weblog, nil, emptyLocalHost, waf.rt().HostTarget[global.GWAF_GLOBAL_HOST_NAME])
		if !result.IsBlock || result.Title != "【全局】URL黑名单" {
			t.Errorf("%s: 期望命中全局黑名单，得到 IsBlock=%v Title=%s", target, result.IsBlock, result.Title)
		}
	}
}
