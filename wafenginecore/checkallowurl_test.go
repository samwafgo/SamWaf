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

func TestCheckAllowURL(t *testing.T) {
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
		UrlWhiteLists: []model.URLAllowList{
			{
				CompareType: "等于",
				Url:         "/public",
			},
			{
				CompareType: "前缀匹配",
				Url:         "/static/",
			},
			{
				CompareType: "后缀匹配",
				Url:         ".css",
			},
			{
				CompareType: "包含匹配",
				Url:         "assets",
			},
		},
	}

	// 创建本地主机配置
	localHost := &wafenginmodel.HostSafe{
		Host: model.Hosts{
			GUARD_STATUS: 1, // 启用防护
		},
		UrlWhiteLists: []model.URLAllowList{
			{
				CompareType: "等于",
				Url:         "/local/public",
			},
			{
				CompareType: "前缀匹配",
				Url:         "/local/static/",
			},
			{
				CompareType: "后缀匹配",
				Url:         ".js",
			},
			{
				CompareType: "包含匹配",
				Url:         "resources",
			},
		},
	}

	// 测试用例
	testCases := []struct {
		name              string
		url               string
		expectedJumpGuard bool
		isGlobalRule      bool
	}{
		// 本地规则测试 - 大小写匹配
		{
			name:              "本地规则 - 等于匹配 (大小写相同)",
			url:               "/local/public",
			expectedJumpGuard: true,
			isGlobalRule:      false,
		},
		{
			name:              "本地规则 - 等于匹配 (大小写不同)",
			url:               "/LOCAL/PUBLIC",
			expectedJumpGuard: true,
			isGlobalRule:      false,
		},
		{
			name:              "本地规则 - 前缀匹配 (大小写不同)",
			url:               "/LOCAL/STATIC/image.png",
			expectedJumpGuard: true,
			isGlobalRule:      false,
		},
		{
			name:              "本地规则 - 后缀匹配 (大小写不同)",
			url:               "/script.JS",
			expectedJumpGuard: true,
			isGlobalRule:      false,
		},
		{
			name:              "本地规则 - 包含匹配 (大小写不同)",
			url:               "/get-RESOURCES-data",
			expectedJumpGuard: true,
			isGlobalRule:      false,
		},

		// 全局规则测试
		{
			name:              "全局规则 - 等于匹配 (大小写不同)",
			url:               "/PUBLIC",
			expectedJumpGuard: true,
			isGlobalRule:      true,
		},
		{
			name:              "全局规则 - 前缀匹配 (大小写不同)",
			url:               "/STATIC/style.css",
			expectedJumpGuard: true,
			isGlobalRule:      true,
		},
		{
			name:              "全局规则 - 后缀匹配 (大小写不同)",
			url:               "/style.CSS",
			expectedJumpGuard: true,
			isGlobalRule:      true,
		},
		{
			name:              "全局规则 - 包含匹配 (大小写不同)",
			url:               "/get-ASSETS-data",
			expectedJumpGuard: true,
			isGlobalRule:      true,
		},

		// 不匹配的测试
		{
			name:              "不匹配任何规则",
			url:               "/restricted/page",
			expectedJumpGuard: false,
			isGlobalRule:      false,
		},
	}

	for _, tc := range testCases {
		tc := tc // 防止闭包问题
		t.Run(tc.name, func(t *testing.T) {
			// 创建请求和WebLog
			req, _ := http.NewRequest("GET", "http://example.com"+tc.url, nil)
			weblog := innerbean.WebLog{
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
					// 不设置任何URL白名单
				}
				result = waf.CheckAllowURL(req, &weblog, formValues, emptyLocalHost, waf.rt().HostTarget[global.GWAF_GLOBAL_HOST_NAME])
			} else {
				// 测试本地规则 - 使用禁用的全局主机配置，确保只测试本地规则
				disabledGlobalHost := &wafenginmodel.HostSafe{
					Host: model.Hosts{
						GUARD_STATUS: 0, // 禁用全局防护
					},
				}
				result = waf.CheckAllowURL(req, &weblog, formValues, localHost, disabledGlobalHost)
			}

			// 验证结果
			if result.JumpGuardResult != tc.expectedJumpGuard {
				t.Errorf("期望跳过防护状态为 %v，但得到 %v", tc.expectedJumpGuard, result.JumpGuardResult)
			}
		})
	}

	// 添加组合测试 - 同时测试本地规则和全局规则
	t.Run("组合测试 - 本地规则和全局规则", func(t *testing.T) {
		// 创建一个既匹配本地规则又匹配全局规则的URL
		url := "/local/static/assets/style.css"
		req, _ := http.NewRequest("GET", "http://example.com"+url, nil)
		weblog := innerbean.WebLog{
			URL: url,
		}

		// 调用测试函数
		result := waf.CheckAllowURL(req, &weblog, nil, localHost, waf.rt().HostTarget[global.GWAF_GLOBAL_HOST_NAME])

		// 验证结果 - 应该匹配本地规则或全局规则，导致跳过防护
		if !result.JumpGuardResult {
			t.Errorf("期望跳过防护状态为 true，但得到 false")
		}
	})
}

// URL 白名单按规范化后的路径比对，规则含 ? 时才比对查询串
func TestCheckAllowURLNormalized(t *testing.T) {
	t.Parallel()

	zlog.InitZLog(global.GWAF_LOG_DEBUG_ENABLE, "json")
	waf := &WafEngine{}
	waf.InitRouting()

	localHost := &wafenginmodel.HostSafe{
		Host: model.Hosts{GUARD_STATUS: 1},
		UrlWhiteLists: []model.URLAllowList{
			{CompareType: "前缀匹配", Url: "/public"},
			{CompareType: "后缀匹配", Url: ".js"},
			{CompareType: "包含匹配", Url: "openapi"},
			{CompareType: "等于", Url: "/cb?token=abc"},
			{CompareType: "前缀匹配", Url: "/static/"},
			{CompareType: "前缀匹配", Url: "/files/%E4%B8%AD/"},
		},
	}
	disabledGlobalHost := &wafenginmodel.HostSafe{Host: model.Hosts{GUARD_STATUS: 0}}

	testCases := []struct {
		name   string
		target string
		want   bool
	}{
		{"前缀白名单 - 普通路径命中", "/public/x", true},
		{"前缀白名单 - 大小写不同且带结尾斜杠命中", "/PUBLIC/x/", true},
		{"前缀白名单 - 查询串不影响路径命中", "/public/x?a=1", true},
		{"前缀白名单 - 结尾斜杠规则命中目录本身", "/static/", true},
		{"点段路径不命中前缀白名单", "/public/../admin/secret", false},
		{"编码点段不命中前缀白名单", "/public/%2e%2e/admin/secret", false},
		{"点段加编码斜杠不命中前缀白名单", "/public/..%2fadmin/secret", false},
		{"全编码点段斜杠不命中前缀白名单", "/public/%2e%2e%2fadmin/secret", false},
		{"二次编码点段不命中前缀白名单", "/public/%252e%252e/admin/secret", false},
		{"反斜杠点段不命中前缀白名单", `/public\..\admin`, false},
		{"编码反斜杠点段不命中前缀白名单", "/public%5c..%5cadmin", false},
		{"多次解码才指向白名单的路径不命中", "/admin%252f..%252f..%252fpublic", false},
		{"带段参数的点段不命中前缀白名单", "/public/..;/admin/secret", false},
		{"带段参数的白名单路径命中", "/public;jsessionid=1/a", true},
		{"编码反斜杠点段指向白名单目录不命中", "/index.php/a%5c..%5c..%5cstatic/x", false},
		{"反斜杠点段指向白名单目录不命中", `/index.php/a\..\..\static/x`, false},
		{"点段指向白名单目录不命中", "/admin/../static/x.css", false},
		{"编码点段指向白名单目录不命中", "/admin/%2e%2e/static/x.css", false},
		{"重复斜杠的白名单目录命中", "/static//a.css", true},
		{"路径中编码问号后的后缀不命中", "/admin%3f.js", false},
		{"路径中编码问号不满足含问号规则", "/cb%3ftoken=abc", false},
		{"含非法转义时仍多轮解码", "/static/%252e%252e/admin%25zz", false},
		{"按转义形式书写的规则命中", "/files/%E4%B8%AD/a.txt", true},
		{"按转义形式书写的规则大小写不同命中", "/files/%e4%b8%ad/a.txt", true},
		{"按转义形式书写的规则点段不命中", "/files/%e4%b8%ad/..%2f..%2fadmin", false},
		{"后缀白名单 - 路径后缀命中", "/app/main.JS", true},
		{"后缀白名单 - 仅查询串结尾匹配不命中", "/admin/secret?x=.js", false},
		{"包含白名单 - 路径包含命中", "/v1/openapi/list", true},
		{"包含白名单 - 仅查询串包含不命中", "/admin/secret?ref=openapi", false},
		{"含问号的等于规则命中查询串", "/cb?token=abc", true},
		{"含问号的等于规则大小写不同命中", "/CB?TOKEN=ABC", true},
		{"含问号的等于规则查询串不同不命中", "/cb?token=abd", false},
		{"不匹配任何规则", "/restricted/page", false},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest("GET", "http://example.com"+tc.target, nil)
			if err != nil {
				t.Fatalf("构造请求失败: %v", err)
			}
			weblog := innerbean.WebLog{URL: tc.target}
			result := waf.CheckAllowURL(req, &weblog, url.Values{}, localHost, disabledGlobalHost)
			if result.JumpGuardResult != tc.want {
				t.Errorf("%s: 期望跳过防护状态为 %v，但得到 %v", tc.target, tc.want, result.JumpGuardResult)
			}
		})
	}

	// r 为空时回退解析 weblog.URL
	t.Run("请求为空时按日志URL解析", func(t *testing.T) {
		weblog := innerbean.WebLog{URL: "/public/%2e%2e/admin"}
		if waf.CheckAllowURL(nil, &weblog, nil, localHost, disabledGlobalHost).JumpGuardResult {
			t.Errorf("期望不命中白名单")
		}
		weblog = innerbean.WebLog{URL: "/public/a"}
		if !waf.CheckAllowURL(nil, &weblog, nil, localHost, disabledGlobalHost).JumpGuardResult {
			t.Errorf("期望命中白名单")
		}
	})
}

// 全局 URL 白名单同样按规范化后的路径比对
func TestCheckAllowURLNormalizedGlobal(t *testing.T) {
	t.Parallel()

	zlog.InitZLog(global.GWAF_LOG_DEBUG_ENABLE, "json")
	waf := &WafEngine{}
	waf.InitRouting()
	global.GWAF_GLOBAL_HOST_NAME = "全局网站"
	waf.rt().HostTarget[global.GWAF_GLOBAL_HOST_NAME] = &wafenginmodel.HostSafe{
		Host: model.Hosts{GUARD_STATUS: 1},
		UrlWhiteLists: []model.URLAllowList{
			{CompareType: "前缀匹配", Url: "/public"},
		},
	}
	emptyLocalHost := &wafenginmodel.HostSafe{Host: model.Hosts{GUARD_STATUS: 1}}

	testCases := []struct {
		target string
		want   bool
	}{
		{"/public/x", true},
		{"/public/../admin/secret", false},
		{"/public/%2e%2e/admin/secret", false},
	}
	for _, tc := range testCases {
		req, _ := http.NewRequest("GET", "http://example.com"+tc.target, nil)
		weblog := innerbean.WebLog{URL: tc.target}
		result := waf.CheckAllowURL(req, &weblog, nil, emptyLocalHost, waf.rt().HostTarget[global.GWAF_GLOBAL_HOST_NAME])
		if result.JumpGuardResult != tc.want {
			t.Errorf("%s: 期望跳过防护状态为 %v，但得到 %v", tc.target, tc.want, result.JumpGuardResult)
		}
	}
}
