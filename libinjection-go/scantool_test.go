package libinjection

import (
	"SamWaf/innerbean"
	"testing"
)

func mkUA(s string) *innerbean.WebLog  { return &innerbean.WebLog{USER_AGENT: s} }
func mkURL(s string) *innerbean.WebLog { return &innerbean.WebLog{URL: s} }
func mkHdr(s string) *innerbean.WebLog { return &innerbean.WebLog{HEADER: s} }

// D2-6/7：工具名塞头里、扫描器头名标记、探测路径指纹
func TestIsScan_HeaderAndProbes(t *testing.T) {
	cases := []*innerbean.WebLog{
		mkHdr("X-SamWafPoc-Test: sqlmap/1.8.3#stable\r\n"),              // D2-6 工具名在自定义头
		mkHdr("Accept: */*\r\nX-Probe: Mozilla/5.00 (Nikto/2.5.0)\r\n"), // 工具名在任意头
		mkHdr("X-Scan-Memo: 12345\r\n"),                                 // D2-6 头名标记
		mkHdr("X-Scanner: probe\r\n"),                                   // D2-6 头名标记
		mkURL("/w00tw00t.at.blackhats.romanian.anti-sec"),               // D2-7 探测路径
		mkURL("/muieblackcat"),                                          // D2-7 探测路径
		mkURL("/thereisnowaythat-you-canbe-a-search-engine-really"),     // D2-7
	}
	for _, c := range cases {
		if !IsScan(c) {
			t.Errorf("应判定为扫描器但漏过: URL=%q HEADER=%q", c.URL, c.HEADER)
		}
	}
}

func TestIsScan_HeaderNoFP(t *testing.T) {
	cases := []*innerbean.WebLog{
		mkHdr("Referer: https://site.com/s?q=hello\r\nAccept-Language: zh-CN\r\n"),
		mkHdr("X-Requested-With: XMLHttpRequest\r\nX-Custom-Id: user-123\r\n"),
		mkURL("/products/w00t-brand-shoes"), // w00t 不是 w00tw00t，不误判
	}
	for _, c := range cases {
		if IsScan(c) {
			t.Errorf("正常请求被误判为扫描器: URL=%q HEADER=%q", c.URL, c.HEADER)
		}
	}
}

func TestIsScan_Detects(t *testing.T) {
	cases := []*innerbean.WebLog{
		mkUA("sqlmap/1.8.3#stable (https://sqlmap.org)"),
		mkUA("Mozilla/5.00 (Nikto/2.5.0)"),
		mkUA("Mozilla/5.0 (compatible; Nmap Scripting Engine)"), // UA-only 词
		mkUA("masscan/1.3"),
		mkUA("WPScan v3.8.24"),
		mkUA("gobuster/3.6"),
		mkUA("DirBuster-1.0-RC1"),
		mkURL("/x?f=acunetix_wvs_security_test"), // URL 里的独特指纹
	}
	for _, c := range cases {
		if !IsScan(c) {
			t.Errorf("应判定为扫描器但漏过: URL=%q UA=%q", c.URL, c.USER_AGENT)
		}
	}
}

func TestIsScan_NoFalsePositive(t *testing.T) {
	cases := []*innerbean.WebLog{
		mkUA("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36"),
		mkUA("curl/7.68.0"),                         // 常见但不必然恶意，不拦
		mkUA("python-requests/2.31"),                // 同上
		mkURL("/blog?topic=cell-nuclei-in-biology"), // nuclei 是 UA-only，不在 URL 里判
		mkURL("/shop?category=arachnid-figures"),    // arachni 是 UA-only
		mkUA("Googlebot/2.1 (+http://www.google.com/bot.html)"),
	}
	for _, c := range cases {
		if IsScan(c) {
			t.Errorf("正常请求被误判为扫描器: URL=%q UA=%q", c.URL, c.USER_AGENT)
		}
	}
}

// 飞牛等同步客户端 Base64/Token 请求头防误撞 + 真扫描器零漏报 + 归因校验
func TestIsScan_Base64TokenNoFPAndInspect(t *testing.T) {
	noFPCases := []*innerbean.WebLog{
		mkHdr("Authorization: Bearer AAAAAJ4KAAAAAAAA43UfJgFJ600fFuFZjB0p==\r\n"),
		mkHdr("X-User-Token: abc_w3af_token_123\r\n"),
		mkHdr("Cookie: ost=b/E5E1jtV27oCAyEuQ1YffufWjz9awIH9JQrUt6wqTJVQ=\r\n"),
		mkHdr("X-File: L3ZvbDIvMTAwMC/aFfUf9pS2L+W3aF9eaZuuaJi+acui==\r\n"),
		mkHdr("X-Trace-Data: prefixnikto123suffix\r\n"),
	}
	for _, c := range noFPCases {
		if ok, m := IsScanInspect(c); ok {
			t.Errorf("正常高熵头/Base64被误判为扫描器: HEADER=%q match=%+v", c.HEADER, m)
		}
	}

	// 真实攻击依然拦截且返回准确归因（含前置非边界噪音+后置真实指纹防绕过）
	hitCases := []struct {
		name      string
		log       *innerbean.WebLog
		wantLoc   string
		wantField string
		wantFP    string
	}{
		{
			name:      "UA 真实 ffuf",
			log:       mkUA("Fuzz Faster U Fool v2.1.0 (ffuf/2.1.0)"),
			wantLoc:   "header",
			wantField: "User-Agent",
			wantFP:    "ffuf",
		},
		{
			name:      "前置非边界噪音后接真实 ffuf 不可绕过",
			log:       mkHdr("X-Probe: abcdffuf1234 ffuf/2.1.0\r\n"),
			wantLoc:   "header",
			wantField: "X-Probe",
			wantFP:    "ffuf",
		},
		{
			name:      "自定义扫描器头名 X-Scanner",
			log:       mkHdr("X-Scanner: w3af-audit\r\n"),
			wantLoc:   "header",
			wantField: "X-Scanner",
			wantFP:    "x-scanner",
		},
	}
	for _, tc := range hitCases {
		t.Run(tc.name, func(t *testing.T) {
			ok, m := IsScanInspect(tc.log)
			if !ok {
				t.Fatalf("应判定为扫描器但漏过: %+v", tc.log)
			}
			if m.Location != tc.wantLoc || m.Field != tc.wantField || m.Fingerprint != tc.wantFP {
				t.Fatalf("归因不符: got=%+v want=(%s,%s,%s)", m, tc.wantLoc, tc.wantField, tc.wantFP)
			}
		})
	}
}
