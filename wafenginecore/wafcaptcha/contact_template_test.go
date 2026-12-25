package wafcaptcha

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 契约横跨 Go 与 HTML 两侧：Go 认的是联系方式与识别码的渲染标记/fallback 行为。
// 默认 exedata 模板当前不含 SAMWAF_CONTACT 标记，走 injectContact 的内置 fallback；
// 因此这里在 git 跟踪的发布源文件上验证真实契约，而不是跳过测试。
func TestRealTemplatesCarryContactBlock(t *testing.T) {
	for _, rel := range []string{"../../cmd/samwaf/exedata/captcha/index.html", "../../cmd/samwaf/exedata/capjs/index.html"} {
		raw, err := os.ReadFile(filepath.FromSlash(rel))
		if err != nil {
			t.Fatalf("读不到挑战页模板 %s: %v", rel, err)
		}
		tpl := string(raw)

		// 空联系方式：不留占位符/开始标记，且无标记模板原样返回。
		emptyOut := injectContact(tpl, "")
		if strings.Contains(emptyOut, contactPlaceholder) || strings.Contains(emptyOut, contactBeginMarker) {
			t.Fatalf("%s 留空时残留联系方式占位符或开始标记", rel)
		}
		if !strings.Contains(tpl, contactBeginMarker) && !strings.Contains(tpl, contactPlaceholder) {
			if emptyOut != tpl {
				t.Fatalf("%s 无联系方式标记时留空不应修改模板", rel)
			}
		}

		// 填写后必须出现，并在有 </body> 时落在它之前。
		filledOut := injectContact(tpl, "admin@example.com")
		if !strings.Contains(filledOut, "admin@example.com") {
			t.Fatalf("%s 填写后没渲染出联系方式", rel)
		}
		if strings.Contains(filledOut, contactPlaceholder) {
			t.Fatalf("%s 填写后仍残留联系方式占位符", rel)
		}
		if strings.Contains(tpl, "</body>") {
			if strings.LastIndex(filledOut, "admin@example.com") >= strings.LastIndex(filledOut, "</body>") {
				t.Fatalf("%s 联系方式应渲染在 </body> 之前", rel)
			}
		}

		// XSS 内容必须被转义。
		xssOut := injectContact(tpl, "<img src=x onerror=alert(1)>&\"")
		if strings.Contains(xssOut, "<img src=x") {
			t.Fatalf("%s 联系方式中的 HTML 未被转义", rel)
		}
		if !strings.Contains(xssOut, "&lt;img") {
			t.Fatalf("%s 联系方式转义结果缺少 &lt;img", rel)
		}

		// 真实管线：injectReqUUID 后再 injectContact，两者互不覆盖。
		piped := injectContact(injectReqUUID(tpl, "UUID-TEST-123456"), "admin@example.com")
		if !strings.Contains(piped, "UUID-TEST-123456") {
			t.Fatalf("%s 联系方式渲染后识别码丢失", rel)
		}
		if !strings.Contains(piped, "admin@example.com") {
			t.Fatalf("%s 管线中联系方式丢失", rel)
		}
		pipedEmpty := injectContact(injectReqUUID(tpl, "UUID-TEST-123456"), "")
		if !strings.Contains(pipedEmpty, "UUID-TEST-123456") {
			t.Fatalf("%s 留空联系方式时识别码丢失", rel)
		}
		if strings.Contains(pipedEmpty, contactPlaceholder) {
			t.Fatalf("%s 留空联系方式时残留占位符", rel)
		}
	}
}
