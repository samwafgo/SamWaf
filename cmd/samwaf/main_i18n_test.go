package main

import (
	"SamWaf/global"
	"runtime"
	"strings"
	"testing"
	"unicode"
)

func hanInMainLogTest(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestWebVersionForLog(t *testing.T) {
	old := global.GWAF_WEB_VERSION
	t.Cleanup(func() { global.GWAF_WEB_VERSION = old })
	cases := []struct{ in, want string }{
		{"本地构建", "local build"},
		{"版本 1.0", "local build"},
		{"1.2.3", "1.2.3"},
		{"", ""},
	}
	for _, tc := range cases {
		global.GWAF_WEB_VERSION = tc.in
		if got := webVersionForLog(); got != tc.want {
			t.Errorf("webVersionForLog(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if hanInMainLogTest(webVersionForLog()) {
			t.Errorf("webVersionForLog(%q) contains Han", tc.in)
		}
	}
}

func TestStartupVersionAndBannerEnglish(t *testing.T) {
	oldWeb, oldName, oldVer := global.GWAF_WEB_VERSION, global.GWAF_RELEASE_VERSION_NAME, global.GWAF_RELEASE_VERSION
	oldRel, oldWin7 := global.GWAF_RELEASE, global.GWAF_RUNTIME_WIN7_VERSION
	t.Cleanup(func() {
		global.GWAF_WEB_VERSION, global.GWAF_RELEASE_VERSION_NAME, global.GWAF_RELEASE_VERSION = oldWeb, oldName, oldVer
		global.GWAF_RELEASE, global.GWAF_RUNTIME_WIN7_VERSION = oldRel, oldWin7
	})
	global.GWAF_RELEASE_VERSION_NAME = "SamWaf"
	global.GWAF_RELEASE_VERSION = "v1.3.99-test"
	global.GWAF_RUNTIME_WIN7_VERSION = "false"

	global.GWAF_WEB_VERSION = "本地构建"
	global.GWAF_RELEASE = "false"
	got := buildStartupVersionLog()
	if hanInMainLogTest(got) {
		t.Fatalf("debug version log has Han: %q", got)
	}
	for _, want := range []string{runtime.Version(), "program version: SamWaf(v1.3.99-test)", "frontend version: local build", "debug build", "plat:" + runtime.GOOS + "-" + runtime.GOARCH} {
		if !strings.Contains(got, want) {
			t.Errorf("debug version log missing %q: %q", want, got)
		}
	}
	banner := buildStartupBanner()
	if hanInMainLogTest(banner) {
		t.Fatalf("banner has Han: %q", banner)
	}
	if !strings.Contains(banner, "Web UI Version: local build") || !strings.Contains(banner, "SamWaf Web Application Firewall v1.3.99-test") || !strings.Contains(banner, "Version Name: SamWaf") {
		t.Errorf("banner content bad: %q", banner)
	}

	global.GWAF_WEB_VERSION = "2.0.0"
	global.GWAF_RELEASE = "true"
	global.GWAF_RUNTIME_WIN7_VERSION = "true"
	got = buildStartupVersionLog()
	if hanInMainLogTest(got) {
		t.Fatalf("release version log has Han: %q", got)
	}
	for _, want := range []string{"frontend version: 2.0.0", "release build", "win7 kernel build", "plat:" + runtime.GOOS + "-" + runtime.GOARCH} {
		if !strings.Contains(got, want) {
			t.Errorf("release version log missing %q: %q", want, got)
		}
	}
	if b := buildStartupBanner(); hanInMainLogTest(b) || !strings.Contains(b, "Web UI Version: 2.0.0") {
		t.Errorf("release banner bad: %q", b)
	}
}
