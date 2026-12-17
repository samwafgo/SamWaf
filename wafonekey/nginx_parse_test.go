package wafonekey

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseNginxText_Example(t *testing.T) {
	content := `
server
{
    listen 81;
    server_name log.samwaf.net log2.samwaf.net;
    index index.php index.html index.htm default.php default.htm default.html;
    root /www/wwwroot/log.samwaf.net_81;
    location / {
        root /some/other;
    }
}
server {
    listen 444 ssl http2;
    server_name shop.samwaf.net;
    ssl_certificate /x/a.pem;
    ssl_certificate_key /x/a.key;
    root /www/wwwroot/shop;
}
`
	got, err := ParseNginxText(content)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 candidates, got %d: %+v", len(got), got)
	}
	c0 := got[0]
	if c0.Port != 81 || c0.Ssl {
		t.Errorf("c0 port/ssl wrong: %+v", c0)
	}
	if len(c0.Domains) != 2 || c0.Domains[0] != "log.samwaf.net" || c0.Domains[1] != "log2.samwaf.net" {
		t.Errorf("c0 domains wrong: %+v", c0.Domains)
	}
	if c0.Root != "/www/wwwroot/log.samwaf.net_81" {
		t.Errorf("c0 root wrong: %q", c0.Root)
	}
	c1 := got[1]
	if c1.Port != 444 || !c1.Ssl {
		t.Errorf("c1 port/ssl wrong: %+v", c1)
	}
	if len(c1.Domains) != 1 || c1.Domains[0] != "shop.samwaf.net" {
		t.Errorf("c1 domains wrong: %+v", c1.Domains)
	}
}

func TestParseListen(t *testing.T) {
	cases := []struct {
		in   string
		port int
		ssl  bool
	}{
		{"81", 81, false},
		{"127.0.0.1:81", 81, false},
		{"[::]:81", 81, false},
		{"443 ssl http2", 443, true},
		{"0.0.0.0:443 ssl", 443, true},
	}
	for _, c := range cases {
		p, s := parseListen(c.in)
		if p != c.port || s != c.ssl {
			t.Errorf("parseListen(%q)=%d,%v want %d,%v", c.in, p, s, c.port, c.ssl)
		}
	}
}

func TestResolveSafeNginxDir(t *testing.T) {
	good := []string{
		"/xp/panel/vhost/nginx",
		"/www/server/panel/vhost/nginx",
		"/etc/nginx/conf.d",
		"/etc/nginx/vhost",
		"/etc/nginx/sites-enabled",
	}
	for _, d := range good {
		if _, err := resolveSafeNginxDir(d); err != nil {
			t.Errorf("valid dir %q rejected: %v", d, err)
		}
	}
	bad := []string{
		"/etc",
		"/root",
		"/tmp/server/panel/vhostEVIL/x",
		"/tmp/xp/panel/vhostEVIL/x",
		"/www/server/panel/../../../etc",
		"/xp/panel/../../../etc",
	}
	for _, d := range bad {
		if _, err := resolveSafeNginxDir(d); err == nil {
			t.Errorf("bad dir %q accepted", d)
		}
	}
}

func TestDetectPanelNameByPath(t *testing.T) {
	cases := []struct {
		path string
		want string
	}{
		{"/xp/panel/vhost/nginx", "小皮面板"},
		{"/www/server/panel/vhost/nginx", "宝塔面板"},
		{"/etc/nginx/conf.d", "Nginx"},
		{"/etc/nginx/sites-enabled", "Nginx"},
	}
	for _, c := range cases {
		if got := DetectPanelNameByPath(c.path); got != c.want {
			t.Errorf("DetectPanelNameByPath(%q) = %q, want %q", c.path, got, c.want)
		}
	}
}

func TestOneKeyModifyAndScanXpPanelDir(t *testing.T) {
	tmpRoot := t.TempDir()
	xpDir := filepath.Join(tmpRoot, "xp", "panel", "vhost", "nginx")
	if err := os.MkdirAll(xpDir, 0755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	confPath := filepath.Join(xpDir, "site.conf")
	orig := "server {\n    listen 80;\n    listen 443 ssl;\n    server_name demo.xxxx.com;\n}\n"
	if err := os.WriteFile(confPath, []byte(orig), 0644); err != nil {
		t.Fatalf("write conf failed: %v", err)
	}

	// ScanNginxDir 应可正常扫描小皮面板目录
	cands, err := ScanNginxDir(xpDir)
	if err != nil {
		t.Fatalf("ScanNginxDir failed: %v", err)
	}
	if len(cands) != 1 || cands[0].Port != 80 || !cands[0].Ssl {
		t.Fatalf("unexpected candidates: %+v", cands)
	}

	// OneKeyModifyBt 应可修改小皮面板目录中的端口且不返回“宝塔”字样
	err, msg := OneKeyModifyBt(xpDir)
	if err != nil {
		t.Fatalf("OneKeyModifyBt failed: %v", err)
	}
	if strings.Contains(msg, "宝塔") {
		t.Errorf("message should be panel-neutral, got: %q", msg)
	}
	after, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read conf failed: %v", err)
	}
	if !strings.Contains(string(after), "listen 81") || !strings.Contains(string(after), "listen 444 ssl") {
		t.Errorf("ports not replaced properly:\n%s", string(after))
	}
}
