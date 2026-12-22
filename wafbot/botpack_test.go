package wafbot

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltinPackAndBingCIDRStrongVerify(t *testing.T) {
	snap := CurrentSnapshot()
	if snap == nil || len(snap.AllBots) < 7 {
		t.Fatalf("内置爬虫包未正确加载: %+v", snap)
	}
	// 必应官方 CIDR + 多种官方 UA 变体（含大小写混用）均应 0ms 强验证通过
	uas := []string{
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) BingPreview/1.0b",
		"Mozilla/5.0 (compatible; adidxbot/2.0; +http://www.bing.com/bingbot.htm)",
		"Mozilla/5.0 (compatible; MicrosoftPreview/2.0)",
		"Mozilla/5.0 (compatible; BingBot/2.0)",
	}
	for _, ua := range uas {
		res := DetermineNormalSearch(ua, "40.77.167.25")
		if !res.IsBot || !res.IsNormalBot || !res.StrongVerified || res.BotName != "Bing爬虫" {
			t.Fatalf("UA=%q 期望 Bing爬虫 强验证通过，实际 %+v", ua, res)
		}
	}

	// Google IPv4 & IPv6 官方段
	if res := DetermineNormalSearch("Mozilla/5.0 (compatible; Googlebot/2.1)", "66.249.66.1"); !res.IsNormalBot || !res.StrongVerified {
		t.Fatalf("Google IPv4 应强验证通过: %+v", res)
	}
	if res := DetermineNormalSearch("Mozilla/5.0 (compatible; Googlebot/2.1)", "2001:4860:4801:10::1"); !res.IsNormalBot || !res.StrongVerified {
		t.Fatalf("Google IPv6 应强验证通过: %+v", res)
	}

	// 百度官方段
	if res := DetermineNormalSearch("Mozilla/5.0 (compatible; Baiduspider/2.0)", "220.181.108.103"); !res.IsNormalBot || !res.StrongVerified {
		t.Fatalf("百度官方段应强验证通过: %+v", res)
	}
}

func TestParseAndValidateCIDRsGuards(t *testing.T) {
	badCases := [][]string{
		{"0.0.0.0/0"},
		{"::/0"},
		{"10.0.0.0/7"},
		{"2001:4860::/16"},
		{"not-an-ip"},
	}
	for _, tc := range badCases {
		if _, err := ParseAndValidateCIDRs(tc); err == nil {
			t.Fatalf("期望拒绝非法/过宽网段 %v，但实际通过", tc)
		}
	}
	good, err := ParseAndValidateCIDRs([]string{"40.77.167.25", "40.77.167.0/24", "2001:4860:4801:10::/64"})
	if err != nil || len(good) != 3 {
		t.Fatalf("合法 CIDR 解析失败: %v, len=%d", err, len(good))
	}
}

func TestValidateBotPackRejectsPureUA(t *testing.T) {
	pack := BotPack{
		Version: "2026.12.22.9",
		Bots: []BotSpec{
			{
				Code:       "pureua",
				Name:       "PureUABot",
				UAKeywords: []string{"pureua"},
			},
		},
	}
	if err := ValidateBotPack(pack); err == nil {
		t.Fatalf("应拒绝既无 CIDRs 又无 PTRSuffixes 的纯 UA 爬虫定义")
	}
}

func TestOverridesAndOfficialCIDRCallback(t *testing.T) {
	defer func() {
		SetOnOfficialCIDRsChanged(nil)
		SetOverrides(nil)
	}()

	called := 0
	SetOnOfficialCIDRsChanged(func() { called++ })

	// 1. 为 bing 手动补充一个私有测试 CIDR + 新增自定义监控爬虫
	SetOverrides([]BotOverride{
		{
			Code:       "bing",
			Enabled:    true,
			ExtraCIDRs: []string{"198.51.100.0/24"},
		},
		{
			Code:       "custom_probe",
			Name:       "自有监控探针",
			IsCustom:   true,
			Enabled:    true,
			UAKeywords: []string{"my-uptime-probe"},
			ExtraCIDRs: []string{"203.0.113.10/32"},
		},
	})
	if res := DetermineNormalSearch("bingbot/2.0", "198.51.100.42"); !res.IsNormalBot || !res.StrongVerified {
		t.Fatalf("手动补充 CIDR 应生效: %+v", res)
	}
	if res := DetermineNormalSearch("My-Uptime-Probe/1.0", "203.0.113.10"); !res.IsNormalBot || !res.StrongVerified || res.BotName != "自有监控探针" {
		t.Fatalf("自定义爬虫应强验证通过: %+v", res)
	}
	if res := DetermineNormalSearch("My-Uptime-Probe/1.0", "203.0.113.99"); res.IsNormalBot || res.StrongVerified {
		t.Fatalf("自定义爬虫段外 IP 应判伪装: %+v", res)
	}

	// 2. 停用 bing 应触发官方 CIDR 变更回调
	SetOverrides([]BotOverride{
		{Code: "bing", Enabled: false},
	})
	if called == 0 {
		t.Fatalf("停用内置爬虫后应触发 OnOfficialCIDRsChanged 回调")
	}
	for _, cidr := range ActiveOfficialCIDRs() {
		if cidr == "40.77.167.0/24" {
			t.Fatalf("停用 bing 后其官方段不应再出现在 ActiveOfficialCIDRs 中")
		}
	}
}

func TestStorageInitAndLockGuard(t *testing.T) {
	dir := t.TempDir()
	if err := InitFromDir(dir); err != nil {
		t.Fatalf("InitFromDir 失败: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, PackFileName)); err != nil {
		t.Fatalf("应释放 builtin.yaml 到磁盘: %v", err)
	}
	// 写入 lock.txt 后不应被覆盖
	if err := os.WriteFile(filepath.Join(dir, LockFileName), []byte("locked"), 0644); err != nil {
		t.Fatal(err)
	}
	if !IsLocked(dir) {
		t.Fatalf("应识别到 lock.txt")
	}
}

func TestExtractPackFromZipRejectsZipSlip(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "evil.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("../evil.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("evil"))
	_ = zw.Close()
	_ = f.Close()

	if _, _, err := extractPackFromZip(zipPath); err == nil || !strings.Contains(err.Error(), "非法路径") {
		t.Fatalf("期望拒绝 Zip Slip 路径穿越，实际 err=%v", err)
	}
}
