package iplocation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestClassifyRegionString(t *testing.T) {
	cases := []struct {
		name   string
		region string
		want   DBFormat
	}{
		{"legacy_cn", "中国|0|山西省|太原市|联通", FormatLegacy},
		{"legacy_us", "美国|0|加利福尼亚|0|0", FormatLegacy},
		{"opensource_4fields", "中国|山西省|太原市|联通", FormatOpenSource},
		{"opensource_5fields_cn", "中国|山西省|太原市|联通|CN", FormatOpenSource},
		{"opensource_5fields_v6", "Netherlands|Flevoland|Lelystad|Liberty Global Europe Holding B.V.|NL", FormatOpenSource},
		{"commercial_full", "亚洲|中国|山西省|太原市|小店区|联通|0", ""},
		{"commercial_standard", "中国|山西省|太原市|小店区|联通|0", ""},
		{"intranet_cn", "0|0|0|内网IP|内网IP", ""},
		{"intranet_reserved", "Reserved|Reserved|Reserved|0|0", ""},
		{"empty", "", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyRegionString(tc.region); got != tc.want {
				t.Fatalf("classifyRegionString(%q) = %q, want %q", tc.region, got, tc.want)
			}
		})
	}
}

func TestResolveXDBFormat_BuiltinLegacy(t *testing.T) {
	data := loadBuiltinV4(t)

	// 1. 内置老库即使被错误配置成 opensource，也应自动纠正回 legacy
	m := NewManager()
	if err := m.LoadV4Ip2Region(data, FormatOpenSource); err != nil {
		t.Fatalf("LoadV4Ip2Region 失败: %v", err)
	}
	if st := m.GetStatus(); st.IPv4Format != string(FormatLegacy) {
		t.Fatalf("内置老库应自动纠正为 legacy，got %s", st.IPv4Format)
	}
	res := m.Lookup("221.204.213.105")
	if res.Country != "中国" || res.Province != "山西省" || res.City != "太原市" || res.ISP != "联通" {
		t.Fatalf("221.204.213.105 解析错误: %+v", res)
	}

	// 2. 用户显式选择商用格式（full/standard/compact）时不得覆盖
	if err := m.LoadV4Ip2Region(data, FormatFull); err != nil {
		t.Fatalf("LoadV4Ip2Region(FormatFull) 失败: %v", err)
	}
	if st := m.GetStatus(); st.IPv4Format != string(FormatFull) {
		t.Fatalf("显式商用格式不应被覆盖，got %s", st.IPv4Format)
	}
}

func TestResolveXDBFormat_DownloadedOpenSource(t *testing.T) {
	v4Data, err := os.ReadFile("../release/testupdate/data/ip2region.xdb")
	if err != nil {
		t.Skip("本机未提供下载版 ip2region.xdb，跳过实库验证")
	}

	m := NewManager()
	// 模拟老配置仍为 legacy，加载新版开源库后必须自动纠正为 opensource
	if err := m.LoadV4Ip2Region(v4Data, FormatLegacy); err != nil {
		t.Fatalf("LoadV4Ip2Region 失败: %v", err)
	}
	if st := m.GetStatus(); st.IPv4Format != string(FormatOpenSource) {
		t.Fatalf("下载版开源库应自动纠正为 opensource，got %s", st.IPv4Format)
	}
	res := m.Lookup("221.204.213.105")
	if res.Country != "中国" || res.Province != "山西省" || res.City != "太原市" || res.ISP != "联通" {
		t.Fatalf("221.204.213.105 解析错位: %+v", res)
	}

	if v6Data, err := os.ReadFile("../release/testupdate/data/ip2region_v6.xdb"); err == nil {
		if err := m.LoadV6Ip2Region(v6Data, FormatLegacy); err != nil {
			t.Fatalf("LoadV6Ip2Region 失败: %v", err)
		}
		if st := m.GetStatus(); st.IPv6Format != string(FormatOpenSource) {
			t.Fatalf("下载版 IPv6 开源库应自动纠正为 opensource，got %s", st.IPv6Format)
		}
	}
}

func TestApplyUpgrade_PassesFormatToCallback(t *testing.T) {
	payload := []byte("dummy-xdb-content")
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	var manifestFormat string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ipdb-dataset/latest.json":
			m := remoteManifest{
				Version: "2026.08.11",
				Files: map[string]remoteFile{
					"ip2region_v4": {
						URL:    srv.URL + "/ip2region.xdb",
						SHA256: sumHex,
						Size:   int64(len(payload)),
						Format: manifestFormat,
					},
				},
			}
			_ = json.NewEncoder(w).Encode(m)
		case "/ip2region.xdb":
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	prevCfg := currentUpgradeCfg()
	defer ConfigureUpgrader(prevCfg)
	ConfigureUpgrader(UpgradeConfig{UpdateVersionURL: srv.URL})

	// 场景 1：远端清单未填 format，ip2region_v4 默认推导为 opensource
	manifestFormat = ""
	var gotRes UpgradeResult
	if err := ApplyUpgrade(t.TempDir(), "ip2region_v4", func(res UpgradeResult) error {
		gotRes = res
		return nil
	}); err != nil {
		t.Fatalf("ApplyUpgrade 失败: %v", err)
	}
	if gotRes.Format != FormatOpenSource {
		t.Fatalf("清单未指定 format 时应默认 opensource，got %q", gotRes.Format)
	}

	// 场景 2：远端清单显式声明 format，按清单值透传
	manifestFormat = "compact"
	if err := ApplyUpgrade(t.TempDir(), "ip2region_v4", func(res UpgradeResult) error {
		gotRes = res
		return nil
	}); err != nil {
		t.Fatalf("ApplyUpgrade 失败: %v", err)
	}
	if gotRes.Format != FormatCompact {
		t.Fatalf("清单指定 compact 时应透传 compact，got %q", gotRes.Format)
	}
}
