package api

import (
	"SamWaf/common/i18n"
	"SamWaf/global"
	"SamWaf/iplocation"
	"SamWaf/utils"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/gin-gonic/gin"
)

func containsHan(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Han, r) })
}

func assertNoHanDeep(t *testing.T, label string, value interface{}) {
	t.Helper()
	switch v := value.(type) {
	case string:
		if containsHan(v) {
			t.Fatalf("%s still has Han: %q", label, v)
		}
	case map[string]interface{}:
		for k, item := range v {
			assertNoHanDeep(t, label+"."+k, item)
		}
	case []interface{}:
		for i, item := range v {
			assertNoHanDeep(t, label+"["+strconv.Itoa(i)+"]", item)
		}
	}
}

func assertNoSystemPlaceholdersDeep(t *testing.T, label string, value interface{}) {
	t.Helper()
	markers := []string{"未知", "内网", "无效IP", "查询失败", "未配置"}
	switch v := value.(type) {
	case string:
		for _, marker := range markers {
			if strings.Contains(v, marker) {
				t.Fatalf("%s still has system placeholder %q: %q", label, marker, v)
			}
		}
	case map[string]interface{}:
		for k, item := range v {
			assertNoSystemPlaceholdersDeep(t, label+"."+k, item)
		}
	case []interface{}:
		for i, item := range v {
			assertNoSystemPlaceholdersDeep(t, label+"["+strconv.Itoa(i)+"]", item)
		}
	}
}

func TestBuildIPLookupResponse(t *testing.T) {
	base := func() *iplocation.IPLocationResult {
		return &iplocation.IPLocationResult{
			Country: "俄罗斯", Province: "Moscow", City: "Moscow",
			ISP: "Smart", Region: "Moscow", District: "D",
		}
	}
	private := func() *iplocation.IPLocationResult {
		return &iplocation.IPLocationResult{Country: "内网", Province: "内网", City: "内网"}
	}
	filledPrivate := func() *iplocation.IPLocationResult {
		return &iplocation.IPLocationResult{
			Country: "内网", Province: "内网IP", City: "未知",
			ISP: "内网", Region: "内网IP", District: "未配置",
		}
	}
	cases := []struct {
		name         string
		lang         string
		result       *iplocation.IPLocationResult
		code         string
		isPrivate    bool
		want         string
		wantProvince string
		wantCity     string
		wantDistrict string
	}{
		{"zh keeps raw country", utils.LangZH, base(), "RU", false, "俄罗斯", "", "", ""},
		{"en localized public", utils.LangEN, base(), "RU", false, "Russia", "", "", ""},
		{"ru localized public", utils.LangRU, base(), "RU", false, "Россия", "", "", ""},
		{"zh private", utils.LangZH, private(), "", true, "内网", "", "", ""},
		{"en private", utils.LangEN, private(), "", true, "Local network", "Local network", "Local network", ""},
		{"ru private", utils.LangRU, private(), "", true, "Локальная сеть", "Локальная сеть", "Локальная сеть", ""},
		{"en filled private", utils.LangEN, filledPrivate(), "", true, "Local network", "Local network", "Unknown", "Not configured"},
		{"ru filled private", utils.LangRU, filledPrivate(), "", true, "Локальная сеть", "Локальная сеть", "Неизвестно", "Не настроено"},
		{"zh unknown public", utils.LangZH, &iplocation.IPLocationResult{Country: "未知"}, "", false, "未知", "", "", ""},
		{"en unknown public", utils.LangEN, &iplocation.IPLocationResult{Country: "未知"}, "", false, "Unknown", "", "", ""},
		{"ru unknown public", utils.LangRU, &iplocation.IPLocationResult{Country: "未知"}, "", false, "Неизвестно", "", "", ""},
		{"en invalid public", utils.LangEN, &iplocation.IPLocationResult{Country: "无效IP"}, "", false, "Invalid IP", "", "", ""},
		{"ru invalid public", utils.LangRU, &iplocation.IPLocationResult{Country: "无效IP"}, "", false, "Некорректный IP", "", "", ""},
		{"en lookup failed public", utils.LangEN, &iplocation.IPLocationResult{Country: "查询失败"}, "", false, "Lookup failed", "", "", ""},
		{"ru not configured public", utils.LangRU, &iplocation.IPLocationResult{Country: "未配置"}, "", false, "Не настроено", "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := buildIPLookupResponse(tc.lang, "1.2.3.4", "IPv4", "ip2region", "opensource", tc.result, tc.code, tc.isPrivate)
			if resp["country"] != tc.want {
				t.Fatalf("country = %v, want %q", resp["country"], tc.want)
			}
			if resp["country_code"] != tc.code {
				t.Fatalf("country_code = %v, want %q", resp["country_code"], tc.code)
			}
			if resp["is_private"] != tc.isPrivate {
				t.Fatalf("is_private = %v, want %v", resp["is_private"], tc.isPrivate)
			}
			if resp["ip"] != "1.2.3.4" || resp["ip_type"] != "IPv4" ||
				resp["used_source"] != "ip2region" || resp["used_format"] != "opensource" {
				t.Fatalf("passthrough fields changed: %+v", resp)
			}
			if tc.lang == utils.LangZH {
				if resp["province"] != tc.result.Province || resp["city"] != tc.result.City ||
					resp["isp"] != tc.result.ISP || resp["region"] != tc.result.Region ||
					resp["district"] != tc.result.District {
					t.Fatalf("location fields changed: %+v", resp)
				}
			} else {
				assertNoHanDeep(t, "resp", resp)
				assertNoSystemPlaceholdersDeep(t, "resp", resp)
				if tc.wantProvince != "" && resp["province"] != tc.wantProvince {
					t.Fatalf("province = %v, want %q", resp["province"], tc.wantProvince)
				}
				if tc.wantCity != "" && resp["city"] != tc.wantCity {
					t.Fatalf("city = %v, want %q", resp["city"], tc.wantCity)
				}
				if tc.wantDistrict != "" && resp["district"] != tc.wantDistrict {
					t.Fatalf("district = %v, want %q", resp["district"], tc.wantDistrict)
				}
			}
		})
	}
}

func TestLocalizeUpgradeInfo(t *testing.T) {
	build := func() *iplocation.UpgradeInfo {
		info := &iplocation.UpgradeInfo{DataDir: "/data"}
		for _, f := range iplocation.KnownDatabases {
			info.Files = append(info.Files, iplocation.FileUpgradeInfo{DatabaseFile: f})
		}
		return info
	}

	// zh_CN: 原样不改
	zh := build()
	before := append([]iplocation.FileUpgradeInfo(nil), zh.Files...)
	localizeUpgradeInfo(utils.LangZH, zh)
	if !reflect.DeepEqual(zh.Files, before) {
		t.Fatal("zh_CN upgrade info must stay untouched")
	}

	for _, lang := range []string{utils.LangEN, utils.LangRU} {
		info := build()
		localizeUpgradeInfo(lang, info)
		for i, f := range info.Files {
			var origFile iplocation.DatabaseFile
			for _, k := range iplocation.KnownDatabases {
				if k.Key == f.Key {
					origFile = k
				}
			}
			expect := origFile
			expect.Desc, expect.ObtainHint = f.Desc, f.ObtainHint
			if f.DatabaseFile != expect {
				t.Errorf("lang %s file %d: static fields changed: %+v", lang, i, f.DatabaseFile)
			}
			if containsHan(f.Desc) {
				t.Errorf("lang %s key %s: Desc still has Han: %q", lang, f.Key, f.Desc)
			}
			if f.ObtainHint != "" && containsHan(f.ObtainHint) {
				t.Errorf("lang %s key %s: ObtainHint still has Han: %q", lang, f.Key, f.ObtainHint)
			}
			if got, want := f.Desc, i18n.IPDatabaseDesc(lang, f.Key, origFile.Desc); got != want {
				t.Errorf("lang %s key %s: Desc = %q, want %q", lang, f.Key, got, want)
			}
			if got, want := f.ObtainHint, i18n.IPDatabaseHint(lang, f.Key, origFile.ObtainHint); got != want {
				t.Errorf("lang %s key %s: ObtainHint = %q, want %q", lang, f.Key, got, want)
			}
		}
	}

	localizeUpgradeInfo(utils.LangRU, nil) // 不 panic
}

func loadIPLookupAPITestManager(t *testing.T) *iplocation.Manager {
	t.Helper()
	data, err := os.ReadFile("../cmd/samwaf/exedata/ip2region.xdb")
	if err != nil {
		t.Skipf("builtin ip2region.xdb not available: %v", err)
	}
	m := iplocation.NewManager()
	if err := m.LoadV4Ip2Region(data, iplocation.FormatLegacy); err != nil {
		t.Fatal(err)
	}
	prev := global.GIPLOCATION_MANAGER
	global.GIPLOCATION_MANAGER = m
	iplocation.SetActiveManager(m)
	t.Cleanup(func() {
		global.GIPLOCATION_MANAGER = prev
		iplocation.SetActiveManager(nil)
		m.Close()
	})
	return m
}

func callTestIPLookup(t *testing.T, ip, lang string) (int, map[string]interface{}, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	body := `{"ip":"` + ip + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/iplocation/test", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if lang != "" {
		req.Header.Set("X-Lang", lang)
	}
	c.Request = req
	c.Set("is_openapi", true)
	new(WafIPLocationApi).TestIPLookupApi(c)

	var env struct {
		Code int                    `json:"code"`
		Data map[string]interface{} `json:"data"`
		Msg  string                 `json:"msg"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal response %q: %v", w.Body.String(), err)
	}
	return env.Code, env.Data, env.Msg
}

func TestTestIPLookupApiI18n(t *testing.T) {
	loadIPLookupAPITestManager(t)

	cases := []struct {
		name      string
		ip        string
		lang      string
		wantCode  string
		wantPriv  bool
		wantCtry  string
		fullNoHan bool
	}{
		{"private ru", "10.0.0.1", utils.LangRU, "", true, "Локальная сеть", true},
		{"private en", "10.0.0.1", utils.LangEN, "", true, "Local network", true},
		{"private 192 ru", "192.168.1.10", utils.LangRU, "", true, "Локальная сеть", true},
		{"private 192 en", "192.168.1.10", utils.LangEN, "", true, "Local network", true},
		{"private loopback ru", "127.0.0.1", utils.LangRU, "", true, "Локальная сеть", true},
		{"private loopback en", "127.0.0.1", utils.LangEN, "", true, "Local network", true},
		{"private no header", "10.0.0.1", "", "", true, "内网", false},
		{"private zh", "10.0.0.1", utils.LangZH, "", true, "内网", false},
		{"invalid ru", "not-an-ip", utils.LangRU, "", false, "Некорректный IP", true},
		{"invalid en", "not-an-ip", utils.LangEN, "", false, "Invalid IP", true},
		{"invalid no header", "not-an-ip", "", "", false, "无效IP", false},
		{"public ru", "77.88.8.8", utils.LangRU, "RU", false, "Россия", true},
		{"public en", "77.88.8.8", utils.LangEN, "RU", false, "Russia", true},
		{"public zh", "77.88.8.8", utils.LangZH, "RU", false, "俄罗斯", false},
		{"cn ru", "223.5.5.5", utils.LangRU, "CN", false, "Китай", true},
		{"cn en", "223.5.5.5", utils.LangEN, "CN", false, "China", true},
		{"cn zh", "223.5.5.5", utils.LangZH, "CN", false, "中国", false},
		{"us en", "8.8.8.8", utils.LangEN, "US", false, "United States", true},
		{"us ru", "8.8.8.8", utils.LangRU, "US", false, "Соединенные Штаты", true},
		{"au en", "1.1.1.1", utils.LangEN, "AU", false, "Australia", true},
		{"au ru", "1.1.1.1", utils.LangRU, "AU", false, "Австралия", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, data, msg := callTestIPLookup(t, tc.ip, tc.lang)
			if code != 0 {
				t.Fatalf("response code = %d, want 0", code)
			}
			if got := data["country"]; got != tc.wantCtry {
				t.Fatalf("country = %v, want %q", got, tc.wantCtry)
			}
			if got := data["country_code"]; got != tc.wantCode {
				t.Fatalf("country_code = %v, want %q", got, tc.wantCode)
			}
			if got := data["is_private"]; got != tc.wantPriv {
				t.Fatalf("is_private = %v, want %v", got, tc.wantPriv)
			}
			if tc.lang != "" && tc.lang != utils.LangZH {
				if containsHan(msg) {
					t.Fatalf("msg still has Han: %q", msg)
				}
				assertNoSystemPlaceholdersDeep(t, "data", data)
				assertNoSystemPlaceholdersDeep(t, "msg", msg)
				if tc.fullNoHan {
					assertNoHanDeep(t, "data", data)
				}
			}
			if isp, _ := data["isp"].(string); len(isp) == 2 && iplocation.NormalizeCountryCode(isp) != "" {
				t.Fatalf("isp = %q must not be an ISO country code", isp)
			}
		})
	}
}

func TestBuildIPLookupResponseGeoDetailZh(t *testing.T) {
	result := &iplocation.IPLocationResult{
		Country: "中国", Province: "浙江省", City: "杭州市",
		ISP: "阿里云", Region: "华东", District: "西湖区",
	}
	cases := []struct {
		lang     string
		wantProv string
		wantISP  string
	}{
		{utils.LangZH, "浙江省", "阿里云"},
		{utils.LangEN, "Zhejiang", "Alibaba Cloud"},
		{utils.LangRU, "Чжэцзян", "Alibaba Cloud"},
	}
	for _, tc := range cases {
		resp := buildIPLookupResponse(tc.lang, "223.5.5.5", "IPv4", "ip2region", "opensource", result, "CN", false)
		if resp["province"] != tc.wantProv {
			t.Fatalf("%s province = %v, want %q", tc.lang, resp["province"], tc.wantProv)
		}
		if resp["isp"] != tc.wantISP {
			t.Fatalf("%s isp = %v, want %q", tc.lang, resp["isp"], tc.wantISP)
		}
		if tc.lang != utils.LangZH {
			assertNoHanDeep(t, tc.lang+" province", resp["province"])
			assertNoHanDeep(t, tc.lang+" isp", resp["isp"])
		}
	}
}

func TestTestIPLookupApiUsesActiveManagerConsistently(t *testing.T) {
	loadIPLookupAPITestManager(t)
	prevGlobal := global.GIPLOCATION_MANAGER
	global.GIPLOCATION_MANAGER = nil
	t.Cleanup(func() { global.GIPLOCATION_MANAGER = prevGlobal })

	for _, lang := range []string{utils.LangRU, utils.LangEN} {
		code, data, msg := callTestIPLookup(t, "77.88.8.8", lang)
		if code != 0 {
			t.Fatalf("lang %s: response code = %d, want 0", lang, code)
		}
		if data["country_code"] != "RU" || data["is_private"] != false {
			t.Fatalf("lang %s: inconsistent lookup fields: %+v", lang, data)
		}
		want := "Russia"
		if lang == utils.LangRU {
			want = "Россия"
		}
		if data["country"] != want {
			t.Fatalf("lang %s: country = %v, want %q", lang, data["country"], want)
		}
		if containsHan(msg) {
			t.Fatalf("lang %s: msg still has Han: %q", lang, msg)
		}
	}
}
