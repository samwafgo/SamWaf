package wafssl

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"os"
	"path/filepath"
	"testing"

	sqlitedriver "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
)

func TestDNSProviderKeyWhitelist(t *testing.T) {
	if !IsSupportedDNSCloud("alidns") || !IsSupportedDNSCloud("cloudflare") {
		t.Fatal("expected built-in clouds to be supported")
	}
	if IsSupportedDNSCloud("unknown") || IsSupportedDNSCloud("") {
		t.Fatal("unexpected support for invalid cloud")
	}
	if !IsAllowedDNSProviderKey("alidns", "ALICLOUD_ACCESS_KEY") || !IsAllowedDNSProviderKey("alidns", "ALICLOUD_SECURITY_TOKEN") {
		t.Fatal("expected valid alidns keys to be allowed")
	}
	if IsAllowedDNSProviderKey("alidns", "CF_DNS_API_TOKEN") {
		t.Fatal("cross-cloud key should not be allowed")
	}
	if IsAllowedDNSProviderKey("alidns", "ALICLOUD_ACCESS_KEY_FILE") {
		t.Fatal("_FILE variant should not be allowed in input whitelist")
	}
	if IsAllowedDNSProviderKey("alidns", "11111111111") {
		t.Fatal("arbitrary key should not be allowed")
	}
}

func TestLoadDnsProviderEnvInfoClearsStaleEnvVars(t *testing.T) {
	db, err := gorm.Open(sqlitedriver.Open(filepath.Join(t.TempDir(), "wafssl.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if sqlDB, err := db.DB(); err == nil {
		t.Cleanup(func() { _ = sqlDB.Close() })
	}
	if err := db.AutoMigrate(&model.PrivateInfo{}); err != nil {
		t.Fatal(err)
	}
	prevDB := global.GWAF_LOCAL_DB
	global.GWAF_LOCAL_DB = db
	t.Cleanup(func() { global.GWAF_LOCAL_DB = prevDB })

	records := []model.PrivateInfo{
		{BaseOrm: baseorm.BaseOrm{Id: "1"}, PrivateGroupBelongCloud: "alidns", PrivateGroupName: "groupA", PrivateKey: "ALICLOUD_ACCESS_KEY", PrivateValue: "ak-a"},
		{BaseOrm: baseorm.BaseOrm{Id: "2"}, PrivateGroupBelongCloud: "alidns", PrivateGroupName: "groupA", PrivateKey: "ALICLOUD_SECRET_KEY", PrivateValue: "sk-a"},
		{BaseOrm: baseorm.BaseOrm{Id: "3"}, PrivateGroupBelongCloud: "alidns", PrivateGroupName: "groupA", PrivateKey: "ALICLOUD_SECURITY_TOKEN", PrivateValue: "sts-a"},
		{BaseOrm: baseorm.BaseOrm{Id: "4"}, PrivateGroupBelongCloud: "alidns", PrivateGroupName: "groupB", PrivateKey: "ALICLOUD_ACCESS_KEY", PrivateValue: "ak-b"},
		{BaseOrm: baseorm.BaseOrm{Id: "5"}, PrivateGroupBelongCloud: "alidns", PrivateGroupName: "groupB", PrivateKey: "ALICLOUD_SECRET_KEY", PrivateValue: "sk-b"},
		{BaseOrm: baseorm.BaseOrm{Id: "6"}, PrivateGroupBelongCloud: "alidns", PrivateGroupName: "groupB", PrivateKey: "11111111111", PrivateValue: "dirty"},
		{BaseOrm: baseorm.BaseOrm{Id: "7"}, PrivateGroupBelongCloud: "cloudflare", PrivateGroupName: "cfA", PrivateKey: "CF_DNS_API_TOKEN", PrivateValue: "cf-tok-a"},
	}
	for _, r := range records {
		if err := db.Create(&r).Error; err != nil {
			t.Fatal(err)
		}
	}

	// 预设历史残留变量
	t.Setenv("HUAWEICLOUD_SECRET_ACCESS_KEY", "stale-hw")
	t.Setenv("BAIDUCLOUD_ACCESS_KEY_ID", "stale-bd")
	t.Setenv("ALICLOUD_RAM_ROLE", "stale-role")
	t.Setenv("11111111111", "stale-dirty")

	// 加载 groupA（含 STS token）
	LoadDnsProviderEnvInfo("groupA", "alidns")
	if got := os.Getenv("ALICLOUD_SECURITY_TOKEN"); got != "sts-a" {
		t.Fatalf("expected sts-a, got %q", got)
	}
	if got := os.Getenv("HUAWEICLOUD_SECRET_ACCESS_KEY"); got != "" {
		t.Fatalf("expected HUAWEICLOUD_SECRET_ACCESS_KEY cleared, got %q", got)
	}
	if got := os.Getenv("BAIDUCLOUD_ACCESS_KEY_ID"); got != "" {
		t.Fatalf("expected BAIDUCLOUD_ACCESS_KEY_ID cleared, got %q", got)
	}
	if got := os.Getenv("ALICLOUD_RAM_ROLE"); got != "" {
		t.Fatalf("expected ALICLOUD_RAM_ROLE cleared, got %q", got)
	}
	if got := os.Getenv("11111111111"); got != "" {
		t.Fatalf("expected stale DB dirty key cleared, got %q", got)
	}

	// 切换到 groupB（不含 STS token，且包含一条脏键）
	LoadDnsProviderEnvInfo("groupB", "alidns")
	if got := os.Getenv("ALICLOUD_ACCESS_KEY"); got != "ak-b" {
		t.Fatalf("expected ak-b, got %q", got)
	}
	if got := os.Getenv("ALICLOUD_SECURITY_TOKEN"); got != "" {
		t.Fatalf("expected stale ALICLOUD_SECURITY_TOKEN cleared on groupB, got %q", got)
	}
	if got := os.Getenv("11111111111"); got != "" {
		t.Fatalf("expected unsupported key skipped when loading groupB, got %q", got)
	}

	// 加载 cfA，再切到未配置 token 的 cfEmpty
	LoadDnsProviderEnvInfo("cfA", "cloudflare")
	if got := os.Getenv("CF_DNS_API_TOKEN"); got != "cf-tok-a" {
		t.Fatalf("expected cf-tok-a, got %q", got)
	}
	LoadDnsProviderEnvInfo("cfEmpty", "cloudflare")
	if got := os.Getenv("CF_DNS_API_TOKEN"); got != "" {
		t.Fatalf("expected CF_DNS_API_TOKEN cleared on empty group, got %q", got)
	}
}
