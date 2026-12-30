package waftask

import (
	"SamWaf/common/i18n"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/request"
	"SamWaf/service/waf_service"
	"SamWaf/wafdb/dialect"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	sqlitedriver "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func testHasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestNotifyDefaultLangSeedAndModify(t *testing.T) {
	dialect.Register(&dialect.SQLiteDialect{})
	dsn := filepath.Join(t.TempDir(), "core.db") + "?_db_key=" + url.QueryEscape("kcore")
	db, err := gorm.Open(sqlitedriver.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("无法打开 sqlite（缺 CGO？）: %v", err)
	}
	t.Cleanup(func() {
		if s, e := db.DB(); e == nil {
			s.Close()
		}
	})
	if err := db.AutoMigrate(&model.SystemConfig{}); err != nil {
		t.Fatalf("AutoMigrate SystemConfig: %v", err)
	}
	oldCore := global.GWAF_LOCAL_DB
	oldUser, oldTenant := global.GWAF_USER_CODE, global.GWAF_TENANT_ID
	global.GWAF_LOCAL_DB = db
	t.Cleanup(func() {
		global.GWAF_LOCAL_DB = oldCore
		global.GWAF_USER_CODE = oldUser
		global.GWAF_TENANT_ID = oldTenant
	})
	global.GWAF_USER_CODE = "test_user"
	global.GWAF_TENANT_ID = "test_tenant"

	TaskLoadSetting(false)

	var row model.SystemConfig
	if err := db.Where("item = ?", waf_service.SystemConfigItemNotifyDefaultLang).First(&row).Error; err != nil {
		t.Fatalf("сидер не создал notify_default_lang: %v", err)
	}
	if row.Value != "" {
		t.Fatalf("seeded value = %q, want empty", row.Value)
	}

	edit := func(val string) {
		t.Helper()
		if err := waf_service.WafSystemConfigServiceApp.ModifyByItemApi(request.WafSystemConfigEditByItemReq{
			Item:  waf_service.SystemConfigItemNotifyDefaultLang,
			Value: val,
		}); err != nil {
			t.Fatalf("ModifyByItemApi(%q): %v", val, err)
		}
	}

	// empty seed -> default zh_CN for channel without lang
	if got := waf_service.ResolveNotifyLangWithOverride("", ""); got != "zh_CN" {
		t.Fatalf("seed default ResolveNotifyLangWithOverride = %q, want zh_CN", got)
	}
	edit("ru_RU")
	if got := waf_service.ResolveNotifyLangWithOverride("", ""); got != "ru_RU" {
		t.Fatalf("after modify ru_RU = %q, want ru_RU", got)
	}
	// explicit channel lang still wins over system default
	if got := waf_service.ResolveNotifyLangWithOverride("en_US", ""); got != "en_US" {
		t.Fatalf("channel en_US over default = %q, want en_US", got)
	}
	edit("")
	if got := waf_service.ResolveNotifyLangWithOverride("", ""); got != "zh_CN" {
		t.Fatalf("after clear = %q, want zh_CN", got)
	}

	rawRemark := row.Remarks
	if rawRemark == "" {
		t.Fatal("seeded notify_default_lang has empty remarks")
	}
	for _, lang := range []string{"en_US", "ru_RU"} {
		got := i18n.SystemConfigRemark(lang, waf_service.SystemConfigItemNotifyDefaultLang, rawRemark)
		if got == "" || testHasHan(got) || got == rawRemark {
			t.Fatalf("SystemConfigRemark(%s) = %q (raw %q)", lang, got, rawRemark)
		}
	}
	if got := i18n.SystemConfigRemark("zh_CN", waf_service.SystemConfigItemNotifyDefaultLang, rawRemark); got != rawRemark {
		t.Fatalf("zh remark changed: %q", got)
	}
	if !strings.Contains(rawRemark, "通知") {
		t.Fatalf("unexpected raw remark: %q", rawRemark)
	}
}
