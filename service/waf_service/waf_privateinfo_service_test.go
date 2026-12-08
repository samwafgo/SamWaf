package waf_service

import (
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	commonreq "SamWaf/model/common/request"
	"SamWaf/model/request"
	"path/filepath"
	"testing"

	sqlitedriver "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
)

func setupPrivateInfoTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlitedriver.Open(filepath.Join(t.TempDir(), "privateinfo.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if sqlDB, err := db.DB(); err == nil {
		t.Cleanup(func() { _ = sqlDB.Close() })
	}
	if err := db.AutoMigrate(&model.PrivateInfo{}); err != nil {
		t.Fatal(err)
	}
	previous := global.GWAF_LOCAL_DB
	global.GWAF_LOCAL_DB = db
	t.Cleanup(func() { global.GWAF_LOCAL_DB = previous })

	priorTenant, priorUser := global.GWAF_TENANT_ID, global.GWAF_USER_CODE
	global.GWAF_TENANT_ID, global.GWAF_USER_CODE = "tenant-a", "user-a"
	t.Cleanup(func() { global.GWAF_TENANT_ID, global.GWAF_USER_CODE = priorTenant, priorUser })
	return db
}

func TestModifyPrivateInfoMultiGroupIsolated(t *testing.T) {
	db := setupPrivateInfoTestDB(t)

	recDefault := model.PrivateInfo{
		BaseOrm:                 baseorm.BaseOrm{Id: "id-default", Tenant_ID: "tenant-a", USER_CODE: "user-a"},
		PrivateKey:              "ALICLOUD_ACCESS_KEY",
		PrivateValue:            "ak-default",
		PrivateGroupName:        "default",
		PrivateGroupBelongCloud: "alidns",
		Remarks:                 "default remark",
	}
	recAccount2 := model.PrivateInfo{
		BaseOrm:                 baseorm.BaseOrm{Id: "id-account2", Tenant_ID: "tenant-a", USER_CODE: "user-a"},
		PrivateKey:              "ALICLOUD_ACCESS_KEY",
		PrivateValue:            "ak-account2",
		PrivateGroupName:        "account2",
		PrivateGroupBelongCloud: "alidns",
		Remarks:                 "account2 remark",
	}
	recOtherTenant := model.PrivateInfo{
		BaseOrm:                 baseorm.BaseOrm{Id: "id-other-tenant", Tenant_ID: "tenant-b", USER_CODE: "user-b"},
		PrivateKey:              "ALICLOUD_ACCESS_KEY",
		PrivateValue:            "ak-other",
		PrivateGroupName:        "default",
		PrivateGroupBelongCloud: "alidns",
	}
	for _, r := range []model.PrivateInfo{recDefault, recAccount2, recOtherTenant} {
		if err := db.Create(&r).Error; err != nil {
			t.Fatal(err)
		}
	}

	// 1. 按 Id 编辑 account2 的值和备注，不得影响 default 分组
	err := WafPrivateInfoServiceApp.ModifyApi(request.WafPrivateInfoEditReq{
		Id:                      "id-account2",
		PrivateKey:              "ALICLOUD_ACCESS_KEY",
		PrivateValue:            "ak-account2-new",
		PrivateGroupName:        "account2",
		PrivateGroupBelongCloud: "alidns",
		Remarks:                 "account2 updated",
	})
	if err != nil {
		t.Fatalf("ModifyApi failed: %v", err)
	}

	var gotDefault, gotAccount2 model.PrivateInfo
	db.First(&gotDefault, "id = ?", "id-default")
	db.First(&gotAccount2, "id = ?", "id-account2")
	if gotDefault.PrivateValue != "ak-default" || gotDefault.PrivateGroupName != "default" || gotDefault.Remarks != "default remark" {
		t.Fatalf("default group was overwritten: %+v", gotDefault)
	}
	if gotAccount2.PrivateValue != "ak-account2-new" || gotAccount2.Remarks != "account2 updated" {
		t.Fatalf("account2 was not updated properly: %+v", gotAccount2)
	}

	// 2. ModifyWithOutValueApi 仅改备注，保留原值且不影响 default
	err = WafPrivateInfoServiceApp.ModifyWithOutValueApi(request.WafPrivateInfoEditReq{
		Id:                      "id-account2",
		PrivateKey:              "ALICLOUD_ACCESS_KEY",
		PrivateValue:            "****",
		PrivateGroupName:        "account2",
		PrivateGroupBelongCloud: "alidns",
		Remarks:                 "remark only",
	})
	if err != nil {
		t.Fatalf("ModifyWithOutValueApi failed: %v", err)
	}
	db.First(&gotAccount2, "id = ?", "id-account2")
	if gotAccount2.PrivateValue != "ak-account2-new" || gotAccount2.Remarks != "remark only" {
		t.Fatalf("ModifyWithOutValueApi unexpected result: %+v", gotAccount2)
	}

	// 3. 唯一性冲突检查：将 account2 改成已存在的 default 三元组应拒绝
	err = WafPrivateInfoServiceApp.ModifyApi(request.WafPrivateInfoEditReq{
		Id:                      "id-account2",
		PrivateKey:              "ALICLOUD_ACCESS_KEY",
		PrivateValue:            "ak-conflict",
		PrivateGroupName:        "default",
		PrivateGroupBelongCloud: "alidns",
	})
	if err == nil {
		t.Fatal("expected duplicate conflict error, got nil")
	}

	// 4. 租户隔离：不能编辑其他租户记录
	err = WafPrivateInfoServiceApp.ModifyApi(request.WafPrivateInfoEditReq{
		Id:                      "id-other-tenant",
		PrivateKey:              "ALICLOUD_ACCESS_KEY",
		PrivateValue:            "hijacked",
		PrivateGroupName:        "default",
		PrivateGroupBelongCloud: "alidns",
	})
	if err == nil {
		t.Fatal("expected error when modifying another tenant's record, got nil")
	}
}

func TestModifyPrivateInfoWithoutIDFallback(t *testing.T) {
	db := setupPrivateInfoTestDB(t)

	rec := model.PrivateInfo{
		BaseOrm:                 baseorm.BaseOrm{Id: "id-1", Tenant_ID: "tenant-a", USER_CODE: "user-a"},
		PrivateKey:              "CF_DNS_API_TOKEN",
		PrivateValue:            "tok-1",
		PrivateGroupName:        "default",
		PrivateGroupBelongCloud: "cloudflare",
		Remarks:                 "old",
	}
	if err := db.Create(&rec).Error; err != nil {
		t.Fatal(err)
	}

	// 无 Id 且恰好匹配 1 行 -> 成功
	if err := WafPrivateInfoServiceApp.ModifyApi(request.WafPrivateInfoEditReq{
		PrivateKey:              "CF_DNS_API_TOKEN",
		PrivateValue:            "tok-2",
		PrivateGroupName:        "default",
		PrivateGroupBelongCloud: "cloudflare",
		Remarks:                 "new",
	}); err != nil {
		t.Fatalf("fallback single-match update failed: %v", err)
	}
	var got model.PrivateInfo
	db.First(&got, "id = ?", "id-1")
	if got.PrivateValue != "tok-2" || got.Remarks != "new" {
		t.Fatalf("unexpected fallback updated record: %+v", got)
	}

	// 无 Id 且匹配 0 行 -> 报错
	if err := WafPrivateInfoServiceApp.ModifyApi(request.WafPrivateInfoEditReq{
		PrivateKey:              "CF_DNS_API_TOKEN",
		PrivateValue:            "tok-3",
		PrivateGroupName:        "nonexistent",
		PrivateGroupBelongCloud: "cloudflare",
	}); err == nil {
		t.Fatal("expected error when fallback matches 0 rows, got nil")
	}

	// 制造重复三元组后，无 Id 匹配多行 -> 报错
	dup := rec
	dup.Id = "id-2"
	if err := db.Create(&dup).Error; err != nil {
		t.Fatal(err)
	}
	if err := WafPrivateInfoServiceApp.ModifyApi(request.WafPrivateInfoEditReq{
		PrivateKey:              "CF_DNS_API_TOKEN",
		PrivateValue:            "tok-4",
		PrivateGroupName:        "default",
		PrivateGroupBelongCloud: "cloudflare",
	}); err == nil {
		t.Fatal("expected error when fallback matches multiple rows, got nil")
	}
}

func TestGetPrivateInfoListFilterByCloudAndGroup(t *testing.T) {
	db := setupPrivateInfoTestDB(t)

	seed := []model.PrivateInfo{
		{BaseOrm: baseorm.BaseOrm{Id: "1", Tenant_ID: "tenant-a", USER_CODE: "user-a"}, PrivateKey: "ALICLOUD_ACCESS_KEY", PrivateGroupBelongCloud: "alidns", PrivateGroupName: "default"},
		{BaseOrm: baseorm.BaseOrm{Id: "2", Tenant_ID: "tenant-a", USER_CODE: "user-a"}, PrivateKey: "ALICLOUD_ACCESS_KEY", PrivateGroupBelongCloud: "alidns", PrivateGroupName: "prod-acc"},
		{BaseOrm: baseorm.BaseOrm{Id: "3", Tenant_ID: "tenant-a", USER_CODE: "user-a"}, PrivateKey: "TENCENTCLOUD_SECRET_ID", PrivateGroupBelongCloud: "tencentcloud", PrivateGroupName: "prod-tx"},
	}
	for _, r := range seed {
		if err := db.Create(&r).Error; err != nil {
			t.Fatal(err)
		}
	}

	list, total, err := WafPrivateInfoServiceApp.GetListApi(request.WafPrivateInfoSearchReq{
		PrivateGroupBelongCloud: "alidns",
		PageInfo:                commonreq.PageInfo{PageIndex: 1, PageSize: 10},
	})
	if err != nil || total != 2 || len(list) != 2 {
		t.Fatalf("filter by cloud failed: total=%d len=%d err=%v", total, len(list), err)
	}

	list, total, err = WafPrivateInfoServiceApp.GetListApi(request.WafPrivateInfoSearchReq{
		PrivateGroupName: "prod",
		PageInfo:         commonreq.PageInfo{PageIndex: 1, PageSize: 10},
	})
	if err != nil || total != 2 || len(list) != 2 {
		t.Fatalf("filter by group fuzzy failed: total=%d len=%d err=%v", total, len(list), err)
	}

	list, total, err = WafPrivateInfoServiceApp.GetListApi(request.WafPrivateInfoSearchReq{
		PrivateGroupBelongCloud: "alidns",
		PrivateGroupName:        "prod",
		PageInfo:                commonreq.PageInfo{PageIndex: 1, PageSize: 10},
	})
	if err != nil || total != 1 || len(list) != 1 || list[0].Id != "2" {
		t.Fatalf("filter by cloud+group failed: total=%d list=%+v err=%v", total, list, err)
	}
}
