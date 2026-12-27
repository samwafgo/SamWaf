package waf_service

import (
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/request"
	"path/filepath"
	"testing"
	"time"

	sqlitedriver "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// openPr3ModifyTestDB 打开隔离的临时 SQLite 并接管 global.GWAF_LOCAL_DB。
func openPr3ModifyTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlitedriver.Open(filepath.Join(t.TempDir(), "modify_dup_test.db")),
		&gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	if err := db.AutoMigrate(&model.LoadBalance{}, &model.SystemConfig{}); err != nil {
		t.Fatalf("AutoMigrate 失败: %v", err)
	}
	oldDB := global.GWAF_LOCAL_DB
	global.GWAF_LOCAL_DB = db
	t.Cleanup(func() {
		global.GWAF_LOCAL_DB = oldDB
		if sqlDB, e := db.DB(); e == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func pr3Base(id string) baseorm.BaseOrm {
	now := customtype.JsonTime(time.Now())
	return baseorm.BaseOrm{
		Id: id, USER_CODE: "pr3_user", Tenant_ID: "pr3_tenant",
		CREATE_TIME: now, UPDATE_TIME: now,
	}
}

// TestLoadBalanceModifyDuplicate 编辑负载均衡时唯一键 (host_code, remote_ip, remote_port)
// 只允许排除自身，占用其它行的三元组必须报错且不落库。
func TestLoadBalanceModifyDuplicate(t *testing.T) {
	db := openPr3ModifyTestDB(t)
	rows := []model.LoadBalance{
		{BaseOrm: pr3Base("lb-a"), HostCode: "lb-h1", Remote_ip: "10.0.0.1", Remote_port: 8080, Weight: 1},
		{BaseOrm: pr3Base("lb-b"), HostCode: "lb-h1", Remote_ip: "10.0.0.2", Remote_port: 8080, Weight: 1},
		{BaseOrm: pr3Base("lb-c"), HostCode: "lb-h2", Remote_ip: "10.0.0.9", Remote_port: 9000, Weight: 1},
	}
	for i := range rows {
		if err := db.Create(&rows[i]).Error; err != nil {
			t.Fatalf("造数失败: %v", err)
		}
	}

	// B 改成 A 的三元组 → 必须报错，A/B 均不变
	err := WafLoadBalanceServiceApp.ModifyApi(request.WafLoadBalanceEditReq{
		Id: "lb-b", HostCode: "lb-h1", Remote_ip: "10.0.0.1", Remote_port: 8080, Weight: 9, Remarks: "should-not-save",
	})
	if err == nil {
		t.Fatal("改成其它行已占用的 (host_code, remote_ip, remote_port) 必须报错")
	}
	if err.Error() != "当前网站和IP已经存在" {
		t.Fatalf("错误文案不符: %v", err)
	}
	var gotB, gotA model.LoadBalance
	db.Where("id = ?", "lb-b").First(&gotB)
	db.Where("id = ?", "lb-a").First(&gotA)
	if gotB.Remote_ip != "10.0.0.2" || gotB.Weight != 1 || gotB.Remarks == "should-not-save" {
		t.Fatalf("冲突时 B 不应被更新: %+v", gotB)
	}
	if gotA.Remote_ip != "10.0.0.1" || gotA.Weight != 1 {
		t.Fatalf("冲突时 A 不应被更新: %+v", gotA)
	}

	// A 保持自己的三元组，只改 Weight/Remarks → 允许（排除自身）
	if err := WafLoadBalanceServiceApp.ModifyApi(request.WafLoadBalanceEditReq{
		Id: "lb-a", HostCode: "lb-h1", Remote_ip: "10.0.0.1", Remote_port: 8080, Weight: 5, Remarks: "same endpoint",
	}); err != nil {
		t.Fatalf("保持自身三元组应允许保存，实际 err=%v", err)
	}
	db.Where("id = ?", "lb-a").First(&gotA)
	if gotA.Weight != 5 || gotA.Remarks != "same endpoint" {
		t.Fatalf("自身行应已更新: %+v", gotA)
	}

	// A 改到空闲三元组 → 允许
	if err := WafLoadBalanceServiceApp.ModifyApi(request.WafLoadBalanceEditReq{
		Id: "lb-a", HostCode: "lb-h1", Remote_ip: "10.0.0.3", Remote_port: 8080, Weight: 6, Remarks: "free",
	}); err != nil {
		t.Fatalf("改到空闲三元组应成功，实际 err=%v", err)
	}
	db.Where("id = ?", "lb-a").First(&gotA)
	if gotA.Remote_ip != "10.0.0.3" {
		t.Fatalf("改到空闲三元组未落库: %+v", gotA)
	}

	// A 改到 C 的三元组（换到 lb-h2/10.0.0.9:9000）→ 冲突
	err = WafLoadBalanceServiceApp.ModifyApi(request.WafLoadBalanceEditReq{
		Id: "lb-a", HostCode: "lb-h2", Remote_ip: "10.0.0.9", Remote_port: 9000, Weight: 7,
	})
	if err == nil {
		t.Fatal("改到 C 已占用的三元组必须报错")
	}
	db.Where("id = ?", "lb-a").First(&gotA)
	if gotA.HostCode != "lb-h1" || gotA.Remote_ip != "10.0.0.3" {
		t.Fatalf("冲突时 A 不应被更新: %+v", gotA)
	}

	// 同 IP/端口但不同空闲站点 lb-h3 → 允许
	if err := WafLoadBalanceServiceApp.ModifyApi(request.WafLoadBalanceEditReq{
		Id: "lb-a", HostCode: "lb-h3", Remote_ip: "10.0.0.9", Remote_port: 9000, Weight: 8,
	}); err != nil {
		t.Fatalf("改到不同站点的空闲三元组应成功，实际 err=%v", err)
	}
	db.Where("id = ?", "lb-a").First(&gotA)
	if gotA.HostCode != "lb-h3" {
		t.Fatalf("改站点未落库: %+v", gotA)
	}

	// AddApi 正常插入返回 nil 且落库
	if err := WafLoadBalanceServiceApp.AddApi(request.WafLoadBalanceAddReq{
		HostCode: "lb-h4", Remote_ip: "10.0.0.4", Remote_port: 8080, Weight: 1, Remarks: "added",
	}); err != nil {
		t.Fatalf("AddApi 应成功，实际 err=%v", err)
	}
	var added int64
	db.Model(&model.LoadBalance{}).Where("host_code = ? and remote_ip = ? and remote_port = ?", "lb-h4", "10.0.0.4", 8080).Count(&added)
	if added != 1 {
		t.Fatalf("AddApi 后应新增 1 行，实际 %d", added)
	}
}

// TestSystemConfigModifyDuplicate 编辑系统配置时 item 唯一键同样排除自身。
func TestSystemConfigModifyDuplicate(t *testing.T) {
	db := openPr3ModifyTestDB(t)
	rows := []model.SystemConfig{
		{BaseOrm: pr3Base("cfg-a"), ItemClass: "test", Item: "pr3_cfg_a", Value: "va", ItemType: "string"},
		{BaseOrm: pr3Base("cfg-b"), ItemClass: "test", Item: "pr3_cfg_b", Value: "vb", ItemType: "string"},
	}
	for i := range rows {
		if err := db.Create(&rows[i]).Error; err != nil {
			t.Fatalf("造数失败: %v", err)
		}
	}

	// A 改名占用 B 的 item → 报错，两行不变
	err := WafSystemConfigServiceApp.ModifyApi(request.WafSystemConfigEditReq{
		Id: "cfg-a", ItemClass: "test", Item: "pr3_cfg_b", Value: "overwrite", ItemType: "string",
	})
	if err == nil {
		t.Fatal("改成其它行已占用的 item 必须报错")
	}
	if err.Error() != "当前配置已经存在" {
		t.Fatalf("错误文案不符: %v", err)
	}
	var gotA, gotB model.SystemConfig
	db.Where("id = ?", "cfg-a").First(&gotA)
	db.Where("id = ?", "cfg-b").First(&gotB)
	if gotA.Item != "pr3_cfg_a" || gotA.Value != "va" {
		t.Fatalf("冲突时 A 不应被更新: %+v", gotA)
	}
	if gotB.Item != "pr3_cfg_b" || gotB.Value != "vb" {
		t.Fatalf("冲突时 B 不应被改写: %+v", gotB)
	}

	// A 保持自己的 item 改 Value → 允许（排除自身）
	if err := WafSystemConfigServiceApp.ModifyApi(request.WafSystemConfigEditReq{
		Id: "cfg-a", ItemClass: "test", Item: "pr3_cfg_a", Value: "va-new", ItemType: "string",
	}); err != nil {
		t.Fatalf("保持自身 item 应允许保存，实际 err=%v", err)
	}
	if got := WafSystemConfigServiceApp.GetDetailByIdApi("cfg-a"); got.Value != "va-new" {
		t.Fatalf("自身配置应已更新: %+v", got)
	}

	// A 改到空闲 item → 允许
	if err := WafSystemConfigServiceApp.ModifyApi(request.WafSystemConfigEditReq{
		Id: "cfg-a", ItemClass: "test", Item: "pr3_cfg_new", Value: "va-new2", ItemType: "string",
	}); err != nil {
		t.Fatalf("改到空闲 item 应成功，实际 err=%v", err)
	}
	if got := WafSystemConfigServiceApp.GetDetailByIdApi("cfg-a"); got.Item != "pr3_cfg_new" || got.Value != "va-new2" {
		t.Fatalf("改到空闲 item 未落库: %+v", got)
	}
}
