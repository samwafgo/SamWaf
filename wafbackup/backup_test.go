package wafbackup

import (
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/wafdb"
	"SamWaf/wafdb/dialect"
	"SamWaf/wafsec"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sqlitedriver "github.com/samwafgo/sqlitedriver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func openTestCoreSQLite(t *testing.T, name string) *gorm.DB {
	t.Helper()
	dialect.Register(&dialect.SQLiteDialect{})
	dsn := filepath.Join(t.TempDir(), name+".db") + "?_db_key=" + url.QueryEscape("testkey")
	db, err := gorm.Open(sqlitedriver.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	if err := wafdb.RunCoreDBMigrations(db); err != nil {
		t.Fatalf("核心迁移失败: %v", err)
	}
	t.Cleanup(func() {
		if s, e := db.DB(); e == nil {
			_ = s.Close()
		}
	})
	return db
}

// makeMockDEK 构造独立 32 字节 AES-256-GCM 编解码器，用于在单进程内严格模拟两台不同 DEK 的设备。
func makeMockDEK(t *testing.T) (enc func(string) (string, error), dec func(string, []byte) (string, error)) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatal(err)
	}
	enc = func(plain string) (string, error) {
		if plain == "" {
			return "", nil
		}
		block, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCM(block)
		nonce := make([]byte, gcm.NonceSize())
		_, _ = io.ReadFull(rand.Reader, nonce)
		sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
		return wafsec.DataKeyPrefixV1 + base64.StdEncoding.EncodeToString(sealed), nil
	}
	dec = func(ct string, _ []byte) (string, error) {
		if ct == "" {
			return "", nil
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ct, wafsec.DataKeyPrefixV1))
		if err != nil {
			return "", err
		}
		block, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCM(block)
		nonce, body := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
		b, err := gcm.Open(nil, nonce, body, nil)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return enc, dec
}

func useMockDEK(t *testing.T, enc func(string) (string, error), dec func(string, []byte) (string, error)) {
	t.Helper()
	origE, origD, origR := dataEncryptFn, dataDecryptFn, dataKeyReadyFn
	dataEncryptFn = enc
	dataDecryptFn = dec
	dataKeyReadyFn = func() bool { return true }
	t.Cleanup(func() {
		dataEncryptFn, dataDecryptFn, dataKeyReadyFn = origE, origD, origR
	})
}

// TestCrossMachineMigrationFullLoop 完整模拟「设备 A → .samwafconfig → 设备 B」换机迁移：
// 验证 user_code 重写、全局网站随机 UUID 重映射、不同 DEK 重加密、json:"-" 字段不丢失、
// IsEnable=0 零值保留、跨版本多余列自动忽略、安全校验拦截。
func TestCrossMachineMigrationFullLoop(t *testing.T) {
	withFastKDF(t)
	dbA := openTestCoreSQLite(t, "device_a")
	dbB := openTestCoreSQLite(t, "device_b")

	encA, decA := makeMockDEK(t)
	encB, decB := makeMockDEK(t)

	now := customtype.JsonTime(time.Now())
	baseA := func(id string) baseorm.BaseOrm {
		return baseorm.BaseOrm{Id: id, USER_CODE: "user-A", Tenant_ID: "tenant-A", CREATE_TIME: now, UPDATE_TIME: now}
	}
	baseB := func(id string) baseorm.BaseOrm {
		return baseorm.BaseOrm{Id: id, USER_CODE: "user-B", Tenant_ID: "tenant-B", CREATE_TIME: now, UPDATE_TIME: now}
	}

	// === 在设备 A 上写入全套测试数据（用 DEK-A 加密敏感列） ===
	gptEncA, _ := encA("sk-live-secret-token-A")
	cdnKeyEncA, _ := encA("cdn-secret-key-A")
	otpEncA, _ := encA("TOTP-SECRET-A")
	hmacEncA, _ := encA("HMAC-SECRET-A")
	reportEncA, _ := encA(`{"enabled":true,"daily":true}`)

	validGRL := `rule R123456 "block bad ua" salience 10 { when MF.USER_AGENT == "EvilBot" then RF.Deny(); Retract("R123456"); }`

	mustCreate(t, dbA, &model.Hosts{
		BaseOrm: baseA("gh-a"), Code: "global-uuid-A", Host: "全局网站", GLOBAL_HOST: 1,
		DEFENSE_JSON: `{"sqli":1,"xss":1}`,
	})
	mustCreate(t, dbA, &model.Hosts{
		BaseOrm: baseA("h-1"), Code: "site-code-1", Host: "app.xxxx.com", Port: 443, Ssl: 1,
		GUARD_STATUS: 1, START_STATUS: 0,
		StaticSiteJSON: `{"is_enable_static_site":1,"static_site_path":"/etc/forbidden_static_dir"}`,
	})
	mustCreate(t, dbA, &model.Rules{
		BaseOrm: baseA("r-global"), HostCode: "global-uuid-A", RuleCode: "R123456",
		RuleName: "全局规则", RuleContent: validGRL, RuleStatus: 1,
	})
	mustCreate(t, dbA, &model.Rules{
		BaseOrm: baseA("r-draft"), HostCode: "global-uuid-A", RuleCode: "R999",
		RuleName: "无效草稿", RuleContent: "broken", RuleStatus: 999,
	})
	mustCreate(t, dbA, &model.AntiCCRule{
		BaseOrm: baseA("cc-global"), HostCode: "global-uuid-A", RuleName: "全局CC", IsEnable: 1, Priority: 10,
	})
	mustCreate(t, dbA, &model.IPBlockList{
		BaseOrm: baseA("ipb-disabled"), HostCode: "global-uuid-A", Ip: "198.51.100.10", IsEnable: 0, Remarks: "零值守护",
	})
	mustCreate(t, dbA, &model.Tunnel{
		BaseOrm:          baseA("tun-1"),
		Code:             "tun-code-1",
		Name:             "SSH隧道",
		Port:             "2222",
		Protocol:         "tcp",
		RegionProtection: `{"enabled":true,"mode":"allow","countries":["CN"]}`,
		DDNSProtection:   `{"enabled":true,"bindings":[{"id":"b1","domain":"home.xxxx.com"}]}`,
	})
	mustCreate(t, dbA, &model.SystemConfig{
		BaseOrm: baseA("cfg-1"), ItemClass: "ai", Item: "gpt_token", Value: gptEncA,
	})
	mustCreate(t, dbA, &model.SystemConfig{
		BaseOrm: baseA("cfg-2"), ItemClass: "system", Item: "hide_server_header", Value: "1",
	})
	mustCreate(t, dbA, &model.CDNProvider{
		BaseOrm: baseA("cdn-1"), Provider: "aliyun", AutoFetch: 0, SecretId: cdnKeyEncA, SecretKey: cdnKeyEncA,
	})
	mustCreate(t, dbA, &model.AccessConfig{
		BaseOrm: baseA("ac-1"), HmacSecret: hmacEncA, ServiceTokenHashes: "sha256-hash-1",
	})
	mustCreate(t, dbA, &model.AccessAccount{
		BaseOrm: baseA("aa-1"), AccountName: "alice", Password: "$2a$10$bcryptHashValue", OtpSecret: otpEncA, Status: 1,
	})
	mustCreate(t, dbA, &model.SecurityReportSettings{
		TenantID: "tenant-A", UserCode: "user-A", SettingsCipher: reportEncA, Revision: 3,
	})
	mustCreate(t, dbA, &model.SslConfig{
		BaseOrm: baseA("ssl-1"), Domains: "app.xxxx.com", CertContent: "CERT-PEM", KeyContent: "KEY-PEM",
		ExportCertPath: "/etc/nginx/ssl/app.crt", ExportKeyPath: "/etc/nginx/ssl/app.key",
	})

	// 1. 设备 A 使用 DEK-A 导出全量 .samwafconfig
	useMockDEK(t, encA, decA)
	allKeys := make([]string, 0, len(AllModules()))
	for _, m := range AllModules() {
		allKeys = append(allKeys, m.Key)
	}
	expRes, err := ExportArchive(dbA, ExportRequest{
		Modules:        allKeys,
		IncludeSecrets: true,
		Passphrase:     "Migrate#2026!",
		Note:           "A->B迁移",
		SamWafVersion:  "v1.4.0",
		TenantID:       "tenant-A",
		UserCode:       "user-A",
	})
	if err != nil {
		t.Fatalf("设备 A 导出失败: %v", err)
	}

	// 2. 设备 B 已有自己的全局网站 UUID-B、已有内置 system_config，且使用全新 DEK-B
	mustCreate(t, dbB, &model.Hosts{
		BaseOrm: baseB("gh-b"), Code: "global-uuid-B", Host: "全局网站", GLOBAL_HOST: 1,
	})
	mustCreate(t, dbB, &model.SystemConfig{
		BaseOrm: baseB("cfg-b-only"), ItemClass: "system", Item: "target_only_item", Value: "keep-me",
	})

	// 模拟高版本新增列注入到解包后的载荷中，验证通用行引擎安全忽略未知列
	m, p, err := DecodeArchive(expRes.ArchiveBytes, "Migrate#2026!")
	if err != nil {
		t.Fatalf("设备 B 解包失败: %v", err)
	}
	p.Tables["hosts"][1]["future_v2_column"] = "should_be_ignored"

	// 3. 在设备 B 使用 DEK-B 做只读预检 + 覆盖导入
	useMockDEK(t, encB, decB)
	prevRes, err := PreviewImport(dbB, m, p, ImportOptions{
		Mode:          ImportModeReplace,
		TenantID:      "tenant-B",
		UserCode:      "user-B",
		TargetVersion: "v1.3.26",
	})
	if err != nil {
		t.Fatalf("设备 B 预检失败: %v", err)
	}
	if prevRes.VersionWarning == "" {
		t.Fatal("来源 v1.4.0 > 目标 v1.3.26 应给出版本兼容警告")
	}

	applyRes, err := ApplyImport(dbB, m, p, ImportOptions{
		Mode:          ImportModeReplace,
		TenantID:      "tenant-B",
		UserCode:      "user-B",
		TargetVersion: "v1.3.26",
	})
	if err != nil {
		t.Fatalf("设备 B 导入失败: %v", err)
	}
	if applyRes.TotalInserted == 0 {
		t.Fatalf("期望写入记录数 > 0，实际 %+v", applyRes)
	}

	// === 逐项断言跨机迁移正确性 ===

	// A) 全局网站有且只有一条，保留目标机 global-uuid-B，但配置已更新
	var ghList []model.Hosts
	dbB.Where("tenant_id = ? AND user_code = ? AND global_host = 1", "tenant-B", "user-B").Find(&ghList)
	if len(ghList) != 1 || ghList[0].Code != "global-uuid-B" || ghList[0].DEFENSE_JSON != `{"sqli":1,"xss":1}` {
		t.Fatalf("全局网站重映射/更新异常: %+v", ghList)
	}

	// B) 非法静态目录已被自动降级关闭（is_enable_static_site=0）
	var site model.Hosts
	dbB.Where("tenant_id = ? AND user_code = ? AND code = ?", "tenant-B", "user-B", "site-code-1").First(&site)
	if !strings.Contains(site.StaticSiteJSON, `"is_enable_static_site":0`) {
		t.Fatalf("越权静态目录应被自动禁用静态伺服，实际: %s", site.StaticSiteJSON)
	}

	// C) 全局规则/全局CC/黑名单 host_code 自动重映射到 global-uuid-B，草稿 rule_status=999 未导出
	var rules []model.Rules
	dbB.Where("tenant_id = ? AND user_code = ?", "tenant-B", "user-B").Find(&rules)
	if len(rules) != 1 || rules[0].HostCode != "global-uuid-B" {
		t.Fatalf("规则导入或全局 UUID 重映射异常: %+v", rules)
	}
	var ccs []model.AntiCCRule
	dbB.Where("tenant_id = ? AND user_code = ?", "tenant-B", "user-B").Find(&ccs)
	if len(ccs) != 1 || ccs[0].HostCode != "global-uuid-B" {
		t.Fatalf("CC 规则重映射异常: %+v", ccs)
	}

	// D) IsEnable=0 零值保留不被吞
	var ipb model.IPBlockList
	dbB.Where("tenant_id = ? AND user_code = ? AND id = ?", "tenant-B", "user-B", "ipb-disabled").First(&ipb)
	if ipb.Ip != "198.51.100.10" || ipb.IsEnable != 0 || ipb.HostCode != "global-uuid-B" {
		t.Fatalf("IP 黑名单零值或重映射异常: %+v", ipb)
	}

	// E) Tunnel json:"-" 字段（RegionProtection / DDNSProtection）完整保留
	var tun model.Tunnel
	dbB.Where("tenant_id = ? AND user_code = ? AND code = ?", "tenant-B", "user-B", "tun-code-1").First(&tun)
	if !strings.Contains(tun.RegionProtection, `"CN"`) || !strings.Contains(tun.DDNSProtection, "home.xxxx.com") {
		t.Fatalf("Tunnel json:\"-\" 字段丢失: region=%q ddns=%q", tun.RegionProtection, tun.DDNSProtection)
	}

	// F) 5 处 DEK 加密字段全部已用 DEK-B 重加密（DEK-B 可解、DEK-A 不可解）
	var sc model.SystemConfig
	dbB.Where("tenant_id = ? AND user_code = ? AND item = ?", "tenant-B", "user-B", "gpt_token").First(&sc)
	if plain, err := decB(sc.Value, nil); err != nil || plain != "sk-live-secret-token-A" {
		t.Fatalf("system_configs DEK-B 解密失败: val=%q plain=%q err=%v", sc.Value, plain, err)
	}
	if _, err := decA(sc.Value, nil); err == nil {
		t.Fatal("新机密文不应仍能用旧机 DEK-A 解开")
	}
	// system_configs ReplaceMerge 保留目标机已有专属键
	var targetOnly model.SystemConfig
	if err := dbB.Where("tenant_id = ? AND user_code = ? AND item = ?", "tenant-B", "user-B", "target_only_item").First(&targetOnly).Error; err != nil || targetOnly.Value != "keep-me" {
		t.Fatalf("目标机内置 system_config 键被误删: %+v err=%v", targetOnly, err)
	}

	var cdn model.CDNProvider
	dbB.Where("tenant_id = ? AND user_code = ? AND provider = ?", "tenant-B", "user-B", "aliyun").First(&cdn)
	if plain, err := decB(cdn.SecretKey, nil); err != nil || plain != "cdn-secret-key-A" {
		t.Fatalf("cdn_provider DEK-B 解密失败: plain=%q err=%v", plain, err)
	}

	var aa model.AccessAccount
	dbB.Where("tenant_id = ? AND user_code = ? AND account_name = ?", "tenant-B", "user-B", "alice").First(&aa)
	if aa.Password != "$2a$10$bcryptHashValue" {
		t.Fatalf("AccessAccount Password (json:\"-\") 丢失: %q", aa.Password)
	}
	if plain, err := decB(aa.OtpSecret, nil); err != nil || plain != "TOTP-SECRET-A" {
		t.Fatalf("AccessAccount OtpSecret DEK-B 解密失败: plain=%q err=%v", plain, err)
	}

	var ac model.AccessConfig
	dbB.Where("tenant_id = ? AND user_code = ?", "tenant-B", "user-B").First(&ac)
	if ac.ServiceTokenHashes != "sha256-hash-1" {
		t.Fatalf("AccessConfig ServiceTokenHashes 丢失: %q", ac.ServiceTokenHashes)
	}
	if plain, err := decB(ac.HmacSecret, nil); err != nil || plain != "HMAC-SECRET-A" {
		t.Fatalf("AccessConfig HmacSecret DEK-B 解密失败: plain=%q err=%v", plain, err)
	}

	var rpt model.SecurityReportSettings
	dbB.Where("tenant_id = ? AND user_code = ?", "tenant-B", "user-B").First(&rpt)
	if plain, err := decB(rpt.SettingsCipher, nil); err != nil || plain != `{"enabled":true,"daily":true}` {
		t.Fatalf("SecurityReportSettings DEK-B 解密失败: plain=%q err=%v", plain, err)
	}

	// G) SSL 落盘导出路径已被安全清空
	var ssl model.SslConfig
	dbB.Where("tenant_id = ? AND user_code = ? AND id = ?", "tenant-B", "user-B", "ssl-1").First(&ssl)
	if ssl.KeyContent != "KEY-PEM" || ssl.ExportCertPath != "" || ssl.ExportKeyPath != "" {
		t.Fatalf("SSL 证书私钥未保留或落盘路径未清空: %+v", ssl)
	}
}

// TestMaliciousBackupSanitization 验证恶意篡改包不会绕过 GRL/SSRF/防火墙/本地路径守卫。
func TestMaliciousBackupSanitization(t *testing.T) {
	withFastKDF(t)
	db := openTestCoreSQLite(t, "malicious_target")
	enc, dec := makeMockDEK(t)
	useMockDEK(t, enc, dec)

	prevOutbound := global.GCONFIG_OUTBOUND_ALLOWED_HOSTS
	global.GCONFIG_OUTBOUND_ALLOWED_HOSTS = ""
	defer func() { global.GCONFIG_OUTBOUND_ALLOWED_HOSTS = prevOutbound }()

	m := &Manifest{
		FormatVersion: 1,
		Product:       ProductName,
		SamWafVersion: "v1.3.26",
		Modules: map[string]int{
			"rules":              1,
			"notify_channels":    1,
			"firewall_ip_blocks": 1,
			"batch_tasks":        1,
		},
	}
	p := &Payload{
		Meta: PayloadMeta{GlobalHostCode: "g1"},
		Tables: map[string][]map[string]any{
			"rules": {
				{"id": "bad-r", "host_code": "g1", "rule_name": "坏规则", "rule_content": "not valid grl syntax {{{", "rule_status": 1},
			},
			"notify_channels": {
				{"id": "ssrf-ch", "name": "内网SSRF", "type": "webhook", "webhook_url": "http://127.0.0.1:8080/internal", "status": 1},
			},
			"firewall_ip_block": {
				{"id": "fw-all", "ip": "0.0.0.0/0", "status": "active"},
			},
			"batch_tasks": {
				{"id": "bt-evil", "batch_task_name": "读passwd", "batch_source_type": "local", "batch_source": "/etc/passwd"},
			},
		},
	}

	res, err := ApplyImport(db, m, p, ImportOptions{
		Mode:          ImportModeReplace,
		TenantID:      "t1",
		UserCode:      "u1",
		TargetVersion: "v1.3.26",
	})
	if err != nil {
		t.Fatalf("ApplyImport 返回意外错误: %v", err)
	}
	if res.TotalInserted != 0 || res.TotalSkipped != 4 {
		t.Fatalf("4 条恶意记录应全部被拦截跳过，实际 inserted=%d skipped=%d warnings=%v", res.TotalInserted, res.TotalSkipped, res.Warnings)
	}
}

func TestMergeModeAndOrphanHostProtection(t *testing.T) {
	withFastKDF(t)
	db := openTestCoreSQLite(t, "merge_target")
	enc, dec := makeMockDEK(t)
	useMockDEK(t, enc, dec)

	now := customtype.JsonTime(time.Now())
	mustCreate(t, db, &model.Hosts{
		BaseOrm: baseorm.BaseOrm{Id: "g1", USER_CODE: "u1", Tenant_ID: "t1", CREATE_TIME: now, UPDATE_TIME: now},
		Code:    "target-global", Host: "全局网站", GLOBAL_HOST: 1,
	})
	mustCreate(t, db, &model.IPBlockList{
		BaseOrm:  baseorm.BaseOrm{Id: "ip-keep", USER_CODE: "u1", Tenant_ID: "t1", CREATE_TIME: now, UPDATE_TIME: now},
		HostCode: "target-global", Ip: "198.51.100.1", IsEnable: 1, Remarks: "old-remark",
	})

	m := &Manifest{FormatVersion: 1, Product: ProductName, SamWafVersion: "v1.3.26", Modules: map[string]int{"ip_block_lists": 3}}
	p := &Payload{
		Meta: PayloadMeta{GlobalHostCode: "src-global"},
		Tables: map[string][]map[string]any{
			"ip_block_lists": {
				{"id": "ip-keep", "host_code": "src-global", "ip": "198.51.100.1", "is_enable": 0, "remarks": "new-remark"},
				{"id": "ip-new", "host_code": "src-global", "ip": "198.51.100.2", "is_enable": 1, "remarks": "added"},
				{"id": "ip-orphan", "host_code": "missing-site-code", "ip": "198.51.100.3", "is_enable": 1},
			},
		},
	}

	// 1. 合并 + 跳过冲突
	r1, err := ApplyImport(db, m, p, ImportOptions{
		Mode: ImportModeMerge, ConflictPolicy: ConflictSkip, TenantID: "t1", UserCode: "u1",
	})
	if err != nil {
		t.Fatalf("merge/skip 失败: %v", err)
	}
	if r1.TotalInserted != 1 || r1.TotalSkipped != 2 {
		t.Fatalf("merge/skip 期望 inserted=1 skipped=2，实际 %+v", r1)
	}
	var got model.IPBlockList
	db.Where("id = ?", "ip-keep").First(&got)
	if got.Remarks != "old-remark" {
		t.Fatalf("skip 策略不应覆盖旧记录: %+v", got)
	}

	// 2. 合并 + 覆盖冲突（同时检验 IsEnable 1 -> 0 零值更新）
	r2, err := ApplyImport(db, m, p, ImportOptions{
		Mode: ImportModeMerge, ConflictPolicy: ConflictOverwrite, TenantID: "t1", UserCode: "u1",
	})
	if err != nil {
		t.Fatalf("merge/overwrite 失败: %v", err)
	}
	if r2.TotalUpdated != 2 || r2.TotalSkipped != 1 {
		t.Fatalf("merge/overwrite 期望 updated=2 skipped=1，实际 %+v", r2)
	}
	db.Where("id = ?", "ip-keep").First(&got)
	if got.Remarks != "new-remark" || got.IsEnable != 0 {
		t.Fatalf("overwrite 策略应更新备注与零值 is_enable=0，实际 %+v", got)
	}
}

func mustCreate(t *testing.T, db *gorm.DB, v any) {
	t.Helper()
	if err := db.Create(v).Error; err != nil {
		t.Fatalf("写入种子数据失败: %v", err)
	}
}
