//go:build crossdb

// ip_tags 相关查询的三库回归：验证「不算风险的标签」排除逻辑在 SQLite/MySQL/PostgreSQL 上
// 都能执行且结果正确。由 TestCrossEngine 每引擎调一次。
//
// 重点防的是参数顺序：GetAttackIpListApi 里 IN 列表在 SELECT / HAVING 各出现一次，
// 占位符与参数一旦错位，SQL 不报错但 pass_num/deny_num 会静默算错。
package waf_service

import (
	"SamWaf/common/uuid"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/common/request"
	req "SamWaf/model/request"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
)

func seedIPTagAt(t *testing.T, db *gorm.DB, ip, tag string, cnt int64, at time.Time) {
	t.Helper()
	b := newBase(uuid.GenUUID())
	b.CREATE_TIME = customtype.JsonTime(at)
	b.UPDATE_TIME = customtype.JsonTime(at)
	must(t, db.Create(&model.IPTag{
		BaseOrm: b,
		IP:      ip,
		IPTag:   tag,
		Cnt:     cnt,
	}).Error)
}

func seedIPTag(t *testing.T, db *gorm.DB, ip, tag string, cnt int64) {
	t.Helper()
	must(t, db.Create(&model.IPTag{
		BaseOrm: newBase(uuid.GenUUID()),
		IP:      ip,
		IPTag:   tag,
		Cnt:     cnt,
	}).Error)
}

// seedIPDay 种一条 stats_ip_days 放行/阻止计数（D7 后放行数量的真实来源）
func seedIPDay(t *testing.T, db *gorm.DB, ip, typ string, cnt int) {
	t.Helper()
	must(t, db.Create(&model.StatsIPDay{
		BaseOrm: newBase(uuid.GenUUID()),
		IP:      ip,
		Type:    typ,
		Count:   cnt,
		Day:     20260918,
	}).Error)
}

func findAllTag(list []model.AllIPTag, value string) (model.AllIPTag, bool) {
	for _, item := range list {
		if item.Value == value {
			return item, true
		}
	}
	return model.AllIPTag{}, false
}

func findAttackIP(list []model.AttackIPTag, ip string) (model.AttackIPTag, bool) {
	for _, item := range list {
		if item.IP == ip {
			return item, true
		}
	}
	return model.AttackIPTag{}, false
}

func runIPTagCases(t *testing.T, coredb *gorm.DB, statsdb *gorm.DB) {
	svc := WafLogService{}
	oldExclude := global.GCONFIG_ATTACK_TAG_EXCLUDE
	// 本用例直接往核心库塞数据，读取走 GetIPTagDB()，所以归属必须钉在核心库。
	// 新装默认已经是统计库，不钉住的话读的是另一个库，查出来全是空。
	oldTagDB := global.GDATA_IP_TAG_DB
	global.GDATA_IP_TAG_DB = 0
	defer func() {
		global.GCONFIG_ATTACK_TAG_EXCLUDE = oldExclude
		global.GDATA_IP_TAG_DB = oldTagDB
	}()

	// 干净起步：本用例独占 ip_tags 与 stats_ip_days
	must(t, coredb.Exec("DELETE FROM ip_tags").Error)
	must(t, statsdb.Exec("DELETE FROM stats_ip_days").Error)

	// 1.1.1.1 真攻击；2.2.2.2 只做过 ACME 校验；3.3.3.3 只有历史遗留的静态访问标签。
	// 「正常」标签不再产生（D7）：放行数量改由 stats_ip_days 的按天放行计数提供，
	// 这里种两条验证跨库取数（ip_tags 在 core、stats_ip_days 在 stats，不能 join）。
	seedIPTag(t, coredb, "1.1.1.1", "SQL注入", 3)
	seedIPTag(t, coredb, "2.2.2.2", "ACME证书校验", 7)
	seedIPTag(t, coredb, "3.3.3.3", "静态文件访问成功", 100)
	seedIPTag(t, coredb, "4.4.4.4", "XSS跨站注入", 2)
	seedIPDay(t, statsdb, "1.1.1.1", "放行", 6)
	seedIPDay(t, statsdb, "1.1.1.1", "放行", 4) // 同 IP 多天合计 = 10
	seedIPDay(t, statsdb, "1.1.1.1", "阻止", 3)
	seedIPDay(t, statsdb, "2.2.2.2", "放行", 5)

	global.GCONFIG_ATTACK_TAG_EXCLUDE = "ACME证书校验,静态文件访问成功"

	// —— 规则筛选列表：只剩真攻击标签，且 count 单独返回 ——
	t.Run("tag_list_excludes_benign", func(t *testing.T) {
		list, err := svc.GetAllAttackIPTagListApi(false)
		fatalIf(t, err)
		if len(list) != 2 {
			t.Fatalf("规则标签期望 2 条(SQL注入/XSS跨站注入)，实际 %d 条: %+v", len(list), list)
		}
		for _, bad := range []string{"正常", "ACME证书校验", "静态文件访问成功"} {
			if _, ok := findAllTag(list, bad); ok {
				t.Fatalf("标签 %s 不该出现在规则筛选列表里: %+v", bad, list)
			}
		}
		sqli, ok := findAllTag(list, "SQL注入")
		if !ok {
			t.Fatalf("规则筛选列表里找不到 SQL注入: %+v", list)
		}
		eq64(t, "SQL注入 的 count", sqli.Count, 3)
		if !strings.Contains(sqli.Label, "3") {
			t.Fatalf("label 仍应带计数(兼容老前端)，实际 %q", sqli.Label)
		}
		// 量大的排前面
		if list[0].Value != "SQL注入" {
			t.Fatalf("应按计数倒序，首项期望 SQL注入，实际 %s", list[0].Value)
		}
	})

	// —— IP 聚合列表：被排除的标签算放行，只有这些标签的 IP 整条不出现 ——
	t.Run("ip_list_benign_counts_as_pass", func(t *testing.T) {
		list, total, err := svc.GetAttackIpListApi(req.WafAttackIpTagSearch{PageInfo: request.PageInfo{PageIndex: 1, PageSize: 10}})
		fatalIf(t, err)
		eq64(t, "风险 IP 总数", total, 2)
		if len(list) != 2 {
			t.Fatalf("风险 IP 期望 2 条，实际 %d 条: %+v", len(list), list)
		}
		if _, ok := findAttackIP(list, "2.2.2.2"); ok {
			t.Fatalf("只做过 ACME 校验的 IP 不该出现在风险日志里: %+v", list)
		}
		if _, ok := findAttackIP(list, "3.3.3.3"); ok {
			t.Fatalf("只有静态访问标签的 IP 不该出现在风险日志里: %+v", list)
		}
		one, ok := findAttackIP(list, "1.1.1.1")
		if !ok {
			t.Fatalf("风险 IP 列表里找不到 1.1.1.1: %+v", list)
		}
		eq64(t, "1.1.1.1 放行数量", one.PassNum, 10)
		eq64(t, "1.1.1.1 阻止数量", one.DenyNum, 3)
		if !strings.Contains(one.IpTotalTag, "SQL注入") || strings.Contains(one.IpTotalTag, "正常") {
			t.Fatalf("触发规则集合应只含攻击标签，实际 %q", one.IpTotalTag)
		}
	})

	// —— 清空排除配置：ACME 立刻回到风险口径（证明配置真的生效，不是写死的） ——
	t.Run("empty_exclude_restores_acme", func(t *testing.T) {
		global.GCONFIG_ATTACK_TAG_EXCLUDE = ""
		defer func() { global.GCONFIG_ATTACK_TAG_EXCLUDE = "ACME证书校验,静态文件访问成功" }()

		tagList, err := svc.GetAllAttackIPTagListApi(false)
		fatalIf(t, err)
		if _, ok := findAllTag(tagList, "ACME证书校验"); !ok {
			t.Fatalf("清空排除后 ACME证书校验 应回到规则列表: %+v", tagList)
		}
		if _, ok := findAllTag(tagList, "正常"); ok {
			t.Fatalf("「正常」永远不该出现在规则列表里: %+v", tagList)
		}

		ipList, total, err := svc.GetAttackIpListApi(req.WafAttackIpTagSearch{PageInfo: request.PageInfo{PageIndex: 1, PageSize: 10}})
		fatalIf(t, err)
		eq64(t, "清空排除后的风险 IP 总数", total, 4)
		acmeIP, ok := findAttackIP(ipList, "2.2.2.2")
		if !ok {
			t.Fatalf("清空排除后 2.2.2.2 应出现: %+v", ipList)
		}
		eq64(t, "2.2.2.2 阻止数量", acmeIP.DenyNum, 7)
		eq64(t, "2.2.2.2 放行数量", acmeIP.PassNum, 5)
	})

	// —— withBenign：批量删除弹窗要能看到被排除的标签，否则历史数据没法清 ——
	t.Run("with_benign_lists_excluded_tags", func(t *testing.T) {
		list, err := svc.GetAllAttackIPTagListApi(true)
		fatalIf(t, err)
		for _, want := range []string{"ACME证书校验", "静态文件访问成功", "SQL注入"} {
			if _, ok := findAllTag(list, want); !ok {
				t.Fatalf("withBenign 应包含 %s: %+v", want, list)
			}
		}
		if _, ok := findAllTag(list, "正常"); ok {
			t.Fatalf("「正常」不给删也不该列出来: %+v", list)
		}
	})

	// —— 按规则筛选仍然正常 ——
	t.Run("filter_by_rule", func(t *testing.T) {
		list, total, err := svc.GetAttackIpListApi(req.WafAttackIpTagSearch{Rule: "SQL注入", PageInfo: request.PageInfo{PageIndex: 1, PageSize: 10}})
		fatalIf(t, err)
		eq64(t, "按 SQL注入 筛选的总数", total, 1)
		if len(list) != 1 || list[0].IP != "1.1.1.1" {
			t.Fatalf("按规则筛选结果不对: %+v", list)
		}
		eq64(t, "筛选后 1.1.1.1 的阻止数量", list[0].DenyNum, 3)
	})

	// —— 表头排序（#973）：三库验证 SELECT 聚合别名 ORDER BY 兼容性、tie-breaker 与非法输入回落 ——
	t.Run("sort_orders_and_injection_fallback", func(t *testing.T) {
		must(t, coredb.Exec("DELETE FROM ip_tags").Error)
		base := time.Date(2026, 11, 20, 10, 0, 0, 0, time.Local)
		// 10.1.0.1: deny=50, first=+1m, latest=+2m (另含一条更晚的 benign 标签 +90m 不应干扰排序)
		seedIPTagAt(t, coredb, "10.1.0.1", "SQL注入", 30, base.Add(1*time.Minute))
		seedIPTagAt(t, coredb, "10.1.0.1", "XSS跨站注入", 20, base.Add(2*time.Minute))
		seedIPTagAt(t, coredb, "10.1.0.1", "ACME证书校验", 999, base.Add(90*time.Minute))
		// 10.1.0.2: deny=10, first=+30m, latest=+30m
		seedIPTagAt(t, coredb, "10.1.0.2", "SQL注入", 10, base.Add(30*time.Minute))
		// 10.1.0.3: deny=10, first=+5m, latest=+20m（与 10.1.0.2 同 deny=10 验证 latest_time DESC 破平）
		seedIPTagAt(t, coredb, "10.1.0.3", "SQL注入", 4, base.Add(5*time.Minute))
		seedIPTagAt(t, coredb, "10.1.0.3", "RCE命令注入", 6, base.Add(20*time.Minute))

		page := request.PageInfo{PageIndex: 1, PageSize: 10}
		check := func(name, sortBy, sortDir string, want []string) {
			t.Helper()
			list, total, err := svc.GetAttackIpListApi(req.WafAttackIpTagSearch{
				SortBy: sortBy, SortDescending: sortDir, PageInfo: page,
			})
			fatalIf(t, err)
			eq64(t, name+" 总数", total, int64(len(want)))
			got := make([]string, 0, len(list))
			for _, it := range list {
				got = append(got, it.IP)
			}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("%s 顺序不符: got=%v, want=%v", name, got, want)
			}
		}

		check("deny_num desc", "deny_num", "desc", []string{"10.1.0.1", "10.1.0.2", "10.1.0.3"})
		check("deny_num asc", "deny_num", "asc", []string{"10.1.0.2", "10.1.0.3", "10.1.0.1"})
		check("first_time asc", "first_time", "asc", []string{"10.1.0.1", "10.1.0.3", "10.1.0.2"})
		check("first_time desc", "first_time", "desc", []string{"10.1.0.2", "10.1.0.3", "10.1.0.1"})
		check("latest_time desc", "latest_time", "desc", []string{"10.1.0.2", "10.1.0.3", "10.1.0.1"})
		check("latest_time asc", "latest_time", "asc", []string{"10.1.0.1", "10.1.0.3", "10.1.0.2"})
		check("injection fallback", "deny_num DESC; DROP TABLE ip_tags --", "asc", []string{"10.1.0.2", "10.1.0.3", "10.1.0.1"})
	})

	// —— 首次/最新访问时间语义（#795）：单标签多次触发时 first_time 取 create_time、latest_time 取 update_time ——
	t.Run("first_time_uses_create_time", func(t *testing.T) {
		must(t, coredb.Exec("DELETE FROM ip_tags").Error)
		base := time.Date(2026, 11, 13, 13, 43, 42, 0, time.Local)
		latest := base.Add(20*24*time.Hour + 5*time.Hour)
		b1 := newBase(uuid.GenUUID())
		b1.CREATE_TIME = customtype.JsonTime(base)
		b1.UPDATE_TIME = customtype.JsonTime(latest)
		must(t, coredb.Create(&model.IPTag{
			BaseOrm: b1, IP: "45.138.12.44", IPTag: "威胁情报IP", Cnt: 85,
		}).Error)
		// 更早与更晚的排除标签均不应干扰 first_time / latest_time
		bBenign := newBase(uuid.GenUUID())
		bBenign.CREATE_TIME = customtype.JsonTime(base.Add(-24 * time.Hour))
		bBenign.UPDATE_TIME = customtype.JsonTime(latest.Add(24 * time.Hour))
		must(t, coredb.Create(&model.IPTag{
			BaseOrm: bBenign, IP: "45.138.12.44", IPTag: "ACME证书校验", Cnt: 2,
		}).Error)

		list, total, err := svc.GetAttackIpListApi(req.WafAttackIpTagSearch{
			SrcIp: "45.138.12.44", PageInfo: request.PageInfo{PageIndex: 1, PageSize: 10},
		})
		fatalIf(t, err)
		eq64(t, "单标签总数", total, 1)
		const layout = "2006-01-02 15:04:05"
		if len(list) != 1 || list[0].FirstTime != base.Format(layout) || list[0].LatestTime != latest.Format(layout) {
			t.Fatalf("first_time/latest_time 不符: got=%+v want first=%s latest=%s",
				list, base.Format(layout), latest.Format(layout))
		}
	})

	must(t, coredb.Exec("DELETE FROM ip_tags").Error)
}
