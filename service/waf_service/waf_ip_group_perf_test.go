package waf_service

import (
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/request"
	response2 "SamWaf/model/response"
	"SamWaf/wafenginecore/ipset"

	"gorm.io/gorm"
)

// TestIPGroup_FastPathsZeroScan 验证新建空组、改组名、清空组直接维护快照而不依赖全表扫描。
func TestIPGroup_FastPathsZeroScan(t *testing.T) {
	setupIPGroupTestDB(t)
	g := mustAddGroup(t, "初始名")
	WafIPGroupServiceApp.RegisterEmptyGroupMatcher(g.GroupCode, g.GroupName)

	if ipset.GetGroupMatcher(g.GroupCode) == nil || ipset.GetGroupMatcher(g.GroupCode).Len() != 0 {
		t.Fatal("新建空组应立即登记空快照")
	}
	if err := WafIPGroupItemServiceApp.AddApi(request.WafIPGroupItemAddReq{GroupCode: g.GroupCode, Ip: "198.51.100.1"}); err != nil {
		t.Fatalf("新增失败: %v", err)
	}
	WafIPGroupServiceApp.AppendGroupMatcherItems(g.GroupCode, "198.51.100.1")
	if !ipset.LookupGroupMatcher("初始名").ContainsStr("198.51.100.1") {
		t.Fatal("单条追加应微秒级立即生效")
	}

	// 改名快路径
	if _, err := WafIPGroupServiceApp.ModifyApi(request.WafIPGroupEditReq{Id: g.Id, GroupName: "变更后组名"}); err != nil {
		t.Fatalf("改名失败: %v", err)
	}
	WafIPGroupServiceApp.RenameGroupMatcher(g.GroupCode, "变更后组名")
	if ipset.LookupGroupMatcher("初始名") != nil {
		t.Error("旧名称索引应已清除")
	}
	if !ipset.LookupGroupMatcher("变更后组名").ContainsStr("198.51.100.1") {
		t.Error("新名称索引应保留全部已有条目")
	}

	// 清空快路径
	if err := WafIPGroupItemServiceApp.DelAllApi(request.WafIPGroupItemDelAllReq{GroupCode: g.GroupCode}); err != nil {
		t.Fatalf("清空失败: %v", err)
	}
	WafIPGroupServiceApp.ClearGroupMatcher(g.GroupCode)
	if ipset.GetGroupMatcher(g.GroupCode).Len() != 0 {
		t.Errorf("清空后快照应为空，实际 Len=%d", ipset.GetGroupMatcher(g.GroupCode).Len())
	}
}

// TestIPGroup_CoalescerMergesBurstWrites 验证高频连续写入在防抖窗口内被合并为单次重建，
// 且 Cancel 能阻止飞行中的旧重建覆盖最新清空状态。
func TestIPGroup_CoalescerMergesBurstWrites(t *testing.T) {
	var runs atomic.Int32
	c := newGroupRebuildCoalescer(60*time.Millisecond, 300*time.Millisecond, func(groupCode string, isStale func() bool) {
		runs.Add(1)
	})

	for i := 0; i < 20; i++ {
		c.Schedule("burst-group")
		time.Sleep(5 * time.Millisecond)
	}
	c.Flush("burst-group")

	got := runs.Load()
	if got > 2 {
		t.Fatalf("20 次高频写入应被合并为 1~2 次重建，实际触发 %d 次", got)
	}
	if got < 1 {
		t.Fatalf("至少应触发 1 次重建，实际 0 次")
	}

	// 验证 Cancel 推进代际，使飞行中的旧重建判为 stale
	started := make(chan struct{})
	release := make(chan struct{})
	var published atomic.Bool
	c2 := newGroupRebuildCoalescer(10*time.Millisecond, 100*time.Millisecond, func(groupCode string, isStale func() bool) {
		close(started)
		<-release
		if !isStale() {
			published.Store(true)
		}
	})
	c2.ScheduleNow("cancel-group")
	<-started
	c2.Cancel("cancel-group")
	close(release)
	c2.Flush("cancel-group")

	if published.Load() {
		t.Fatal("飞行中重建在收到 Cancel 后必须放弃发布，不得覆盖最新状态")
	}
}

// TestIPGroup_BatchAddChunkDedup 验证 BatchAddApi 分块 IN 查重与 InsertedIPs 返回正确。
func TestIPGroup_BatchAddChunkDedup(t *testing.T) {
	setupIPGroupTestDB(t)
	g := mustAddGroup(t, "批量分块组")
	if err := WafIPGroupItemServiceApp.AddApi(request.WafIPGroupItemAddReq{GroupCode: g.GroupCode, Ip: "10.0.0.1"}); err != nil {
		t.Fatalf("预置条目失败: %v", err)
	}

	content := strings.Join([]string{
		"# 注释行",
		"10.0.0.1",     // 库内已存在 → skipped
		"10.0.0.2",     // 新增
		"10.0.0.2",     // 批内重复 → skipped
		"not-an-ip",    // 非法 → fail
		"10.0.0.3/32",  // 新增
		"10.0.1.0/24",  // 新增
		"2001:db8::10", // 新增
	}, "\n")
	res, err := WafIPGroupItemServiceApp.BatchAddApi(request.WafIPGroupItemBatchAddReq{
		GroupCode: g.GroupCode,
		Content:   content,
	})
	if err != nil {
		t.Fatalf("BatchAddApi 失败: %v", err)
	}
	if res.Success != 4 || res.Skipped != 2 || res.Fail != 1 || len(res.InsertedIPs) != 4 {
		t.Fatalf("BatchAddApi 结果不符预期: %+v", res)
	}
}

// TestIPGroup_LookupPrunedBySnapshot 验证 IP 策略命中查询在有内存快照时对未命中大组零扫描、
// 对命中组支持精确与 CIDR 匹配。
func TestIPGroup_LookupPrunedBySnapshot(t *testing.T) {
	db := setupIPGroupTestDB(t)
	g1 := mustAddGroup(t, "无关大组")
	g2 := mustAddGroup(t, "命中组")

	if err := WafIPGroupItemServiceApp.AddApi(request.WafIPGroupItemAddReq{GroupCode: g1.GroupCode, Ip: "172.16.0.1"}); err != nil {
		t.Fatal(err)
	}
	if err := WafIPGroupItemServiceApp.AddApi(request.WafIPGroupItemAddReq{GroupCode: g2.GroupCode, Ip: "203.0.113.0/24"}); err != nil {
		t.Fatal(err)
	}
	WafIPGroupServiceApp.RebuildAllGroupMatchers()

	var itemQueries atomic.Int32
	_ = db.Callback().Query().After("gorm:query").Register("test_count_ip_group_item_queries", func(tx *gorm.DB) {
		if tx.Statement != nil && tx.Statement.Table == "ip_group_item" {
			itemQueries.Add(1)
		}
	})

	// 查一个都不命中的 IP：两组都应被内存快照剪枝，0 次查 ip_group_item 表
	respMiss := &response2.IPLookupResp{}
	WafIPLookupServiceApp.matchIPGroup("198.18.0.1", respMiss)
	if len(respMiss.Hits) != 0 {
		t.Fatalf("不应命中任何组，实际 %+v", respMiss.Hits)
	}
	if got := itemQueries.Load(); got != 0 {
		t.Fatalf("内存快照剪枝后未命中 IP 应 0 次查询 ip_group_item，实际 %d 次", got)
	}

	// 查命中 CIDR 的 IP：应准确返回 g2
	respHit := &response2.IPLookupResp{}
	WafIPLookupServiceApp.matchIPGroup("203.0.113.42", respHit)
	if len(respHit.Hits) != 1 || respHit.Hits[0].Scope != "命中组" || respHit.Hits[0].Matched != "203.0.113.0/24" {
		t.Fatalf("CIDR 命中结果不符预期: %+v", respHit.Hits)
	}
}

// ---------- 同量级（107,905 条）IP 组前后性能对比 ----------

// legacyBuildMatcher 复刻优化前的 buildMatcher 实现：SELECT * 全结构体拉取 + 中间 []string 切片。
func legacyBuildMatcher(groupCode string) *ipset.MatchSet {
	var items []model.IPGroupItem
	global.GWAF_LOCAL_DB.Where("group_code = ?", groupCode).Find(&items)
	ips := make([]string, 0, len(items))
	for i := range items {
		ips = append(ips, items[i].Ip)
	}
	return ipset.BuildMatchSet(ips)
}

// seedLargeIPGroup 灌入与用户现场同量级（107,905 条）的 IP 组，并建全生产联合索引。
func seedLargeIPGroup(t *testing.T, count int) (model.IPGroup, *gorm.DB) {
	t.Helper()
	db := setupIPGroupTestDB(t)
	_ = db.Exec("CREATE INDEX IF NOT EXISTS idx_ip_group_item_group ON ip_group_item (group_code)").Error
	_ = db.Exec("CREATE UNIQUE INDEX IF NOT EXISTS uni_ip_group_item ON ip_group_item (user_code, tenant_id, group_code, ip)").Error

	g := mustAddGroup(t, "十万级黑名单")
	now := customtype.JsonTime(time.Now())

	const batchSize = 2000
	rows := make([]model.IPGroupItem, 0, batchSize)
	for i := 0; i < count; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		rows = append(rows, model.IPGroupItem{
			BaseOrm: baseorm.BaseOrm{
				Id:          fmt.Sprintf("seed-%06d", i),
				USER_CODE:   global.GWAF_USER_CODE,
				Tenant_ID:   global.GWAF_TENANT_ID,
				CREATE_TIME: now,
				UPDATE_TIME: now,
			},
			GroupCode: g.GroupCode,
			Ip:        ip,
			Remarks:   "20261226开放平台同步写入",
		})
		if len(rows) == batchSize {
			if err := db.Create(&rows).Error; err != nil {
				t.Fatalf("批量灌入测试数据失败: %v", err)
			}
			rows = rows[:0]
		}
	}
	if len(rows) > 0 {
		if err := db.Create(&rows).Error; err != nil {
			t.Fatalf("批量灌入测试数据失败: %v", err)
		}
	}
	return g, db
}

func measureMemDelta(fn func()) (time.Duration, uint64, uint64) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	fn()
	dur := time.Since(start)
	runtime.ReadMemStats(&after)
	return dur, after.TotalAlloc - before.TotalAlloc, after.Mallocs - before.Mallocs
}

// TestIPGroup_100k_BeforeAfterComparison 与用户现场同量级（107,905 条）IP 组的前后性能对比。
func TestIPGroup_100k_BeforeAfterComparison(t *testing.T) {
	if testing.Short() {
		t.Skip("short 模式下跳过十万级性能对比测试")
	}
	const itemCount = 107905
	g, _ := seedLargeIPGroup(t, itemCount)

	// 1) 单次全量 buildMatcher 对比（SELECT * 反射 vs 覆盖索引流式单列）
	beforeDur, beforeBytes, beforeAllocs := measureMemDelta(func() {
		m := legacyBuildMatcher(g.GroupCode)
		if m.Len() != itemCount {
			t.Fatalf("旧实现条目数不符: %d", m.Len())
		}
	})
	afterDur, afterBytes, afterAllocs := measureMemDelta(func() {
		m, _, err := WafIPGroupServiceApp.buildMatcher(g.GroupCode)
		if err != nil {
			t.Fatalf("新实现失败: %v", err)
		}
		if m.Len() != itemCount {
			t.Fatalf("新实现条目数不符: %d", m.Len())
		}
	})

	// 2) 模拟用户现场：1 分钟内连续 20 次 /add 单条追加
	// 2a) 优化前：每次 Add 同步全量 SELECT * 重建
	WafIPGroupServiceApp.RebuildGroupMatcher(g.GroupCode)
	before20Dur, before20Bytes, _ := measureMemDelta(func() {
		for i := 0; i < 20; i++ {
			ip := fmt.Sprintf("198.51.100.%d", i+1)
			if err := WafIPGroupItemServiceApp.AddApi(request.WafIPGroupItemAddReq{GroupCode: g.GroupCode, Ip: ip}); err != nil {
				t.Fatalf("AddApi(before) 失败: %v", err)
			}
			m := legacyBuildMatcher(g.GroupCode)
			ipset.UpsertGroupMatcher(g.GroupCode, g.GroupName, m)
		}
	})

	// 2b) 优化后：每次 Add 增量立即生效 + 20 次合并为 1 次后台覆盖索引流式重建
	WafIPGroupServiceApp.RebuildGroupMatcher(g.GroupCode)
	var afterAPIDur time.Duration
	after20Dur, after20Bytes, _ := measureMemDelta(func() {
		apiStart := time.Now()
		for i := 0; i < 20; i++ {
			ip := fmt.Sprintf("203.0.113.%d", i+1)
			if err := WafIPGroupItemServiceApp.AddApi(request.WafIPGroupItemAddReq{GroupCode: g.GroupCode, Ip: ip}); err != nil {
				t.Fatalf("AddApi(after) 失败: %v", err)
			}
			WafIPGroupServiceApp.AppendGroupMatcherItems(g.GroupCode, ip)
			if !ipset.GetGroupMatcher(g.GroupCode).ContainsStr(ip) {
				t.Fatalf("增量追加 %s 未立即生效", ip)
			}
		}
		afterAPIDur = time.Since(apiStart)
		// 刷完本次合并后的 1 次后台重建
		WafIPGroupServiceApp.FlushGroupRebuild(g.GroupCode)
	})

	// 合并后主集合应包含全部 107905 + 40 条且 overlay 归零
	finalMatcher := ipset.GetGroupMatcher(g.GroupCode)
	if finalMatcher.OverlayLen() != 0 {
		t.Fatalf("合并完成后 OverlayLen 应归零，实际 %d", finalMatcher.OverlayLen())
	}
	if finalMatcher.Len() != itemCount+40 {
		t.Fatalf("最终条目数应为 %d，实际 %d", itemCount+40, finalMatcher.Len())
	}

	// 3) 改组名对比（旧：全表重建 vs 新：零扫描指针重挂）
	renameBeforeDur, renameBeforeBytes, _ := measureMemDelta(func() {
		m := legacyBuildMatcher(g.GroupCode)
		ipset.UpsertGroupMatcher(g.GroupCode, "旧改名", m)
	})
	renameAfterDur, renameAfterBytes, _ := measureMemDelta(func() {
		WafIPGroupServiceApp.RenameGroupMatcher(g.GroupCode, "新改名")
	})

	t.Logf("\n================ 同量级（%d 条）IP 组性能前后对比 ================", itemCount)
	t.Logf("[1] 单次全量 buildMatcher:")
	t.Logf("    优化前 (SELECT * + GORM反射): 耗时=%v, 堆分配=%.2f MB, 分配次数=%d", beforeDur, float64(beforeBytes)/1024/1024, beforeAllocs)
	t.Logf("    优化后 (SELECT ip 流式构建) : 耗时=%v, 堆分配=%.2f MB, 分配次数=%d", afterDur, float64(afterBytes)/1024/1024, afterAllocs)
	t.Logf("    提升倍数: 耗时 %.1fx, 堆分配下降 %.1f%%", float64(beforeDur)/float64(maxDur(afterDur)), (1-float64(afterBytes)/float64(beforeBytes))*100)
	t.Logf("[2] 连续 20 次单条 /add（模拟用户每分钟 20 次开放平台写入）:")
	t.Logf("    优化前 (20次同步全表重建): 总耗时=%v (均值 %v/次), 总堆分配=%.2f MB, DB全表扫描=20次", before20Dur, before20Dur/20, float64(before20Bytes)/1024/1024)
	t.Logf("    优化后 (20次增量+1次合并): API总耗时=%v (均值 %v/次), 含合并总耗时=%v, 总堆分配=%.2f MB, DB单列扫描=1次", afterAPIDur, afterAPIDur/20, after20Dur, float64(after20Bytes)/1024/1024)
	t.Logf("    提升倍数: API响应 %.1fx, 总堆分配下降 %.1f%%, DB扫描次数 20 → 1 (下降 95%%)", float64(before20Dur)/float64(maxDur(afterAPIDur)), (1-float64(after20Bytes)/float64(before20Bytes))*100)
	t.Logf("[3] 修改组名:")
	t.Logf("    优化前 (全表重建): 耗时=%v, 堆分配=%.2f MB", renameBeforeDur, float64(renameBeforeBytes)/1024/1024)
	t.Logf("    优化后 (零扫描)  : 耗时=%v, 堆分配=%.4f MB", renameAfterDur, float64(renameAfterBytes)/1024/1024)
	t.Logf("=====================================================================")
}

// TestIPGroup_AppendCompactNoStaleLoop 验证纯追加不走短防抖全扫，且不会把飞行中的全量重建打成 stale。
func TestIPGroup_AppendCompactNoStaleLoop(t *testing.T) {
	var runs atomic.Int32
	c := newGroupRebuildCoalescer(30*time.Millisecond, 80*time.Millisecond, func(groupCode string, isStale func() bool) {
		runs.Add(1)
	})
	c.compactDelay = 5 * time.Second

	for i := 0; i < 10; i++ {
		c.ScheduleAppendCompact("g_compact")
		time.Sleep(15 * time.Millisecond)
	}
	// 已超过 maxWait(80ms)，但未达 compactDelay(5s)，不应触发全量查库重建
	if got := runs.Load(); got != 0 {
		t.Fatalf("纯追加未达兜底周期不应触发全量重建，实际触发 %d 次", got)
	}
	c.Cancel("g_compact")

	// 飞行中重建收到纯追加时不应被标为 stale，也不会立刻触发第二轮重扫
	started := make(chan struct{})
	release := make(chan struct{})
	var staleDuringAppend atomic.Bool
	var runCount atomic.Int32
	c2 := newGroupRebuildCoalescer(10*time.Millisecond, 50*time.Millisecond, func(groupCode string, isStale func() bool) {
		n := runCount.Add(1)
		if n == 1 {
			close(started)
			<-release
			staleDuringAppend.Store(isStale())
		}
	})
	c2.compactDelay = 5 * time.Second
	c2.ScheduleNow("g_flight")
	<-started
	c2.ScheduleAppendCompact("g_flight")
	close(release)
	time.Sleep(80 * time.Millisecond)

	if staleDuringAppend.Load() {
		t.Fatal("飞行中收到纯追加不应将当前重建标为 stale")
	}
	if got := runCount.Load(); got != 1 {
		t.Fatalf("飞行中纯追加不应立刻触发第二轮全扫，实际运行 %d 次", got)
	}
	c2.Cancel("g_flight")
}

// TestIPGroup_PreservesInFlightOverlayOnPublish 验证全量重建期间并发追加的 IP 在发布新快照时无损保留。
func TestIPGroup_PreservesInFlightOverlayOnPublish(t *testing.T) {
	ipset.SetGroupSnapshot(nil)
	t.Cleanup(func() { ipset.SetGroupSnapshot(nil) })

	base := ipset.BuildMatchSet([]string{"10.0.0.1"})
	ipset.UpsertGroupMatcher("g_preserve", "保留组", base)
	ipset.AppendToGroupMatcher("g_preserve", "10.0.0.2")

	// 模拟重建前打点
	preLen := ipset.GetGroupOverlayRawLen("g_preserve")
	// 模拟重建扫描期间又有两条并发追加
	ipset.AppendToGroupMatcher("g_preserve", "10.0.0.3")
	ipset.AppendToGroupMatcher("g_preserve", "10.0.0.4")

	// 模拟 DB 扫描结果（仅含扫描起点前的 10.0.0.1 / 10.0.0.2）
	rebuilt := ipset.BuildMatchSet([]string{"10.0.0.1", "10.0.0.2"})
	ipset.UpsertGroupMatcherPreservingOverlay("g_preserve", "保留组", rebuilt, preLen)

	got := ipset.GetGroupMatcher("g_preserve")
	for _, ip := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"} {
		if !got.ContainsStr(ip) {
			t.Fatalf("发布新快照后丢失 IP %s", ip)
		}
	}
	if got.OverlayLen() != 2 {
		t.Fatalf("新快照应仅保留飞行期新增的 2 条 overlay，实际 %d", got.OverlayLen())
	}
}

func maxDur(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Nanosecond
	}
	return d
}
