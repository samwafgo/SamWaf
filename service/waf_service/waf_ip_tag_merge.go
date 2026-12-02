package waf_service

import (
	"SamWaf/common/uuid"
	"SamWaf/common/zlog"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/wafdb"
	"SamWaf/wafdb/dialect"
	"sync/atomic"
	"time"

	"gorm.io/gorm"
)

// 合并的节奏。ip_tags 是跟着攻击量长的派生表，实例跑久了几百万甚至上千万行都正常，
// 一次切换就要把它整张搬过去，所以这段循环必须让得出写锁：
// 批太小则往返次数爆炸（千万行按 500 一批就是两万轮、六万次往返），
// 批太大则单个事务变长，SQLite 上会把正在落库的日志顶住。
const (
	ipTagMergeBatch         = 1000
	ipTagMergePause         = 10 * time.Millisecond // 每批之间让一下写锁，日志落库不至于被饿死
	ipTagMergeLogEvery      = 50000                 // 每搬这么多行报一次进度，大表上别让人以为卡死了
	ipTagMergeSlowHint      = 200000                // 超过这个量级先把预期讲清楚
	benignCleanedConfigItem = "ip_tag_benign_cleaned"
)

var (
	// ipTagCleanScanBatch 存量「正常」标签按主键游标单遍扫描的每批行数。
	ipTagCleanScanBatch = 2000
	// ipTagCleanPause 存量「正常」标签清理批间让锁间隔，避免大库启动期打满磁盘 IOPS。
	ipTagCleanPause = 50 * time.Millisecond
)

// MergeIPTagsInto 把另一个库里的 ip_tags 并进 target 指定的库（0=核心库，1=统计库）。
//
// ip_tags 的归属由 database.ip_tag_db 决定，读写都只认当前那一个库。
// 切换归属之前积累的标签会留在原来的库里——数据没丢，但界面按新库查，看起来像"历史没了"。
// 这个任务把它们搬过来：唯一键相同的 cnt 相加、首次时间取早、最近时间取晚。
//
// 按内容驱动而不是按"切换事件"驱动：源库空就直接返回，所以启动时跑一次就能把
// 更早版本切换时留下的历史一并收回来，重复跑也没有副作用。
func MergeIPTagsInto(target int64) {
	if !atomic.CompareAndSwapInt32(&global.GDATA_IP_TAG_MERGING, 0, 1) {
		zlog.Debug("IP标签合并已在进行中，跳过本次")
		return
	}
	defer atomic.StoreInt32(&global.GDATA_IP_TAG_MERGING, 0)

	dst, src := global.GWAF_LOCAL_STATS_DB, global.GWAF_LOCAL_DB
	dstName, srcName := "统计库", "核心库"
	if target != 1 {
		dst, src = global.GWAF_LOCAL_DB, global.GWAF_LOCAL_STATS_DB
		dstName, srcName = "核心库", "统计库"
	}
	if dst == nil || src == nil {
		return
	}
	if !src.Migrator().HasTable(&model.IPTag{}) {
		return
	}

	var pending int64
	if err := src.Model(&model.IPTag{}).Count(&pending).Error; err != nil {
		zlog.Warn("统计待合并IP标签失败", "来源", srcName, "error", err.Error())
		return
	}
	if pending == 0 {
		return
	}

	zlog.Info("开始合并IP标签", "来源", srcName, "目标", dstName, "待合并", pending)
	if pending >= ipTagMergeSlowHint {
		// 讲清楚而不是默默跑：合并期间风险日志页的计数会一直变，用户得知道那是正常的
		zlog.Warn("待合并的IP标签较多，合并会持续一段时间",
			"条数", pending, "来源", srcName, "目标", dstName,
			"说明", "合并期间风险日志页的标签计数会持续变动，完成后自动稳定；进程重启会从断点继续")
	}
	start := time.Now()
	var merged, lastLogged int64
	for {
		var rows []model.IPTag
		if err := src.Model(&model.IPTag{}).Limit(ipTagMergeBatch).Find(&rows).Error; err != nil {
			zlog.Warn("读取待合并IP标签失败", "来源", srcName, "已合并", merged, "error", err.Error())
			return
		}
		if len(rows) == 0 {
			break
		}
		// 先写目标再删来源。两个库之间没有共同事务，只能选一头承担中断风险：
		// 中断在这两步之间，这一批下次会再并一遍（计数偏大），比删掉之后没写进去要好收拾。
		if err := wafdb.UpsertIPTags(dst, rows); err != nil {
			zlog.Warn("写入IP标签失败", "目标", dstName, "已合并", merged, "error", err.Error())
			return
		}
		ids := make([]string, 0, len(rows))
		for i := range rows {
			ids = append(ids, rows[i].Id)
		}
		if err := src.Where("id in ?", ids).Delete(&model.IPTag{}).Error; err != nil {
			zlog.Warn("清理来源IP标签失败", "来源", srcName, "已合并", merged, "error", err.Error())
			return
		}
		merged += int64(len(rows))

		if merged-lastLogged >= ipTagMergeLogEvery {
			lastLogged = merged
			zlog.Info("IP标签合并进行中", "已合并", merged, "共", pending, "耗时", time.Since(start).String())
		}
		time.Sleep(ipTagMergePause)
	}
	zlog.Info("IP标签合并完成", "来源", srcName, "目标", dstName, "条数", merged, "耗时", time.Since(start).String())
}

func isBenignIPTagsCleaned() bool {
	if global.GWAF_LOCAL_DB == nil || !global.GWAF_LOCAL_DB.Migrator().HasTable(&model.SystemConfig{}) {
		return false
	}
	var cfg model.SystemConfig
	err := global.GWAF_LOCAL_DB.Model(&model.SystemConfig{}).
		Where("item = ?", benignCleanedConfigItem).
		First(&cfg).Error
	return err == nil && cfg.Value == "1"
}

func markBenignIPTagsCleaned() {
	if global.GWAF_LOCAL_DB == nil || !global.GWAF_LOCAL_DB.Migrator().HasTable(&model.SystemConfig{}) {
		return
	}
	now := customtype.JsonTime(time.Now())
	var cfg model.SystemConfig
	err := global.GWAF_LOCAL_DB.Model(&model.SystemConfig{}).
		Where("item = ?", benignCleanedConfigItem).
		First(&cfg).Error
	if err == nil {
		_ = global.GWAF_LOCAL_DB.Model(&model.SystemConfig{}).
			Where("id = ? AND tenant_id = ? AND user_code = ?", cfg.Id, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
			Updates(map[string]interface{}{
				"value":       "1",
				"update_time": now,
			}).Error
		return
	}
	_ = global.GWAF_LOCAL_DB.Create(&model.SystemConfig{
		BaseOrm: baseorm.BaseOrm{
			Id:          uuid.GenUUID(),
			USER_CODE:   global.GWAF_USER_CODE,
			Tenant_ID:   global.GWAF_TENANT_ID,
			CREATE_TIME: now,
			UPDATE_TIME: now,
		},
		ItemClass: "database",
		Item:      benignCleanedConfigItem,
		Value:     "1",
		Remarks:   "存量正常IP标签一次性清理完成标记",
		ItemType:  "int",
	}).Error
}

// CleanLegacyBenignIPTags 一次性清掉存量「正常」标签行（核心库与统计库都清）。
//
// 分层后不再为未命中规则的请求生成「正常」标签（D7）——放行数量改由 stats_ip_days 承担。
// 按主键 id 游标单遍顺序扫描（O(N) 且 SQLite/MySQL/PG 通用），仅对命中批执行按主键删，
// 批间让锁避免大库启动期打满磁盘 IOPS；完成后写入持久化标记，后续重启直接跳过。
func CleanLegacyBenignIPTags() {
	if isBenignIPTagsCleaned() {
		return
	}

	type idTagRow struct {
		Id    string `gorm:"column:id"`
		IPTag string `gorm:"column:ip_tag"`
	}

	var dbs []*gorm.DB
	if global.GWAF_LOCAL_DB != nil {
		dbs = append(dbs, global.GWAF_LOCAL_DB)
	}
	if global.GWAF_LOCAL_STATS_DB != nil && global.GWAF_LOCAL_STATS_DB != global.GWAF_LOCAL_DB {
		dbs = append(dbs, global.GWAF_LOCAL_STATS_DB)
	}
	if len(dbs) == 0 {
		return
	}

	hadErr := false
	tbl := dialect.Q("ip_tags")
	for _, db := range dbs {
		if !db.Migrator().HasTable(&model.IPTag{}) {
			continue
		}
		// 轻量探针：命中首行即停，避免无 ip_tag 索引时全表 COUNT(*)
		var probe string
		probeRes := db.Raw("SELECT id FROM "+tbl+" WHERE ip_tag = ? LIMIT 1", "正常").Scan(&probe)
		if probeRes.Error != nil {
			hadErr = true
			zlog.Warn("探测存量「正常」IP标签失败", "error", probeRes.Error.Error())
			continue
		}
		if probeRes.RowsAffected == 0 {
			continue
		}

		zlog.Info("开始按主键游标清理存量「正常」IP标签")
		start := time.Now()
		var scanned, deleted, lastLogged int64
		lastID := ""
		batchSize := ipTagCleanScanBatch
		if batchSize <= 0 {
			batchSize = 2000
		}

		for {
			var rows []idTagRow
			var qErr error
			if lastID == "" {
				qErr = db.Raw("SELECT id, ip_tag FROM "+tbl+" ORDER BY id ASC LIMIT ?", batchSize).Scan(&rows).Error
			} else {
				qErr = db.Raw("SELECT id, ip_tag FROM "+tbl+" WHERE id > ? ORDER BY id ASC LIMIT ?", lastID, batchSize).Scan(&rows).Error
			}
			if qErr != nil {
				hadErr = true
				zlog.Warn("扫描存量「正常」IP标签失败", "已扫", scanned, "已删", deleted, "error", qErr.Error())
				break
			}
			if len(rows) == 0 {
				break
			}
			scanned += int64(len(rows))
			lastID = rows[len(rows)-1].Id

			benignIDs := make([]string, 0)
			for i := range rows {
				if rows[i].IPTag == "正常" {
					benignIDs = append(benignIDs, rows[i].Id)
				}
			}
			if len(benignIDs) > 0 {
				res := db.Table("ip_tags").Where("id IN ?", benignIDs).Delete(&model.IPTag{})
				if res.Error != nil {
					hadErr = true
					zlog.Warn("清理「正常」IP标签失败", "已扫", scanned, "已删", deleted, "error", res.Error.Error())
					break
				}
				deleted += res.RowsAffected
			}
			if deleted-lastLogged >= ipTagMergeLogEvery {
				lastLogged = deleted
				zlog.Info("清理「正常」IP标签进行中", "已扫", scanned, "已删", deleted, "耗时", time.Since(start).String())
			}
			if len(rows) < batchSize {
				break
			}
			if ipTagCleanPause > 0 {
				time.Sleep(ipTagCleanPause)
			}
		}
		zlog.Info("清理「正常」IP标签完成", "已扫", scanned, "已删", deleted, "耗时", time.Since(start).String())
	}

	if !hadErr {
		markBenignIPTagsCleaned()
	}
}
