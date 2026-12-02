package waftask

import (
	"SamWaf/common/uuid"
	"SamWaf/common/zlog"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/wafdb"
	"sync/atomic"
	"time"

	"gorm.io/gorm"
)

// ipTagWarnInterval 同类写入失败的告警间隔：这条路径每个批次都会走，不限流会刷屏。
const ipTagWarnInterval = 10 * time.Minute

// siteHourCleanInterval 过期小时统计清理节流间隔：无需每 100ms 日志批次都扫删一次。
const siteHourCleanInterval = 10 * time.Minute

var (
	lastIPTagWarn     atomic.Int64
	lastSiteHourClean atomic.Int64
)

func warnIPTagUpsert(err error, n int) {
	now := time.Now().UnixNano()
	last := lastIPTagWarn.Load()
	if now-last < int64(ipTagWarnInterval) || !lastIPTagWarn.CompareAndSwap(last, now) {
		return
	}
	zlog.Warn("IP标签写入失败", "错误", err.Error(), "条数", n)
}

// 从日志流批量聚合统计并写入统计库（不依赖日志入库）。
// 会按以下维度做增量统计：
// 1) 主机日聚合 (host_code, action, day)
// 2) IP日聚合 (host_code, ip, action, day)
// 3) 城市日聚合 (host_code, country, province, city, action, day)
// 4) IP标签计数 (ip, rule)
func CollectStatsFromLogs(logs []*innerbean.WebLog) {
	if len(logs) == 0 {
		return
	}

	// 添加输入日志数量的调试信息
	zlog.Debug("统计收集器开始处理", "日志数量", len(logs))

	// 安全检查：需要相关DB已初始化
	if global.GWAF_LOCAL_STATS_DB == nil || global.GWAF_LOCAL_DB == nil {
		zlog.Debug("统计收集器", "数据库未初始化，跳过处理")
		return
	}

	type hostKey struct {
		TenantId string
		UserCode string
		HostCode string
		Action   string
		Day      int
		Host     string
	}
	type ipKey struct {
		TenantId string
		UserCode string
		HostCode string
		Action   string
		Day      int
		Host     string
		IP       string
	}
	type cityKey struct {
		TenantId string
		UserCode string
		HostCode string
		Action   string
		Day      int
		Host     string
		Country  string
		Province string
		City     string
	}
	type ipTagKey struct {
		IP   string
		Rule string
	}
	// 站点天级聚合 key
	type siteDayKey struct {
		TenantId string
		UserCode string
		HostCode string
		Day      int
		Host     string
	}
	// 站点小时级聚合 key
	type siteHourKey struct {
		TenantId string
		UserCode string
		HostCode string
		HourTime int64 // 整点unix时间戳
		Host     string
	}
	// 站点聚合值
	// 注意：这里**不再统计流量字节**。日志里静态资源/大文件/chunked/流式响应根本没有记录，
	// 靠日志累加出来的流量必然偏小（issue #930）。流量改由引擎侧字节计量 + FlushTrafficStats 落库，
	// 两边写同一张表的不同列，别再把 traffic_* 加回来，否则会双计。
	type siteAggVal struct {
		TotalCount     int64
		AttackCount    int64
		NormalCount    int64
		TotalTimeSpent int64
	}

	hostAgg := make(map[hostKey]int)
	ipAgg := make(map[ipKey]int)
	cityAgg := make(map[cityKey]int)
	ipTagAgg := make(map[ipTagKey]int64)
	siteDayAgg := make(map[siteDayKey]*siteAggVal)
	siteHourAgg := make(map[siteHourKey]*siteAggVal)

	for _, lg := range logs {
		// 主机聚合
		hk := hostKey{
			TenantId: lg.TenantId,
			UserCode: lg.USER_CODE,
			HostCode: lg.HOST_CODE,
			Action:   lg.ACTION,
			Day:      lg.Day,
			Host:     lg.HOST,
		}
		hostAgg[hk]++

		// IP聚合
		ik := ipKey{
			TenantId: lg.TenantId,
			UserCode: lg.USER_CODE,
			HostCode: lg.HOST_CODE,
			Action:   lg.ACTION,
			Day:      lg.Day,
			Host:     lg.HOST,
			IP:       lg.SRC_IP,
		}
		ipAgg[ik]++

		// 城市聚合
		ck := cityKey{
			TenantId: lg.TenantId,
			UserCode: lg.USER_CODE,
			HostCode: lg.HOST_CODE,
			Action:   lg.ACTION,
			Day:      lg.Day,
			Host:     lg.HOST,
			Country:  lg.COUNTRY,
			Province: lg.PROVINCE,
			City:     lg.CITY,
		}
		cityAgg[ck]++

		// IPTag 聚合：只记风险标签（RULE 非空，含「自定义规则放行/验证通过/ACME证书校验」这类）。
		// 未命中规则的请求不再生成「正常」标签——放行数量由 stats_ip_days 承担（同一份数据的
		// 重复记录，也是 ip_tags 行数与写入量的大头，D7）；存量「正常」行由启动任务清掉。
		if lg.RULE != "" {
			ipTagAgg[ipTagKey{IP: lg.SRC_IP, Rule: lg.RULE}]++
		}

		// 站点天级聚合
		sdk := siteDayKey{
			TenantId: lg.TenantId,
			UserCode: lg.USER_CODE,
			HostCode: lg.HOST_CODE,
			Day:      lg.Day,
			Host:     lg.HOST,
		}
		if siteDayAgg[sdk] == nil {
			siteDayAgg[sdk] = &siteAggVal{}
		}
		sdv := siteDayAgg[sdk]
		sdv.TotalCount++
		if lg.ACTION == "阻止" {
			sdv.AttackCount++
		} else {
			sdv.NormalCount++
		}
		sdv.TotalTimeSpent += lg.TimeSpent

		// 站点小时级聚合（将时间戳截断到整点，注意UNIX_ADD_TIME是毫秒）
		hourTs := (lg.UNIX_ADD_TIME / 1000 / 3600) * 3600
		shk := siteHourKey{
			TenantId: lg.TenantId,
			UserCode: lg.USER_CODE,
			HostCode: lg.HOST_CODE,
			HourTime: hourTs,
			Host:     lg.HOST,
		}
		if siteHourAgg[shk] == nil {
			siteHourAgg[shk] = &siteAggVal{}
		}
		shv := siteHourAgg[shk]
		shv.TotalCount++
		if lg.ACTION == "阻止" {
			shv.AttackCount++
		} else {
			shv.NormalCount++
		}
		shv.TotalTimeSpent += lg.TimeSpent
	}

	// 添加聚合结果的调试信息
	zlog.Debug("聚合计算完成",
		"主机聚合数量", len(hostAgg),
		"IP聚合数量", len(ipAgg),
		"城市聚合数量", len(cityAgg),
		"IP标签聚合数量", len(ipTagAgg))

	now := customtype.JsonTime(time.Now())

	// 将同一批次对统计库 5 张汇总表的写入合并进单个事务，避免逐条 autocommit 引发大量 WAL 刷盘与随机写。
	hostUpdateCount, hostInsertCount := 0, 0
	ipUpdateCount, ipInsertCount := 0, 0
	cityUpdateCount, cityInsertCount := 0, 0
	siteDayUpdateCount, siteDayInsertCount := 0, 0
	siteHourUpdateCount, siteHourInsertCount := 0, 0

	statsTxErr := global.GWAF_LOCAL_STATS_DB.Transaction(func(statsDB *gorm.DB) error {
		// 1) 主机日聚合 增量
		for k, delta := range hostAgg {
			tx := statsDB.Model(&model.StatsDay{}).
				Where("tenant_id = ? and user_code = ? and host_code = ? and type = ? and day = ?",
					k.TenantId, k.UserCode, k.HostCode, k.Action, k.Day).
				Updates(map[string]interface{}{
					"Count":       gorm.Expr("Count + ?", delta),
					"UPDATE_TIME": now,
				})
			if tx.Error != nil {
				zlog.Debug("主机聚合更新失败", "错误", tx.Error.Error(), "主机", k.HostCode, "动作", k.Action)
				continue
			}
			if tx.RowsAffected == 0 {
				err := statsDB.Create(&model.StatsDay{
					BaseOrm: baseorm.BaseOrm{
						Id:          uuid.GenUUID(),
						USER_CODE:   k.UserCode,
						Tenant_ID:   k.TenantId,
						CREATE_TIME: now,
						UPDATE_TIME: now,
					},
					HostCode: k.HostCode,
					Day:      k.Day,
					Host:     k.Host,
					Type:     k.Action,
					Count:    delta,
				}).Error
				if err != nil {
					zlog.Debug("主机聚合插入失败", "错误", err.Error(), "主机", k.HostCode, "动作", k.Action)
				} else {
					hostInsertCount++
				}
			} else {
				hostUpdateCount++
			}
		}

		// 2) IP日聚合 增量
		for k, delta := range ipAgg {
			tx := statsDB.Model(&model.StatsIPDay{}).
				Where("tenant_id = ? and user_code = ? and host_code = ? and ip = ? and type = ? and day = ?",
					k.TenantId, k.UserCode, k.HostCode, k.IP, k.Action, k.Day).
				Updates(map[string]interface{}{
					"Count":       gorm.Expr("Count + ?", delta),
					"UPDATE_TIME": now,
				})
			if tx.Error != nil {
				zlog.Debug("IP聚合更新失败", "错误", tx.Error.Error(), "IP", k.IP, "动作", k.Action)
				continue
			}
			if tx.RowsAffected == 0 {
				err := statsDB.Create(&model.StatsIPDay{
					BaseOrm: baseorm.BaseOrm{
						Id:          uuid.GenUUID(),
						USER_CODE:   k.UserCode,
						Tenant_ID:   k.TenantId,
						CREATE_TIME: now,
						UPDATE_TIME: now,
					},
					HostCode: k.HostCode,
					Day:      k.Day,
					Host:     k.Host,
					Type:     k.Action,
					Count:    delta,
					IP:       k.IP,
				}).Error
				if err != nil {
					zlog.Debug("IP聚合插入失败", "错误", err.Error(), "IP", k.IP, "动作", k.Action)
				} else {
					ipInsertCount++
				}
			} else {
				ipUpdateCount++
			}
		}

		// 3) 城市日聚合 增量
		for k, delta := range cityAgg {
			tx := statsDB.Model(&model.StatsIPCityDay{}).
				Where("tenant_id = ? and user_code = ? and host_code = ? and country = ? and province = ? and city = ? and type = ? and day = ?",
					k.TenantId, k.UserCode, k.HostCode, k.Country, k.Province, k.City, k.Action, k.Day).
				Updates(map[string]interface{}{
					"Count":       gorm.Expr("Count + ?", delta),
					"UPDATE_TIME": now,
				})
			if tx.Error != nil {
				zlog.Debug("城市聚合更新失败", "错误", tx.Error.Error(), "城市", k.City, "动作", k.Action)
				continue
			}
			if tx.RowsAffected == 0 {
				err := statsDB.Create(&model.StatsIPCityDay{
					BaseOrm: baseorm.BaseOrm{
						Id:          uuid.GenUUID(),
						USER_CODE:   k.UserCode,
						Tenant_ID:   k.TenantId,
						CREATE_TIME: now,
						UPDATE_TIME: now,
					},
					HostCode: k.HostCode,
					Day:      k.Day,
					Host:     k.Host,
					Type:     k.Action,
					Count:    delta,
					Country:  k.Country,
					Province: k.Province,
					City:     k.City,
				}).Error
				if err != nil {
					zlog.Debug("城市聚合插入失败", "错误", err.Error(), "城市", k.City, "动作", k.Action)
				} else {
					cityInsertCount++
				}
			} else {
				cityUpdateCount++
			}
		}

		// 5) 站点天级聚合 增量
		for k, v := range siteDayAgg {
			if k.HostCode == "" {
				continue
			}
			tx := statsDB.Model(&model.StatsSiteDay{}).
				Where("tenant_id = ? and user_code = ? and host_code = ? and day = ?",
					k.TenantId, k.UserCode, k.HostCode, k.Day).
				Updates(map[string]interface{}{
					"total_count":      gorm.Expr("total_count + ?", v.TotalCount),
					"attack_count":     gorm.Expr("attack_count + ?", v.AttackCount),
					"normal_count":     gorm.Expr("normal_count + ?", v.NormalCount),
					"total_time_spent": gorm.Expr("total_time_spent + ?", v.TotalTimeSpent),
					"update_time":      now,
				})
			if tx.Error != nil {
				zlog.Debug("站点天聚合更新失败", "错误", tx.Error.Error(), "主机", k.HostCode)
				continue
			}
			if tx.RowsAffected == 0 {
				err := statsDB.Create(&model.StatsSiteDay{
					BaseOrm: baseorm.BaseOrm{
						Id:          uuid.GenUUID(),
						USER_CODE:   k.UserCode,
						Tenant_ID:   k.TenantId,
						CREATE_TIME: now,
						UPDATE_TIME: now,
					},
					HostCode:       k.HostCode,
					Day:            k.Day,
					Host:           k.Host,
					TotalCount:     v.TotalCount,
					AttackCount:    v.AttackCount,
					NormalCount:    v.NormalCount,
					TotalTimeSpent: v.TotalTimeSpent,
				}).Error
				if err != nil {
					zlog.Debug("站点天聚合插入失败", "错误", err.Error(), "主机", k.HostCode)
				} else {
					siteDayInsertCount++
				}
			} else {
				siteDayUpdateCount++
			}
		}

		// 6) 站点小时级聚合 增量
		for k, v := range siteHourAgg {
			if k.HostCode == "" {
				continue
			}
			tx := statsDB.Model(&model.StatsSiteHour{}).
				Where("tenant_id = ? and user_code = ? and host_code = ? and hour_time = ?",
					k.TenantId, k.UserCode, k.HostCode, k.HourTime).
				Updates(map[string]interface{}{
					"total_count":      gorm.Expr("total_count + ?", v.TotalCount),
					"attack_count":     gorm.Expr("attack_count + ?", v.AttackCount),
					"normal_count":     gorm.Expr("normal_count + ?", v.NormalCount),
					"total_time_spent": gorm.Expr("total_time_spent + ?", v.TotalTimeSpent),
					"update_time":      now,
				})
			if tx.Error != nil {
				zlog.Debug("站点小时聚合更新失败", "错误", tx.Error.Error(), "主机", k.HostCode)
				continue
			}
			if tx.RowsAffected == 0 {
				err := statsDB.Create(&model.StatsSiteHour{
					BaseOrm: baseorm.BaseOrm{
						Id:          uuid.GenUUID(),
						USER_CODE:   k.UserCode,
						Tenant_ID:   k.TenantId,
						CREATE_TIME: now,
						UPDATE_TIME: now,
					},
					HostCode:       k.HostCode,
					HourTime:       k.HourTime,
					Host:           k.Host,
					TotalCount:     v.TotalCount,
					AttackCount:    v.AttackCount,
					NormalCount:    v.NormalCount,
					TotalTimeSpent: v.TotalTimeSpent,
				}).Error
				if err != nil {
					zlog.Debug("站点小时聚合插入失败", "错误", err.Error(), "主机", k.HostCode)
				} else {
					siteHourInsertCount++
				}
			} else {
				siteHourUpdateCount++
			}
		}

		// 节流清理超过 3 天的小时级数据（每 10 分钟最多执行一次）
		nowNano := time.Now().UnixNano()
		prevClean := lastSiteHourClean.Load()
		if nowNano-prevClean >= int64(siteHourCleanInterval) && lastSiteHourClean.CompareAndSwap(prevClean, nowNano) {
			expireTs := time.Now().Add(-72 * time.Hour).Unix()
			if err := statsDB.Where("hour_time < ?", expireTs).Delete(&model.StatsSiteHour{}).Error; err != nil {
				zlog.Debug("清理过期小时统计失败", "错误", err.Error())
			}
		}
		return nil
	})
	if statsTxErr != nil {
		zlog.Warn("统计收集器事务提交失败", "错误", statsTxErr.Error())
	}

	// 4) IPTag 增量（根据配置选择数据库，独立于上述统计库事务避免跨库嵌套）
	// 走唯一索引 uni_iptags_full 的 upsert：整批一条语句。
	ipTagDB := global.GetIPTagDB()
	if len(ipTagAgg) > 0 {
		rows := make([]model.IPTag, 0, len(ipTagAgg))
		for k, delta := range ipTagAgg {
			rows = append(rows, model.IPTag{
				BaseOrm: baseorm.BaseOrm{
					Id:          uuid.GenUUID(),
					USER_CODE:   global.GWAF_USER_CODE,
					Tenant_ID:   global.GWAF_TENANT_ID,
					CREATE_TIME: now,
					UPDATE_TIME: now,
				},
				IP:      k.IP,
				IPTag:   k.Rule,
				Cnt:     delta,
				Remarks: "",
			})
		}
		if err := wafdb.UpsertIPTags(ipTagDB, rows); err != nil {
			warnIPTagUpsert(err, len(rows))
		} else {
			zlog.Debug("IP标签处理完成", "条数", len(rows))
		}
	}

	// 总结统计信息
	zlog.Debug("统计收集器处理完成",
		"总处理日志数", len(logs),
		"主机聚合", map[string]interface{}{"更新": hostUpdateCount, "插入": hostInsertCount},
		"IP聚合", map[string]interface{}{"更新": ipUpdateCount, "插入": ipInsertCount},
		"城市聚合", map[string]interface{}{"更新": cityUpdateCount, "插入": cityInsertCount},
		"IP标签", map[string]interface{}{"upsert": len(ipTagAgg)},
		"站点天聚合", map[string]interface{}{"更新": siteDayUpdateCount, "插入": siteDayInsertCount},
		"站点小时聚合", map[string]interface{}{"更新": siteHourUpdateCount, "插入": siteHourInsertCount})
}
