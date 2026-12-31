//go:build crossdb

package waf_service

import (
	"SamWaf/model"
	commonreq "SamWaf/model/common/request"
	"SamWaf/model/request"
	"testing"

	"gorm.io/gorm"
)

func runRuleExemptSafeBotCases(t *testing.T, db *gorm.DB) {
	t.Run("RuleExemptSafeBot", func(t *testing.T) {
		hostCode := "h-bot-exempt-" + sfx()
		geoDeny1 := "rgeo1" + sfx()
		geoDeny2 := "rgeo2" + sfx()
		geoAllow := "rgeoallow" + sfx()
		normalDeny := "rnorm" + sfx()

		// 1. 新增两条未开启保护的存量地区拦截规则、一条地区放行规则、一条普通拦截规则
		must(t, WafRuleServiceApp.AddApi(request.WafRuleAddReq{
			RuleCode:      geoDeny1,
			RuleStatus:    1,
			ExemptSafeBot: 0,
		}, geoDeny1, "海外封禁1-"+sfx(), hostCode, `rule R`+geoDeny1+` "海外封禁1" salience 10 { when MF.COUNTRY != "中国" then RF.Deny(); }`))

		must(t, WafRuleServiceApp.AddApi(request.WafRuleAddReq{
			RuleCode:      geoDeny2,
			RuleStatus:    1,
			ExemptSafeBot: 0,
		}, geoDeny2, "海外封禁2-"+sfx(), hostCode, `rule R`+geoDeny2+` "海外封禁2" salience 10 { when MF.COUNTRY != "中国" then RF.Ban(10); }`))

		must(t, WafRuleServiceApp.AddApi(request.WafRuleAddReq{
			RuleCode:      geoAllow,
			RuleStatus:    1,
			ExemptSafeBot: 0,
		}, geoAllow, "国内放行-"+sfx(), hostCode, `rule R`+geoAllow+` "国内放行" salience 10 { when MF.COUNTRY == "中国" then RF.AllowAll(); }`))

		must(t, WafRuleServiceApp.AddApi(request.WafRuleAddReq{
			RuleCode:      normalDeny,
			RuleStatus:    1,
			ExemptSafeBot: 1,
		}, normalDeny, "普通拦截-"+sfx(), hostCode, `rule R`+normalDeny+` "普通拦截" salience 10 { when MF.URL == "/x" then RF.Deny(); }`))

		// 验证 0 和 1 均按显式值落库（不吞零值）
		var r0, r1 model.Rules
		firstBy(t, db, &r0, "rule_code = ?", geoDeny1)
		firstBy(t, db, &r1, "rule_code = ?", normalDeny)
		if r0.ExemptSafeBot != 0 {
			t.Fatalf("期望 geoDeny1 exempt_safe_bot=0，实际 %d", r0.ExemptSafeBot)
		}
		if r1.ExemptSafeBot != 1 {
			t.Fatalf("期望 normalDeny exempt_safe_bot=1，实际 %d", r1.ExemptSafeBot)
		}

		// 2. 统计未保护的地区拦截规则，应精确为 2（排除 geoAllow 和 normalDeny）
		cnt, err := WafRuleServiceApp.GetUnprotectedGeoCountApi(hostCode)
		must(t, err)
		if cnt != 2 {
			t.Fatalf("期望未保护地区拦截规则数=2，实际=%d", cnt)
		}

		// 3. 批量切换：选中 geoDeny1 + geoAllow 开启保护，仅拦截类 geoDeny1 被更新（updated=1）
		hosts, updated, err := WafRuleServiceApp.BatchSetExemptSafeBotApi(request.WafRuleExemptSafeBotReq{
			Codes:         []string{geoDeny1, geoAllow},
			ExemptSafeBot: 1,
		})
		must(t, err)
		if updated != 1 || len(hosts) != 1 || hosts[0] != hostCode {
			t.Fatalf("批量开启期望 updated=1 host=%s，实际 updated=%d hosts=%v", hostCode, updated, hosts)
		}
		cntAfterBatch, err := WafRuleServiceApp.GetUnprotectedGeoCountApi(hostCode)
		must(t, err)
		if cntAfterBatch != 1 {
			t.Fatalf("批量开启 1 条后期望剩余未保护=1，实际=%d", cntAfterBatch)
		}

		// 4. 一键为存量地区拦截规则全部开启保护，剩余 1 条应被开启，未保护数归零
		hostsAll, updatedAll, err := WafRuleServiceApp.EnableAllGeoExemptSafeBotApi(hostCode)
		must(t, err)
		if updatedAll != 1 || len(hostsAll) != 1 {
			t.Fatalf("一键开启期望 updated=1，实际 updated=%d hosts=%v", updatedAll, hostsAll)
		}
		cntFinal, err := WafRuleServiceApp.GetUnprotectedGeoCountApi(hostCode)
		must(t, err)
		if cntFinal != 0 {
			t.Fatalf("一键开启后期望未保护地区拦截规则数=0，实际=%d", cntFinal)
		}

		// 5. 列表接口返回 RuleAction 和 IsGeoRule 辅助字段
		list, total, err := WafRuleServiceApp.GetListApi(request.WafRuleSearchReq{
			HostCode: hostCode,
			PageInfo: commonreq.PageInfo{PageIndex: 1, PageSize: 20},
		})
		must(t, err)
		if total != 4 || len(list) != 4 {
			t.Fatalf("期望列表 4 条，实际 total=%d len=%d", total, len(list))
		}
		for _, item := range list {
			if item.RuleCode == geoDeny1 && (item.IsGeoRule != 1 || item.RuleAction != "deny" || item.ExemptSafeBot != 1) {
				t.Fatalf("geoDeny1 列表辅助字段异常: %+v", item)
			}
			if item.RuleCode == geoAllow && (item.RuleAction != "allow" || item.ExemptSafeBot != 0) {
				t.Fatalf("geoAllow 列表辅助字段异常: %+v", item)
			}
		}
	})
}
