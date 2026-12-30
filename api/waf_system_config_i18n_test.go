package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"SamWaf/common/i18n"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
)

func TestSystemConfigExtraRemarksI18nHandlers(t *testing.T) {
	db := setupI18nHandlerDB(t, &model.SystemConfig{})

	type itemCase struct {
		id         string
		item       string
		value      string
		options    string
		remark     string
		en         string
		ru         string
		checkNoHan bool
	}
	cases := []itemCase{
		{
			id: "sc-ip-tag", item: "ip_tag_benign_cleaned", value: "1",
			remark:     "存量正常IP标签一次性清理完成标记",
			en:         "One-time cleanup completion marker for legacy normal IP tags",
			ru:         "Метка завершения разовой очистки устаревших тегов обычных IP",
			checkNoHan: true,
		},
		{
			id: "sc-last-ver", item: "last_run_version", value: "v1.3.26",
			remark:     "上次成功启动的程序版本，用于计算升级须知的版本区间，请勿手工修改",
			en:         "Program version of the last successful startup, used to compute the version range for upgrade notices; do not edit manually",
			ru:         "Версия программы при последнем успешном запуске; используется для расчёта диапазона версий в уведомлениях об обновлении, не изменяйте вручную",
			checkNoHan: true,
		},
		{
			id: "sc-max-ver", item: "max_run_version", value: "v1.3.26",
			remark:     `曾经成功启动过的最高程序版本（只升不降），用于识别"程序被降级、数据库却已按新版本迁移"的不一致状态，请勿手工修改`,
			en:         "Highest program version ever started successfully (only increases), used to detect the inconsistent state where the program was downgraded but the database was already migrated to a newer version; do not edit manually",
			ru:         "Наивысшая версия программы, успешно запускавшаяся ранее (только увеличивается); используется для выявления несогласованного состояния, когда программа откатана, а база уже мигрирована под более новую версию, не изменяйте вручную",
			checkNoHan: true,
		},
		{
			id: "sc-ack", item: "downgrade_notice_ack", value: "v1.3.26",
			remark:     "已确认过的降级告警对应的历史最高版本；曾经运行过的最高版本再次变高时告警会重新出现，请勿手工修改",
			en:         "Historical highest version acknowledged for the downgrade warning; the warning reappears if the highest version ever run increases again; do not edit manually",
			ru:         "Историческая наивысшая версия, для которой подтверждено предупреждение об откате; предупреждение появится снова, если наивысшая когда-либо запущенная версия снова вырастет, не изменяйте вручную",
			checkNoHan: true,
		},
		{
			id: "sc-options", item: "record_log_desensitize", value: "1", options: "0|关闭脱敏,1|开启脱敏",
			remark:     "请求记录是否进行脱敏处理（1开启脱敏 0关闭脱敏）",
			checkNoHan: true,
		},
		{
			id: "sc-options-mixed", item: "record_log_desensitize_mixed", value: "on", options: "off|关闭脱敏,on|开启脱敏",
			remark:     "mixed options fixture",
			checkNoHan: false,
		},
		{
			id: "sc-attack-tag", item: "attack_tag_exclude", value: "ACME证书校验,静态文件访问成功",
			remark:     "风险日志不算风险的标签(逗号分隔,如ACME证书校验)，这些标签不出现在规则筛选里也不计入阻止数量；正常 始终排除",
			checkNoHan: true,
		},
		{
			id: "sc-custom", item: "my_custom_config", value: "custom",
			remark:     "自定义备注",
			checkNoHan: false,
		},
	}

	rows := make([]model.SystemConfig, 0, len(cases))
	for _, tc := range cases {
		rows = append(rows, model.SystemConfig{
			BaseOrm:   baseorm.BaseOrm{Id: tc.id, USER_CODE: global.GWAF_USER_CODE, Tenant_ID: global.GWAF_TENANT_ID},
			IsSystem:  "1",
			ItemClass: "system",
			Item:      tc.item,
			Value:     tc.value,
			ItemType:  "string",
			Options:   tc.options,
			Remarks:   tc.remark,
		})
	}
	if err := db.Create(&rows).Error; err != nil {
		t.Fatalf("seed system configs: %v", err)
	}

	reqBody := map[string]interface{}{"pageIndex": 1, "pageSize": 100}
	api := &WafSystemConfigApi{}

	zhResp := callI18nHandler(t, http.MethodPost, "/api/v1/systemconfig/list", reqBody, "", api.GetListApi)
	zhRows, zhTotal, _, _ := parseI18nPageRows(t, zhResp.Data)
	if zhTotal != int64(len(cases)) || len(zhRows) != len(cases) {
		t.Fatalf("zh list size: total=%d len=%d, want %d", zhTotal, len(zhRows), len(cases))
	}
	zhByID := i18nRowsByID(t, zhRows)

	for _, lang := range []string{"en_US", "ru_RU"} {
		resp := callI18nHandler(t, http.MethodPost, "/api/v1/systemconfig/list", reqBody, lang, api.GetListApi)
		list, total, _, _ := parseI18nPageRows(t, resp.Data)
		if total != zhTotal || len(list) != len(zhRows) {
			t.Fatalf("%s list size changed: total=%d len=%d", lang, total, len(list))
		}
		byID := i18nRowsByID(t, list)
		for _, tc := range cases {
			zhRow := zhByID[tc.id]
			gotRow := byID[tc.id]
			gotRemark := i18nString(t, gotRow, "remarks")
			if gotRemark == "" {
				t.Errorf("%s %s remarks empty", lang, tc.item)
			}
			switch lang {
			case "en_US":
				if tc.en != "" && gotRemark != tc.en {
					t.Errorf("en %s remarks = %q, want %q", tc.item, gotRemark, tc.en)
				}
			case "ru_RU":
				if tc.ru != "" && gotRemark != tc.ru {
					t.Errorf("ru %s remarks = %q, want %q", tc.item, gotRemark, tc.ru)
				}
			}
			if tc.checkNoHan {
				if gotRemark == "" || gotRemark == tc.remark || hasHanRune(gotRemark) {
					t.Errorf("%s %s remarks still Han/raw/empty: %q", lang, tc.item, gotRemark)
				}
			} else if gotRemark != tc.remark {
				t.Errorf("%s custom remark changed: %q, want %q", lang, gotRemark, tc.remark)
			}
			if tc.options != "" {
				gotOpt := i18nString(t, gotRow, "options")
				zhOpt := i18nString(t, zhRow, "options")
				if zhOpt != tc.options {
					t.Errorf("zh %s options = %q, want %q", tc.item, zhOpt, tc.options)
				}
				if gotOpt == "" {
					t.Errorf("%s %s options empty", lang, tc.item)
				}
				if gotOpt != i18n.SystemConfigOptions(lang, tc.options) {
					t.Errorf("%s %s options = %q, want %q", lang, tc.item, gotOpt, i18n.SystemConfigOptions(lang, tc.options))
				}
				if hasHanRune(gotOpt) || gotOpt == tc.options {
					t.Errorf("%s %s options still Han/raw: %q", lang, tc.item, gotOpt)
				}
				for _, part := range strings.Split(tc.options, ",") {
					if idx := strings.IndexByte(part, '|'); idx >= 0 {
						prefix := part[:idx+1]
						if !strings.Contains(gotOpt, prefix) {
							t.Errorf("%s %s options lost value prefix %q: %q", lang, tc.item, prefix, gotOpt)
						}
					}
				}
			}
			for _, key := range []string{"item", "value", "item_class", "item_type", "is_system"} {
				if !reflect.DeepEqual(gotRow[key], zhRow[key]) {
					t.Errorf("%s %s field %s changed: got %v want %v", lang, tc.item, key, gotRow[key], zhRow[key])
				}
			}
			// Машинное значение с китайскими элементами не переводится.
			if got := i18nString(t, gotRow, "value"); got != tc.value {
				t.Errorf("%s %s value = %q, want %q", lang, tc.item, got, tc.value)
			}
		}
	}

	// GetDetailByItemApi: новые remarks локализуются, value не изменяется.
	const targetItem = "max_run_version"
	wantEn := cases[2].en
	wantRu := cases[2].ru
	for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
		resp := callI18nHandler(t, http.MethodGet, "/api/v1/systemconfig/detailByItem?item="+targetItem, nil, lang, api.GetDetailByItemApi)
		var bean model.SystemConfig
		if err := json.Unmarshal(resp.Data, &bean); err != nil {
			t.Fatalf("%s detailByItem decode: %v", lang, err)
		}
		want := cases[2].remark
		if lang == "en_US" {
			want = wantEn
		} else if lang == "ru_RU" {
			want = wantRu
		}
		if bean.Remarks == "" || bean.Remarks != want || (lang != "zh_CN" && hasHanRune(bean.Remarks)) {
			t.Errorf("%s detailByItem remarks = %q, want %q", lang, bean.Remarks, want)
		}
		if bean.Value != "v1.3.26" || bean.Item != targetItem {
			t.Errorf("%s detailByItem item/value changed: %q %q", lang, bean.Item, bean.Value)
		}
	}

	// options в detail/detailByItem: value до "|" сохранено, label переведён, zh байт-в-байт.
	const mixedItem = "record_log_desensitize_mixed"
	const mixedOptions = "off|关闭脱敏,on|开启脱敏"
	type detailEndpoint struct {
		name string
		call func(t *testing.T, lang string) i18nPlainResponse
	}
	detailEndpoints := []detailEndpoint{
		{name: "detail", call: func(t *testing.T, lang string) i18nPlainResponse {
			return callI18nHandler(t, http.MethodGet, "/api/v1/systemconfig/detail?id=sc-options-mixed", nil, lang, api.GetDetailApi)
		}},
		{name: "detailByItem", call: func(t *testing.T, lang string) i18nPlainResponse {
			return callI18nHandler(t, http.MethodGet, "/api/v1/systemconfig/detailByItem?item="+mixedItem, nil, lang, api.GetDetailByItemApi)
		}},
	}
	for _, ep := range detailEndpoints {
		for _, lang := range []string{"zh_CN", "en_US", "ru_RU"} {
			resp := ep.call(t, lang)
			var bean model.SystemConfig
			if err := json.Unmarshal(resp.Data, &bean); err != nil {
				t.Fatalf("%s %s decode: %v", lang, ep.name, err)
			}
			if bean.Item != mixedItem || bean.Value != "on" {
				t.Errorf("%s %s item/value changed: %q %q", lang, ep.name, bean.Item, bean.Value)
			}
			if bean.Options == "" {
				t.Fatalf("%s %s options empty", lang, ep.name)
			}
			if lang == "zh_CN" {
				if bean.Options != mixedOptions {
					t.Errorf("zh %s options = %q, want byte-equal %q", ep.name, bean.Options, mixedOptions)
				}
				if bean.Remarks != "mixed options fixture" {
					t.Errorf("zh %s remarks = %q", ep.name, bean.Remarks)
				}
				continue
			}
			want := i18n.SystemConfigOptions(lang, mixedOptions)
			if bean.Options != want || bean.Options == mixedOptions || hasHanRune(bean.Options) {
				t.Errorf("%s %s options = %q, want %q", lang, ep.name, bean.Options, want)
			}
			if !strings.Contains(bean.Options, "off|") || !strings.Contains(bean.Options, "on|") {
				t.Errorf("%s %s options lost value prefixes: %q", lang, ep.name, bean.Options)
			}
			if bean.Remarks == "" || hasHanRune(bean.Remarks) {
				t.Errorf("%s %s remarks empty/Han: %q", lang, ep.name, bean.Remarks)
			}
		}
	}

	// GetDetailApi: и GetDetailByItemApi возвращают zh байт-в-байт.
	for _, tc := range []struct {
		target string
		call   func(*testing.T) i18nPlainResponse
	}{
		{"/api/v1/systemconfig/detail?id=sc-max-ver", func(t *testing.T) i18nPlainResponse {
			return callI18nHandler(t, http.MethodGet, "/api/v1/systemconfig/detail?id=sc-max-ver", nil, "", api.GetDetailApi)
		}},
		{"/api/v1/systemconfig/detailByItem?item=ip_tag_benign_cleaned", func(t *testing.T) i18nPlainResponse {
			return callI18nHandler(t, http.MethodGet, "/api/v1/systemconfig/detailByItem?item=ip_tag_benign_cleaned", nil, "", api.GetDetailByItemApi)
		}},
	} {
		resp := tc.call(t)
		var bean model.SystemConfig
		if err := json.Unmarshal(resp.Data, &bean); err != nil {
			t.Fatalf("zh detail decode (%s): %v", tc.target, err)
		}
		if bean.Remarks == "" || bean.Item == "" {
			t.Errorf("zh detail (%s) empty: %+v", tc.target, bean)
		}
	}
}
