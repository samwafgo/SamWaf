package api

import (
	"SamWaf/common/i18n"
	"SamWaf/common/zlog"
	"SamWaf/enums"
	"SamWaf/global"
	"SamWaf/globalobj"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/common/response"
	"SamWaf/model/request"
	response2 "SamWaf/model/response"
	"SamWaf/model/spec"
	"SamWaf/model/wafenginmodel"
	"SamWaf/service/waf_service"
	"SamWaf/utils"
	"SamWaf/wafenginecore"
	"SamWaf/wafenginecore/clientip"
	"SamWaf/wafenginecore/ipset"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type WafHostAPi struct {
}

// ipSourceConfig 真实客户端IP提取相关配置(api 层校验/规范化的中转结构)
type ipSourceConfig struct {
	Mode         string
	Depth        int
	Header       string
	TrustProxies string
	Provider     string
}

// validIPSourceModes 真实IP来源模式白名单（""=兼容模式，取 X-Forwarded-For 最左）
var validIPSourceModes = map[string]struct{}{
	"": {}, "nic": {}, "header": {}, "xff_depth": {}, "cdn_preset": {},
}

// checkIPSourceConfig 校验并规范化真实客户端IP提取配置。
// 前端传来的值一律不可信：模式/厂商码走白名单；头名只允许 HTTP token 字符并限长(防 CRLF 头注入)；
// 可信网段逐项必须是合法 IP/CIDR。校验通过后就地规范化(去空白、统一分隔符)。
func checkIPSourceConfig(cfg *ipSourceConfig) error {
	cfg.Mode = strings.TrimSpace(cfg.Mode)
	if _, ok := validIPSourceModes[cfg.Mode]; !ok {
		return errors.New("真实IP来源模式不合法")
	}

	cfg.Provider = strings.TrimSpace(cfg.Provider)
	if cfg.Provider != "" {
		if _, ok := clientip.Providers[cfg.Provider]; !ok {
			return errors.New("CDN厂商不合法")
		}
	}

	cfg.Header = strings.TrimSpace(cfg.Header)
	if len(cfg.Header) > 64 {
		return errors.New("真实IP头名长度不能超过64")
	}
	for _, ch := range cfg.Header {
		if !(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') && !(ch >= '0' && ch <= '9') && ch != '-' && ch != '_' {
			return errors.New("真实IP头名只能包含字母、数字、- 和 _")
		}
	}

	if cfg.Depth < 0 || cfg.Depth > 10 {
		return errors.New("可信代理层数需在 1-10 之间")
	}

	// 用户常从 CDN 控制台整段粘贴，逐行/分号/中文逗号都统一成英文逗号
	unified := strings.NewReplacer("\r", ",", "\n", ",", ";", ",", "；", ",", "，", ",").Replace(cfg.TrustProxies)
	var cleaned []string
	for _, item := range strings.Split(unified, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			if _, _, err := net.ParseCIDR(item); err != nil {
				return errors.New("可信代理网段不合法: " + item)
			}
		} else if net.ParseIP(item) == nil {
			return errors.New("可信代理网段不合法: " + item)
		}
		cleaned = append(cleaned, item)
	}
	cfg.TrustProxies = strings.Join(cleaned, ",")

	switch cfg.Mode {
	case "header":
		if cfg.Header == "" {
			return errors.New("指定HTTP头模式必须填写真实IP头名")
		}
	case "cdn_preset":
		if cfg.Provider == "" {
			return errors.New("CDN厂商预设模式必须选择CDN厂商")
		}
		return checkCDNPresetTrustSource(cfg)
	}
	return nil
}

// checkExcludeIPLog 校验「排除记录日志的IP」清单：长度封顶 + 每行必须是可解析的
// IP 模式（单IP/CIDR/通配符/区间）或 group:组短码。保存时拒绝，避免配错一行静默不生效。
func checkExcludeIPLog(raw string) error {
	if len(raw) > 10000 {
		return errors.New("排除记录日志的IP清单过长（上限10000字符）")
	}
	for _, line := range strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) >= len("group:") && strings.EqualFold(line[:len("group:")], "group:") {
			if strings.TrimSpace(line[len("group:"):]) == "" {
				return errors.New("排除清单里的 group: 后面缺少组短码")
			}
			continue
		}
		if _, err := ipset.ParsePatternLenient(line); err != nil {
			return fmt.Errorf("排除清单无法识别的IP模式: %s", line)
		}
	}
	return nil
}

// checkCDNPresetTrustSource cdn_preset 模式必须至少有一个可信来源可用(中心库回源段 或 手填可信网段)。
//
// 缺了它保存下去不是"少一层校验"，而是静默降级成更危险的状态：来源判定恒为 false，
// 所有请求都回退成网络层 IP —— 也就是 CDN 回源节点的 IP。于是 CC 防护、IP 黑名单、限速
// 统统作用在回源节点上，一旦触发封禁，封掉的是整个 CDN 节点，表现为全站对所有访客不可用；
// 且日志里记的全是回源 IP，真实攻击者完全看不见。这种"配了等于没配、还更危险"的组合
// 宁可拦在保存这一步，也不能让用户以为已经生效。
func checkCDNPresetTrustSource(cfg *ipSourceConfig) error {
	if strings.TrimSpace(cfg.TrustProxies) != "" {
		return nil // 用户手填了回源段，兜底可用
	}
	if info := waf_service.WafCDNIPServiceApp.GetProviderInfo(cfg.Provider); info != nil && info.Count > 0 {
		return nil // 中心库已拉到该厂商回源段
	}
	name := cfg.Provider
	if p, ok := clientip.Providers[cfg.Provider]; ok {
		name = p.Name
	}
	return fmt.Errorf("中心库尚未拉取到 [%s] 的回源段，且未填写可信代理网段："+
		"这样来源校验会全部失败，WAF 只能取到 CDN 回源节点的IP，一旦触发封禁会误封整个节点导致全站不可访问。"+
		"请到【CDN回源IP】页开启自动拉取或立即拉取一次；若该厂商不开放回源段API(如 EdgeOne/阿里云免费版)，"+
		"请把控制台里的回源IP段填到「可信代理网段」", name)
}

// AddApi 新增网站防护主机
// @Summary      新增网站防护主机
// @Description  新增一个网站防护主机配置
// @Tags         网站防护-主机管理
// @Accept       json
// @Produce      json
// @Param        data  body      request.WafHostAddReq  true  "主机配置"
// @Success      200   {object}  response.Response{data=string}  "添加成功，返回主机code"
// @Security     ApiKeyAuth
// @Router       /wafhost/host/add [post]
func (w *WafHostAPi) AddApi(c *gin.Context) {
	var req request.WafHostAddReq
	err := c.ShouldBindJSON(&req)
	if err == nil {
		if normHost, verr := utils.NormalizeRemoteHost(req.Remote_host); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		} else {
			req.Remote_host = normHost
		}
		if normIP, verr := utils.NormalizeRemoteIP(req.Remote_ip, true); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		} else {
			req.Remote_ip = normIP
		}

		ipCfg := ipSourceConfig{Mode: req.IPSourceMode, Depth: req.IPTrustDepth, Header: req.IPRealHeader,
			TrustProxies: req.IPTrustProxies, Provider: req.CDNProvider}
		if verr := checkIPSourceConfig(&ipCfg); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		}
		req.IPSourceMode, req.IPTrustDepth, req.IPRealHeader = ipCfg.Mode, ipCfg.Depth, ipCfg.Header
		req.IPTrustProxies, req.CDNProvider = ipCfg.TrustProxies, ipCfg.Provider

		if verr := checkExcludeIPLog(req.EXCLUDE_IP_LOG); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		}
		if verr := checkCustomRequestHost(req.CustomHeadersJSON); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		}
		staticChk := waf_service.CheckHostStaticSiteChange(req.StaticSiteJSON, "")
		if staticChk.Err != nil {
			wafAccessAuditService.WriteStaticRootChange(staticRootAuditTarget(c, model.AuditObjectTypeHost, "", "", req.Host, "网站 "+req.Host), staticChk, nil)
			response.FailWithMessage(staticChk.Err.Error(), c)
			return
		}
		// 端口监听表校验（issue #955）：仅当本次显式携带时才阻断（脏数据/addr预留/HTTPS无证书一律拒绝）
		listens, verr := wafHostService.ValidatePortListensReq(req.PortListensJSON, req.Port, req.Ssl, req.AutoJumpHTTPS)
		if verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		}
		if conflicts := wafHostService.CheckPortListensConflict("", listens); len(conflicts) > 0 {
			response.FailWithMessage(waf_service.FormatListenConflicts(conflicts), c)
			return
		}
		if sniErr := model.ValidateTransportSNI(req.TransportJSON, req.Host); sniErr != nil {
			response.FailWithMessage(sniErr.Error(), c)
			return
		}
		if grpcErr := model.ValidateTransportGRPC(req.TransportJSON, req.DisableHTTP2); grpcErr != nil {
			response.FailWithMessage(grpcErr.Error(), c)
			return
		}

		//端口从未在本系统加过，检测端口是否被其他应用占用
		_, svrOk := globalobj.GWAF_RUNTIME_OBJ_WAF_ENGINE.ServerOnline.Get(req.Port)
		if !svrOk && utils.PortCheck(req.Port) == false {
			//发送websocket 推送消息
			global.GQEQUE_MESSAGE_DB.Enqueue(innerbean.OpResultMessageInfo{
				BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "提示信息", Server: global.GWAF_CUSTOM_SERVER_NAME},
				Msg:             "端口被其他应用占用不能使用，如已安装 Nginx、宝塔或小皮面板等，请在 SamWaf「系统管理 - 一键修改」中调整 Web 端口",
				Success:         "true",
			})
			//return
			req.START_STATUS = 1 //设置成不能启动
		}
		err = wafHostService.CheckIsExistApi(req)
		if err != nil && errors.Is(err, gorm.ErrRecordNotFound) {
			hostCode, err := wafHostService.AddApi(req)
			wafAccessAuditService.WriteStaticRootChange(staticRootAuditTarget(c, model.AuditObjectTypeHost, hostCode, hostCode, req.Host, "网站 "+req.Host), staticChk, err)
			if err == nil {
				// 给新站点铺一套开箱可用的 CC 规则。失败只记日志：
				// 建站本身已经成功，不该因为附带的默认规则没生成而让用户以为建站失败。
				if ruleErr := wafAntiCCRuleService.CreateDefaultRules(hostCode); ruleErr != nil {
					zlog.Warn("生成默认CC规则失败", ruleErr)
				}
				w.NotifyWaf(hostCode, nil)
				response.OkWithDetailed(hostCode, "添加成功", c)
			} else {

				response.FailWithMessage("添加失败", c)
			}
			return
		} else {
			response.FailWithMessage("当前网站和端口已经存在", c)
			return
		}

	} else {
		response.FailWithMessage("解析失败", c)
	}
}

// BatchCopyConfigApi 批量复制配置API
func (w *WafHostAPi) BatchCopyConfigApi(c *gin.Context) {
	var req request.WafHostBatchCopyConfigReq
	err := c.ShouldBindJSON(&req)
	if err == nil {
		// 验证源主机是否存在
		sourceHost := wafHostService.GetDetailByCodeApi(req.SourceHostCode)
		if sourceHost.Code == "" {
			response.FailWithMessage("源主机不存在", c)
			return
		}

		// 验证目标主机是否存在
		targetHost := wafHostService.GetDetailByCodeApi(req.TargetHostCode)
		if targetHost.Code == "" {
			response.FailWithMessage("目标主机 "+req.TargetHostCode+" 不存在", c)
			return
		}

		// 执行配置复制
		err = wafHostService.CopyConfigApi(req)
		if err != nil {
			response.FailWithMessage("复制配置失败: "+err.Error(), c)
			return
		}

		// 通知WAF引擎更新配置
		global.GWAF_CHAN_HOST <- targetHost

		response.OkWithMessage("复制配置成功", c)
	} else {
		response.FailWithMessage("解析失败", c)
	}
}

// GetDetailApi 获取网站防护主机详情
// @Summary      获取网站防护主机详情
// @Description  根据 code 获取单个主机的详细配置
// @Tags         网站防护-主机管理
// @Accept       json
// @Produce      json
// @Param        code  query     string  true  "主机唯一编码"
// @Success      200   {object}  response.Response{data=model.Hosts}  "获取成功"
// @Security     ApiKeyAuth
// @Router       /wafhost/host/detail [get]
func (w *WafHostAPi) GetDetailApi(c *gin.Context) {
	var req request.WafHostDetailReq
	err := c.ShouldBind(&req)
	if err == nil {
		wafHost := wafHostService.GetDetailApi(req)
		// resolved_listens：当前真实生效的端口监听表（含空表派生），前端端口区按它渲染
		detail := struct {
			model.Hosts
			ResolvedListens []utils.HostListen `json:"resolved_listens"`
		}{Hosts: wafHost, ResolvedListens: utils.ResolveHostListens(wafHost)}
		response.OkWithDetailed(detail, "获取成功", c)
	} else {
		response.FailWithMessage("解析失败", c)
	}
}

// GetListApi 获取网站防护主机列表
// @Summary      获取网站防护主机列表
// @Description  分页查询网站防护主机列表
// @Tags         网站防护-主机管理
// @Accept       json
// @Produce      json
// @Param        data  body      request.WafHostSearchReq  true  "分页查询参数"
// @Success      200   {object}  response.Response{data=response.PageResult}  "获取成功"
// @Security     ApiKeyAuth
// @Router       /wafhost/host/list [post]
func (w *WafHostAPi) GetListApi(c *gin.Context) {
	var req request.WafHostSearchReq
	err := c.ShouldBindJSON(&req)
	if err == nil {
		wafHosts, total, queryErr := wafHostService.GetListApi(req)
		if queryErr != nil {
			response.FailWithMessage(queryErr.Error(), c)
			return
		}
		hostCodes := make([]string, 0, len(wafHosts))
		for _, srcHost := range wafHosts {
			if srcHost.Code != "" {
				hostCodes = append(hostCodes, srcHost.Code)
			}
		}
		todayStatsMap := waf_service.WafStatServiceApp.GetTodaySiteStatsByHostCodes(hostCodes)
		conflictCodes := wafHostService.HostPortConflictCodes()
		// 初始化返回结果列表
		lang := utils.ResolveRequestLang(c)
		var repList []response2.HostRep
		for _, srcHost := range wafHosts {
			h := srcHost
			if lang != utils.LangZH {
				h.Host = i18n.GlobalHostLabel(lang, h.Host)
			}
			var healthy []wafenginmodel.HostHealthy
			var lbItems []response2.HostLoadBalanceItem
			if srcHost.IsEnableLoadBalance == 0 {
				backendHealthy := wafenginecore.GetBackendHealthy(srcHost.Code, "single")
				if backendHealthy != nil {
					healthy = append(healthy, *backendHealthy)
				}
			} else {
				//获取负载信息
				loadBalances := waf_service.WafLoadBalanceServiceApp.GetListByHostCodeApi(srcHost.Code)
				lbItems = make([]response2.HostLoadBalanceItem, 0, len(loadBalances))
				// 检查每个后端服务器
				for i, lb := range loadBalances {
					lbItems = append(lbItems, response2.HostLoadBalanceItem{
						RemoteIP:   lb.Remote_ip,
						RemotePort: lb.Remote_port,
						Weight:     lb.Weight,
						Remarks:    lb.Remarks,
					})
					backendHealthy := wafenginecore.GetBackendHealthy(srcHost.Code, strconv.Itoa(i))
					if backendHealthy != nil {
						healthy = append(healthy, *backendHealthy)
					}
				}
			}
			rep := response2.HostRep{
				Hosts:              h,
				RealTimeConnectCnt: wafenginecore.GetActiveConnectCnt(srcHost.Code),
				RealTimeQps:        wafenginecore.GetQPS(srcHost.Code),
				TodayPvCount:       todayStatsMap[srcHost.Code].TodayPvCount,
				TodayUvCount:       todayStatsMap[srcHost.Code].TodayUvCount,
				TodayAttackCount:   todayStatsMap[srcHost.Code].TodayAttackCount,
				TodayTrafficIn:     todayStatsMap[srcHost.Code].TodayTrafficIn,
				TodayTrafficOut:    todayStatsMap[srcHost.Code].TodayTrafficOut,
				HealthyStatus:      healthy,
				LoadBalances:       lbItems,
				PortConflict:       conflictCodes[srcHost.Code],
				ResolvedListens:    utils.ResolveHostListens(srcHost),
			}
			repList = append(repList, rep)
		}
		response.OkWithDetailed(response.PageResult{
			List:      repList,
			Total:     total,
			PageIndex: req.PageIndex,
			PageSize:  req.PageSize,
		}, "获取成功", c)
	} else {
		response.FailWithMessage("解析失败", c)
	}
}

// HostDisplayName 站点显示名。实现在 model.Hosts.DisplayName——
// service 层也要用它，而 service 不能反向依赖 api。
func HostDisplayName(h model.Hosts) string {
	return h.DisplayName()
}

func (w *WafHostAPi) GetAllListApi(c *gin.Context) {
	wafHosts := wafHostService.GetAllHostApi()
	lang := utils.ResolveRequestLang(c)
	allHostRep := make([]response2.AllHostRep, len(wafHosts)) // 创建数组
	for i, _ := range wafHosts {
		var preHost string = fmt.Sprintf("%s:%d", wafHosts[i].Host, wafHosts[i].Port)
		hostDisplay := HostDisplayName(wafHosts[i])
		if lang != utils.LangZH {
			// preHost 是机器标识（前端比较 pre_host === "全局网站:0"），只本地化展示用 hostDisplay。
			hostDisplay = i18n.GlobalHostLabel(lang, hostDisplay)
		}

		allHostRep[i] = response2.AllHostRep{
			Host:       hostDisplay,
			Code:       wafHosts[i].Code,
			PreHost:    preHost,
			Nickname:   wafHosts[i].Nickname,
			GlobalHost: wafHosts[i].GLOBAL_HOST,
			GroupCode:  wafHosts[i].GroupCode,
		}
	}
	response.OkWithDetailed(allHostRep, "获取成功", c)
}

// GetDomainsByHostCodeApi 通过主机code获取所有关联的域名信息
func (w *WafHostAPi) GetDomainsByHostCodeApi(c *gin.Context) {
	var req request.WafHostAllDomainsReq
	err := c.ShouldBind(&req)
	if err == nil {
		if req.CODE == "" {
			response.FailWithMessage("请传入正确的主机信息", c)
			return
		}
		wafHostBean := wafHostService.GetDetailByCodeApi(req.CODE)
		if wafHostBean.Code == "" {
			response.FailWithMessage("未找到该主机信息", c)
			return
		}
		allHostRep := make([]response2.AllDomainRep, 0) // 创建数组

		allHostRep = append(allHostRep, response2.AllDomainRep{
			Host: fmt.Sprintf("%s", wafHostBean.Host),
			Code: req.CODE,
		})
		//如果存在一个主机绑定了多个域名的情况
		if wafHostBean.BindMoreHost != "" {
			lines := strings.Split(wafHostBean.BindMoreHost, "\n")
			for _, line := range lines {
				allHostRep = append(allHostRep, response2.AllDomainRep{
					Host: fmt.Sprintf("%s", line),
					Code: req.CODE,
				})
			}
		}
		response.OkWithDetailed(allHostRep, "获取成功", c)
	} else {
		response.FailWithMessage("解析失败", c)
	}

}

// DelHostApi 删除网站防护主机
// @Summary      删除网站防护主机
// @Description  根据 code 删除网站防护主机配置
// @Tags         网站防护-主机管理
// @Accept       json
// @Produce      json
// @Param        code  query     string  true  "主机唯一编码"
// @Success      200   {object}  response.Response  "删除成功"
// @Security     ApiKeyAuth
// @Router       /wafhost/host/del [get]
func (w *WafHostAPi) DelHostApi(c *gin.Context) {
	var req request.WafHostDelReq
	err := c.ShouldBind(&req)
	if err == nil {
		host, err := wafHostService.DelHostApi(req)
		if err != nil && errors.Is(err, gorm.ErrRecordNotFound) {
			response.FailWithMessage("请检测参数", c)
		} else if err != nil {
			response.FailWithMessage("发生错误", c)
		} else {
			w.NotifyDelWaf(host)
			response.OkWithMessage("删除成功", c)
		}

	} else {
		response.FailWithMessage("解析失败", c)
	}
}

// ModifyHostApi 编辑网站防护主机
// @Summary      编辑网站防护主机
// @Description  修改网站防护主机配置信息
// @Tags         网站防护-主机管理
// @Accept       json
// @Produce      json
// @Param        data  body      request.WafHostEditReq  true  "主机配置"
// @Success      200   {object}  response.Response  "编辑成功"
// @Security     ApiKeyAuth
// @Router       /wafhost/host/edit [post]
func (w *WafHostAPi) ModifyHostApi(c *gin.Context) {
	var req request.WafHostEditReq
	err := c.ShouldBindJSON(&req)
	if err == nil {
		if normHost, verr := utils.NormalizeRemoteHost(req.Remote_host); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		} else {
			req.Remote_host = normHost
		}
		if normIP, verr := utils.NormalizeRemoteIP(req.Remote_ip, true); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		} else {
			req.Remote_ip = normIP
		}

		ipCfg := ipSourceConfig{Mode: req.IPSourceMode, Depth: req.IPTrustDepth, Header: req.IPRealHeader,
			TrustProxies: req.IPTrustProxies, Provider: req.CDNProvider}
		if verr := checkIPSourceConfig(&ipCfg); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		}
		req.IPSourceMode, req.IPTrustDepth, req.IPRealHeader = ipCfg.Mode, ipCfg.Depth, ipCfg.Header
		req.IPTrustProxies, req.CDNProvider = ipCfg.TrustProxies, ipCfg.Provider

		wafHostOld := wafHostService.GetDetailByCodeApi(req.CODE)

		if verr := checkExcludeIPLog(req.EXCLUDE_IP_LOG); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		}
		if verr := checkCustomRequestHost(req.CustomHeadersJSON); verr != nil {
			response.FailWithMessage(verr.Error(), c)
			return
		}
		// 静态目录只在新开启或改了路径时按允许目录校验，已保存且未改动的配置照常保存
		staticChk := waf_service.CheckHostStaticSiteChange(req.StaticSiteJSON, wafHostOld.StaticSiteJSON)
		staticTarget := staticRootAuditTarget(c, model.AuditObjectTypeHost, req.CODE, req.CODE, req.Host, "网站 "+req.Host)
		if staticChk.Err != nil {
			wafAccessAuditService.WriteStaticRootChange(staticTarget, staticChk, nil)
			response.FailWithMessage(staticChk.Err.Error(), c)
			return
		}
		// 端口监听表校验（issue #955）：nil=本次未携带（旧前端），不校验不阻断（存量冲突不能卡死普通编辑）
		if req.PortListensJSON != nil && strings.TrimSpace(*req.PortListensJSON) != "" {
			listens, verr := wafHostService.ValidatePortListensReq(*req.PortListensJSON, req.Port, req.Ssl, req.AutoJumpHTTPS)
			if verr != nil {
				response.FailWithMessage(verr.Error(), c)
				return
			}
			if conflicts := wafHostService.CheckPortListensConflict(req.CODE, listens); len(conflicts) > 0 {
				response.FailWithMessage(waf_service.FormatListenConflicts(conflicts), c)
				return
			}
		}
		if sniErr := model.ValidateTransportSNI(req.TransportJSON, req.Host); sniErr != nil {
			response.FailWithMessage(sniErr.Error(), c)
			return
		}
		if grpcErr := model.ValidateTransportGRPC(req.TransportJSON, req.DisableHTTP2); grpcErr != nil {
			response.FailWithMessage(grpcErr.Error(), c)
			return
		}
		//端口从未在本系统加过，检测端口是否被其他应用占用

		_, svrOk := globalobj.GWAF_RUNTIME_OBJ_WAF_ENGINE.ServerOnline.Get(req.Port)
		if !svrOk && utils.PortCheck(req.Port) == false {
			//发送websocket 推送消息
			global.GQEQUE_MESSAGE_DB.Enqueue(innerbean.OpResultMessageInfo{
				BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "提示信息", Server: global.GWAF_CUSTOM_SERVER_NAME},
				Msg:             "端口被其他应用占用不能使用，如已安装 Nginx、宝塔或小皮面板等，请在 SamWaf「系统管理 - 一键修改」中调整 Web 端口",
				Success:         "true",
			})
			req.START_STATUS = 1 //设置成不能启动
		}
		err = wafHostService.ModifyApi(req)
		wafAccessAuditService.WriteStaticRootChange(staticTarget, staticChk, err)
		if err != nil {
			response.FailWithMessage("编辑发生错误", c)
		} else {
			// 健康检测配置或后端目标/负载均衡模式变化时重置该站点的健康状态缓存
			if wafHostOld.HealthyJSON != req.HealthyJSON ||
				wafHostOld.Remote_ip != req.Remote_ip ||
				wafHostOld.Remote_port != req.Remote_port ||
				wafHostOld.IsEnableLoadBalance != req.IsEnableLoadBalance {
				wafenginecore.CleanupHostHealthStatus(req.CODE)
			}
			w.NotifyWaf(req.CODE, wafHostOld)
			response.OkWithMessage("编辑成功", c)
		}

	} else {
		response.FailWithMessage("解析失败", c)
	}
}

// ModifyGuardStatusApi 修改主机防御状态
// @Summary      修改主机防御状态
// @Description  开启或关闭指定主机的WAF防御
// @Tags         网站防护-主机管理
// @Accept       json
// @Produce      json
// @Param        code          query     string  true  "主机唯一编码"
// @Param        guard_status  query     int     true  "防御状态 1开启 0关闭"
// @Success      200   {object}  response.Response  "状态更新成功"
// @Security     ApiKeyAuth
// @Router       /wafhost/host/guardstatus [get]
func (w *WafHostAPi) ModifyGuardStatusApi(c *gin.Context) {
	var req request.WafHostGuardStatusReq
	err := c.ShouldBind(&req)
	if err == nil {
		err = wafHostService.ModifyGuardStatusApi(req)
		if err != nil {
			response.FailWithMessage("更新状态发生错误", c)
		} else {
			wafHost := wafHostService.GetDetailByCodeApi(req.CODE)
			//发送状态改变通知
			global.GWAF_CHAN_HOST <- wafHost
			response.OkWithMessage("状态更新成功", c)
		}

	} else {
		response.FailWithMessage("解析失败", c)
	}
}

// 修改批量修改防御状态的API
func (w *WafHostAPi) ModifyAllGuardStatusApi(c *gin.Context) {
	var req request.WafHostBatchGuardStatusReq
	err := c.ShouldBindJSON(&req)
	if err == nil {
		// 获取需要变更状态的主机（当前状态与目标状态不同的主机）
		hostsToUpdate := wafHostService.GetHostsByGuardStatus(1 - req.GUARD_STATUS)

		if len(hostsToUpdate) == 0 {
			// 如果没有需要更新的主机，直接返回成功
			message := "所有主机已经是"
			if req.GUARD_STATUS == 1 {
				message += "开启防御状态"
			} else {
				message += "关闭防御状态"
			}
			response.FailWithMessage(message, c)
			return
		}

		err = wafHostService.ModifyAllGuardStatusApi(req)
		if err != nil {
			response.FailWithMessage("批量更新防御状态发生错误", c)
			return
		} else {
			// 只通知需要变更状态的主机
			for _, host := range hostsToUpdate {
				// 更新主机的防御状态
				host.GUARD_STATUS = req.GUARD_STATUS
				global.GWAF_CHAN_HOST <- host
			}

			// 根据操作类型返回不同的成功消息
			message := "批量开启防御成功"
			if req.GUARD_STATUS == 0 {
				message = "批量关闭防御成功"
			}

			response.OkWithMessage(message, c)
		}
	} else {
		response.FailWithMessage("解析失败", c)
	}
}

// ModifyStartStatusApi 修改主机启动状态
// @Summary      修改主机启动状态
// @Description  启动或停止指定主机的监听服务
// @Tags         网站防护-主机管理
// @Accept       json
// @Produce      json
// @Param        code          query     string  true  "主机唯一编码"
// @Param        start_status  query     int     true  "启动状态 1启动 0停止"
// @Success      200   {object}  response.Response  "状态更新成功"
// @Security     ApiKeyAuth
// @Router       /wafhost/host/startstatus [get]
func (w *WafHostAPi) ModifyStartStatusApi(c *gin.Context) {
	var req request.WafHostStartStatusReq
	err := c.ShouldBind(&req)
	if err == nil {
		wafHostOld := wafHostService.GetDetailByCodeApi(req.CODE)

		_, svrOk := globalobj.GWAF_RUNTIME_OBJ_WAF_ENGINE.ServerOnline.Get(wafHostOld.Port)

		if req.START_STATUS == 0 && !svrOk && utils.PortCheck(wafHostOld.Port) == false {
			//发送websocket 推送消息
			global.GQEQUE_MESSAGE_DB.Enqueue(innerbean.OpResultMessageInfo{
				BaseMessageInfo: innerbean.BaseMessageInfo{OperaType: "提示信息", Server: global.GWAF_CUSTOM_SERVER_NAME},
				Msg:             "端口被其他应用占用不能使用，如已安装 Nginx、宝塔或小皮面板等，请在 SamWaf「系统管理 - 一键修改」中调整 Web 端口",
				Success:         "true",
			})
			response.FailWithMessage("端口被其他应用占用不能开启", c)
			return
		} else {
			err = wafHostService.ModifyStartStatusApi(req)
			if err != nil {
				response.FailWithMessage("更新状态发生错误", c)
			} else {
				//发送状态改变通知
				w.NotifyWaf(req.CODE, wafHostOld)
				response.OkWithMessage("状态更新成功", c)
			}
		}

	} else {
		response.FailWithMessage("解析失败", c)
	}
}

/*
*
通知到waf引擎实时生效
*/
// CheckPortsApi 保存前预检端口监听表
// @Summary      预检端口监听表
// @Description  校验端口监听表合法性并返回与其它站点的协议冲突明细（不落库）
// @Tags         网站防护-主机管理
// @Accept       json
// @Produce      json
// @Param        data  body      request.WafHostCheckPortsReq  true  "预检参数"
// @Success      200   {object}  response.Response  "检测完成"
// @Security     ApiKeyAuth
// @Router       /wafhost/host/checkports [post]
func (w *WafHostAPi) CheckPortsApi(c *gin.Context) {
	var req request.WafHostCheckPortsReq
	err := c.ShouldBindJSON(&req)
	if err != nil {
		response.FailWithMessage("解析失败", c)
		return
	}
	listens, verr := wafHostService.ValidatePortListensReq(req.PortListensJSON, req.Port, req.Ssl, req.AutoJumpHTTPS)
	if verr != nil {
		response.FailWithMessage(verr.Error(), c)
		return
	}
	conflicts := wafHostService.CheckPortListensConflict(req.CODE, listens)
	response.OkWithDetailed(gin.H{
		"conflicts": conflicts,
		"message":   waf_service.FormatListenConflicts(conflicts),
	}, "检测完成", c)
}

// GetPortOverviewApi 端口占用总览
// @Summary      端口占用总览
// @Description  全机端口→协议→占用站点汇总，含冲突标记与当前实际监听状态
// @Tags         网站防护-主机管理
// @Accept       json
// @Produce      json
// @Success      200  {object}  response.Response  "获取成功"
// @Security     ApiKeyAuth
// @Router       /wafhost/port/overview [get]
func (w *WafHostAPi) GetPortOverviewApi(c *gin.Context) {
	rows := wafHostService.GetPortOverviewApi()
	type overviewRow struct {
		waf_service.PortOverviewRow
		Online      bool   `json:"online"`       //该端口当前是否有监听
		ActiveProto string `json:"active_proto"` //实际生效协议（先加载者）
		ActiveIpv   string `json:"active_ipv"`   //实际生效IP版本
	}
	result := make([]overviewRow, 0, len(rows))
	for _, row := range rows {
		item := overviewRow{PortOverviewRow: row}
		if sr, ok := globalobj.GWAF_RUNTIME_OBJ_WAF_ENGINE.ServerOnline.Get(row.Port); ok {
			item.Online = true
			item.ActiveProto = sr.ServerType
			item.ActiveIpv = sr.IPVersion
			if item.ActiveIpv == "" {
				item.ActiveIpv = utils.ListenIPVBoth
			}
		}
		result = append(result, item)
	}
	response.OkWithDetailed(result, "获取成功", c)
}

func (w *WafHostAPi) NotifyWaf(hostCode string, oldHostInterface interface{}) {

	var hosts []model.Hosts
	global.GWAF_LOCAL_DB.Where("code = ? ", hostCode).Find(&hosts)
	var chanInfo = spec.ChanCommonHost{
		HostCode:   hostCode,
		Type:       enums.ChanTypeHost,
		Content:    hosts,
		OldContent: oldHostInterface,
	}
	global.GWAF_CHAN_MSG <- chanInfo
}

func (w *WafHostAPi) NotifyDelWaf(hosts model.Hosts) {
	//1.如果这个port里面没有了主机 那可以直接停掉服务
	//2.除了第一个情况之外的，把所有他的主机信息和关联信息都干掉

	var chanInfo = spec.ChanCommonHost{
		HostCode: hosts.Code,
		Type:     enums.ChanTypeDelHost,
		Content:  hosts,
	}
	global.GWAF_CHAN_MSG <- chanInfo
}
