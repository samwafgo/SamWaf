package api

import (
	"SamWaf/common/i18n"
	"SamWaf/global"
	"SamWaf/iplocation"
	"SamWaf/model/common/response"
	"SamWaf/model/request"
	"SamWaf/utils"
	"fmt"
	"io/ioutil"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/gin-gonic/gin"
)

type WafIPLocationApi struct {
}

// ipdbStatusResponse 在 DBStatus 基础上追加文件存在信息
type ipdbStatusResponse struct {
	iplocation.DBStatus
	FileExists map[string]bool `json:"file_exists"` // 磁盘上是否有用户上传的文件
	// BuiltinExists 该数据文件是否有内置数据兜底（随程序发布，无需上传）
	BuiltinExists map[string]bool `json:"builtin_exists"`
}

// IPDBConfigResp IP 数据库配置项响应
type IPDBConfigResp struct {
	Ipv4Source string `json:"ipv4_source"`
	Ipv4Format string `json:"ipv4_format"`
	Ipv6Source string `json:"ipv6_source"`
	Ipv6Format string `json:"ipv6_format"`
}

// IPDBConfigReq IP 数据库配置项保存入参
type IPDBConfigReq struct {
	Ipv4Source string `json:"ipv4_source"`
	Ipv4Format string `json:"ipv4_format"`
	Ipv6Source string `json:"ipv6_source"`
	Ipv6Format string `json:"ipv6_format"`
}

// ---- 内部 helpers ----

// applyIPConfig 原子地更新单个 IP 配置项：① 写 DB → ② 同步 global
func applyIPConfig(item, value string) error {
	if err := wafSystemConfigService.ModifyByItemApi(request.WafSystemConfigEditByItemReq{
		Item:  item,
		Value: value,
	}); err != nil {
		return err
	}
	switch item {
	case "ip_v4_source":
		global.GCONFIG_IP_V4_SOURCE = value
	case "ip_v6_source":
		global.GCONFIG_IP_V6_SOURCE = value
	case "ip_v4_format":
		global.GCONFIG_IP_V4_FORMAT = value
	case "ip_v6_format":
		global.GCONFIG_IP_V6_FORMAT = value
	}
	return nil
}

// getConfigOrDefault 从 sys_config 读取配置项，空值返回默认值
func getConfigOrDefault(item, def string) string {
	bean := wafSystemConfigService.GetDetailByItemApi(request.WafSystemConfigDetailByItemReq{Item: item})
	if bean.Value == "" {
		return def
	}
	return bean.Value
}

// sourceDataAvailable 检查指定 ip 类型与 source 的数据是否可用。
// 可用 = 磁盘上有上传的文件，或该来源有内置数据兜底（全新安装即属后者）。
func sourceDataAvailable(ipType, source, dataDir string) bool {
	var fileName string
	switch source {
	case "ip2region":
		if ipType == "ipv4" {
			fileName = "ip2region.xdb"
		} else {
			fileName = "ip2region_v6.xdb"
		}
	case "geolite2":
		fileName = "GeoLite2-Country.mmdb"
	case "ipdb":
		fileName = "iplocation.ipdb"
	default:
		return false
	}
	if _, err := os.Stat(filepath.Join(dataDir, fileName)); err == nil {
		return true
	}
	return iplocation.HasBuiltinSource(ipType, source)
}

// reloadManagerByCurrentConfig 根据 global 中当前的 source/format 重新加载 manager
// 所有 source 切换、配置变更、手动 reload 都应通过此函数集中处理。
// 实际加载逻辑收敛在 iplocation.Manager.ReloadFromConfig，与启动后置加载共用同一份实现。
func reloadManagerByCurrentConfig() error {
	if global.GIPLOCATION_MANAGER == nil {
		return nil
	}
	dataDir := filepath.Join(utils.GetCurrentDir(), "data")
	return global.GIPLOCATION_MANAGER.ReloadFromConfig(
		dataDir,
		global.GCONFIG_IP_V4_SOURCE, global.GCONFIG_IP_V6_SOURCE,
		global.GCONFIG_IP_V4_FORMAT, global.GCONFIG_IP_V6_FORMAT,
	)
}

// ---- API Handlers ----

// GetIPDBStatusApi 获取 IP 数据库状态
func (w *WafIPLocationApi) GetIPDBStatusApi(c *gin.Context) {
	if global.GIPLOCATION_MANAGER == nil {
		response.FailWithMessage("IP 数据库管理器未初始化", c)
		return
	}

	status := global.GIPLOCATION_MANAGER.GetStatus()

	dataDir := filepath.Join(utils.GetCurrentDir(), "data")

	// 获取 IPv4 文件创建时间
	var ipv4FilePath string
	switch status.IPv4Source {
	case "ip2region":
		ipv4FilePath = filepath.Join(dataDir, "ip2region.xdb")
	case "geolite2":
		ipv4FilePath = filepath.Join(dataDir, "GeoLite2-Country.mmdb")
	case "ipdb":
		ipv4FilePath = filepath.Join(dataDir, "iplocation.ipdb")
	}
	if ipv4FilePath != "" {
		if fileInfo, err := os.Stat(ipv4FilePath); err == nil {
			status.IPv4CreateTime = fileInfo.ModTime().Format("2006-01-02 15:04:05")
		}
	}

	// 获取 IPv6 文件创建时间
	var ipv6FilePath string
	switch status.IPv6Source {
	case "ip2region":
		ipv6FilePath = filepath.Join(dataDir, "ip2region_v6.xdb")
	case "geolite2":
		ipv6FilePath = filepath.Join(dataDir, "GeoLite2-Country.mmdb")
	case "ipdb":
		ipv6FilePath = filepath.Join(dataDir, "iplocation.ipdb")
	}
	if ipv6FilePath != "" {
		if fileInfo, err := os.Stat(ipv6FilePath); err == nil {
			status.IPv6CreateTime = fileInfo.ModTime().Format("2006-01-02 15:04:05")
		}
	}

	// 检查各数据库文件是否存在于磁盘
	checkFile := func(name string) bool {
		_, err := os.Stat(filepath.Join(dataDir, name))
		return err == nil
	}
	fileExists := map[string]bool{
		"ip2region_v4": checkFile("ip2region.xdb"),
		"ip2region_v6": checkFile("ip2region_v6.xdb"),
		"geolite2":     checkFile("GeoLite2-Country.mmdb"),
		"ipdb":         checkFile("iplocation.ipdb"),
	}
	// 磁盘无文件时哪些来源仍有内置数据可用（全新安装即走这里）
	builtinExists := map[string]bool{
		"ip2region_v4": iplocation.HasBuiltinFile("ip2region_v4"),
		"ip2region_v6": iplocation.HasBuiltinFile("ip2region_v6"),
		"geolite2":     iplocation.HasBuiltinFile("geolite2"),
		"ipdb":         iplocation.HasBuiltinFile("ipdb"),
	}

	response.OkWithDetailed(ipdbStatusResponse{
		DBStatus:      *status,
		FileExists:    fileExists,
		BuiltinExists: builtinExists,
	}, "获取成功", c)
}

// GetIPDBConfigApi 一次性读取 IP 数据库的 source/format 配置项
func (w *WafIPLocationApi) GetIPDBConfigApi(c *gin.Context) {
	resp := IPDBConfigResp{
		Ipv4Source: getConfigOrDefault("ip_v4_source", "ip2region"),
		Ipv4Format: getConfigOrDefault("ip_v4_format", "legacy"),
		Ipv6Source: getConfigOrDefault("ip_v6_source", "ip2region"),
		Ipv6Format: getConfigOrDefault("ip_v6_format", "opensource"),
	}
	response.OkWithDetailed(resp, "获取成功", c)
}

// SaveIPDBConfigApi 保存 IP 数据库配置，原子更新 DB+global 并重载 manager
func (w *WafIPLocationApi) SaveIPDBConfigApi(c *gin.Context) {
	var req IPDBConfigReq
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败: "+err.Error(), c)
		return
	}

	// 合法值校验
	validV4 := map[string]bool{"ip2region": true, "ipdb": true}
	validV6 := map[string]bool{"ip2region": true, "geolite2": true, "ipdb": true}
	if !validV4[req.Ipv4Source] {
		response.FailWithMessage("IPv4 数据源非法: "+req.Ipv4Source, c)
		return
	}
	if !validV6[req.Ipv6Source] {
		response.FailWithMessage("IPv6 数据源非法: "+req.Ipv6Source, c)
		return
	}

	// 数据可用性兜底校验（磁盘文件或内置数据）
	dataDir := filepath.Join(utils.GetCurrentDir(), "data")
	if !sourceDataAvailable("ipv4", req.Ipv4Source, dataDir) {
		response.FailWithMessage("IPv4 所选来源的数据库文件不存在，请先上传", c)
		return
	}
	if !sourceDataAvailable("ipv6", req.Ipv6Source, dataDir) {
		response.FailWithMessage("IPv6 所选来源的数据库文件不存在，请先上传", c)
		return
	}

	// 同步 DB + global
	if err := applyIPConfig("ip_v4_source", req.Ipv4Source); err != nil {
		response.FailWithMessage("保存 IPv4 数据源失败: "+err.Error(), c)
		return
	}
	if req.Ipv4Format != "" {
		if err := applyIPConfig("ip_v4_format", req.Ipv4Format); err != nil {
			response.FailWithMessage("保存 IPv4 字段格式失败: "+err.Error(), c)
			return
		}
	}
	if err := applyIPConfig("ip_v6_source", req.Ipv6Source); err != nil {
		response.FailWithMessage("保存 IPv6 数据源失败: "+err.Error(), c)
		return
	}
	if req.Ipv6Format != "" {
		if err := applyIPConfig("ip_v6_format", req.Ipv6Format); err != nil {
			response.FailWithMessage("保存 IPv6 字段格式失败: "+err.Error(), c)
			return
		}
	}

	// 按最新 source 重载 manager
	if err := reloadManagerByCurrentConfig(); err != nil {
		response.FailWithMessage("配置已保存但重载失败: "+err.Error(), c)
		return
	}

	response.OkWithMessage("配置已保存并生效", c)
}

// UploadIPDBFileApi 上传 IP 数据库文件
func (w *WafIPLocationApi) UploadIPDBFileApi(c *gin.Context) {
	// key 是界面上那张表的槽位标识。带了 key 就按槽位定义确定落盘文件名与允许后缀，
	// 不用再靠扩展名猜用户想传哪个库（.mmdb 到底是 IPv4 还是 IPv6 的，靠猜是猜不准的）。
	// 不带 key 时退回老的 type+扩展名逻辑，保证老前端/脚本还能用。
	slotKey := c.PostForm("key")
	ipType := c.PostForm("type")
	if slot, ok := iplocation.DatabaseByKey(slotKey); ok && ipType == "" {
		ipType = slot.UploadType
	}
	if ipType != "ipv4" && ipType != "ipv6" && ipType != "ipdb" {
		response.FailWithMessage("无效的类型参数，必须是 ipv4、ipv6 或 ipdb", c)
		return
	}

	file, err := c.FormFile("file")
	if err != nil {
		response.FailWithMessage("文件上传失败: "+err.Error(), c)
		return
	}

	ext := filepath.Ext(file.Filename)
	if ext != ".xdb" && ext != ".mmdb" && ext != ".ipdb" {
		response.FailWithMessage("不支持的文件类型，仅支持 .xdb、.mmdb 和 .ipdb 文件", c)
		return
	}
	// 带了 key 就用槽位声明的后缀严格卡一遍，别让用户把 mmdb 传进 ip2region 的槽
	if slot, ok := iplocation.DatabaseByKey(slotKey); ok && !strings.EqualFold(ext, slot.Accept) {
		response.FailWithMessage(fmt.Sprintf("【%s】只接受 %s 文件，请确认后重新上传", slot.Desc, slot.Accept), c)
		return
	}
	if ext == ".ipdb" && ipType != "ipdb" {
		response.FailWithMessage(".ipdb 文件请使用 type=ipdb 上传", c)
		return
	}
	if ext != ".ipdb" && ipType == "ipdb" {
		response.FailWithMessage("type=ipdb 仅支持 .ipdb 文件", c)
		return
	}

	dataDir := filepath.Join(utils.GetCurrentDir(), "data")
	if _, err := os.Stat(dataDir); os.IsNotExist(err) {
		if err = os.MkdirAll(dataDir, 0755); err != nil {
			response.FailWithMessage("创建数据目录失败: "+err.Error(), c)
			return
		}
	}

	// ipdb 双栈共用一个文件，独立处理
	if ext == ".ipdb" {
		finalPath := filepath.Join(dataDir, "iplocation.ipdb")
		tempPath := finalPath + ".tmp"

		if err = c.SaveUploadedFile(file, tempPath); err != nil {
			response.FailWithMessage("保存临时文件失败: "+err.Error(), c)
			return
		}

		if global.GIPLOCATION_MANAGER != nil {
			if err = global.GIPLOCATION_MANAGER.LoadIpdb(tempPath); err != nil {
				os.Remove(tempPath)
				response.FailWithMessage("加载 ipdb 数据库失败: "+err.Error(), c)
				return
			}
		}

		if err = os.Rename(tempPath, finalPath); err != nil {
			os.Remove(tempPath)
			response.FailWithMessage("替换文件失败: "+err.Error(), c)
			return
		}

		// 从最终路径重新加载，更新 manager 内部元数据
		if global.GIPLOCATION_MANAGER != nil {
			_ = global.GIPLOCATION_MANAGER.LoadIpdb(finalPath)
			global.GIPLOCATION_MANAGER.SetBothSourceIpdb()
			_ = applyIPConfig("ip_v4_source", "ipdb")
			_ = applyIPConfig("ip_v6_source", "ipdb")
		}

		response.OkWithMessage("ipdb 文件上传成功并已重新加载（IPv4+IPv6）", c)
		return
	}

	// xdb / mmdb 保存路径：优先按槽位定义取，退回老的 type+扩展名推断
	var finalPath string
	if slot, ok := iplocation.DatabaseByKey(slotKey); ok {
		finalPath = filepath.Join(dataDir, slot.FileName)
	} else if ipType == "ipv4" {
		if ext == ".xdb" {
			finalPath = filepath.Join(dataDir, "ip2region.xdb")
		} else {
			finalPath = filepath.Join(dataDir, "GeoLite2-Country.mmdb")
		}
	} else {
		if ext == ".xdb" {
			finalPath = filepath.Join(dataDir, "ip2region_v6.xdb")
		} else {
			finalPath = filepath.Join(dataDir, "GeoLite2-Country.mmdb")
		}
	}

	tempPath := finalPath + ".tmp"
	if err = c.SaveUploadedFile(file, tempPath); err != nil {
		response.FailWithMessage("保存临时文件失败: "+err.Error(), c)
		return
	}

	fileData, err := ioutil.ReadFile(tempPath)
	if err != nil {
		os.Remove(tempPath)
		response.FailWithMessage("读取文件失败: "+err.Error(), c)
		return
	}

	var autoFormatMsg string
	if global.GIPLOCATION_MANAGER != nil {
		var reloadErr error
		var sourceItem, sourceValue string
		if ipType == "ipv4" {
			if ext == ".xdb" {
				reloadErr = global.GIPLOCATION_MANAGER.LoadV4Ip2Region(fileData, iplocation.DBFormat(global.GCONFIG_IP_V4_FORMAT))
				sourceItem, sourceValue = "ip_v4_source", "ip2region"
			} else {
				reloadErr = global.GIPLOCATION_MANAGER.LoadV4GeoLite2(fileData)
				sourceItem, sourceValue = "ip_v4_source", "geolite2"
			}
		} else {
			if ext == ".xdb" {
				reloadErr = global.GIPLOCATION_MANAGER.LoadV6Ip2Region(fileData, iplocation.DBFormat(global.GCONFIG_IP_V6_FORMAT))
				sourceItem, sourceValue = "ip_v6_source", "ip2region"
			} else {
				reloadErr = global.GIPLOCATION_MANAGER.LoadV6GeoLite2(fileData)
				sourceItem, sourceValue = "ip_v6_source", "geolite2"
			}
		}

		if reloadErr != nil {
			os.Remove(tempPath)
			response.FailWithMessage("加载数据库失败: "+reloadErr.Error(), c)
			return
		}

		_ = applyIPConfig(sourceItem, sourceValue)

		// 若自动探测纠正了 xdb 的 legacy/opensource 格式，同步写回配置保持界面与运行时一致
		if ext == ".xdb" {
			st := global.GIPLOCATION_MANAGER.GetStatus()
			if ipType == "ipv4" && st.IPv4Format != "" && st.IPv4Format != global.GCONFIG_IP_V4_FORMAT {
				_ = applyIPConfig("ip_v4_format", st.IPv4Format)
				autoFormatMsg = "（已自动适配字段格式为 " + st.IPv4Format + "）"
			} else if ipType == "ipv6" && st.IPv6Format != "" && st.IPv6Format != global.GCONFIG_IP_V6_FORMAT {
				_ = applyIPConfig("ip_v6_format", st.IPv6Format)
				autoFormatMsg = "（已自动适配字段格式为 " + st.IPv6Format + "）"
			}
		}
	}

	if err = os.Rename(tempPath, finalPath); err != nil {
		os.Remove(tempPath)
		response.FailWithMessage("替换文件失败: "+err.Error(), c)
		return
	}

	response.OkWithMessage("文件上传成功并已重新加载"+autoFormatMsg, c)
}

// ReloadIPDBApi 重新加载 IP 数据库
func (w *WafIPLocationApi) ReloadIPDBApi(c *gin.Context) {
	if global.GIPLOCATION_MANAGER == nil {
		response.FailWithMessage("IP 数据库管理器未初始化", c)
		return
	}

	if err := reloadManagerByCurrentConfig(); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}

	response.OkWithMessage("数据库重新加载成功", c)
}

// CheckIPDBUpgradeApi 检查可在线下载的 IP 数据库
//
// 只有 ip2region 系列（Apache-2.0）能由 SamWaf 转发分发；GeoLite2 与 ipdb 受各自授权限制，
// 只能由用户自行获取后上传。
func (w *WafIPLocationApi) CheckIPDBUpgradeApi(c *gin.Context) {
	dataDir := filepath.Join(utils.GetCurrentDir(), "data")
	info, err := iplocation.CheckUpgrade(dataDir)
	localizeUpgradeInfo(utils.ResolveRequestLang(c), info)
	if err != nil {
		// 拿不到远端清单也要把本地状态回给前端（内网环境下这是常态），
		// 所以带着 info 一起返回，让界面能显示"本地已有哪些库"。
		response.OkWithDetailed(map[string]interface{}{
			"info":  info,
			"error": err.Error(),
		}, "获取远端升级信息失败，仅返回本地状态", c)
		return
	}
	response.OkWithDetailed(map[string]interface{}{"info": info}, "获取成功", c)
}

// ApplyIPDBUpgradeApi 启动下载指定的 IP 数据库（异步），下载完成后自动热加载
//
// IPv6 库约 35MB，慢网要几分钟，同步等会被网关掐断、用户也只能看个转圈。
// 这里立刻返回，前端轮询 GetIPDBUpgradeProgressApi 画进度条。
func (w *WafIPLocationApi) ApplyIPDBUpgradeApi(c *gin.Context) {
	var req struct {
		Key string `json:"key" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}
	dataDir := filepath.Join(utils.GetCurrentDir(), "data")
	onUpgraded := func(res iplocation.UpgradeResult) error {
		if res.Format != "" {
			switch res.Key {
			case "ip2region_v4":
				if err := applyIPConfig("ip_v4_format", string(res.Format)); err != nil {
					return err
				}
			case "ip2region_v6":
				if err := applyIPConfig("ip_v6_format", string(res.Format)); err != nil {
					return err
				}
			}
		}
		return reloadManagerByCurrentConfig()
	}
	if err := iplocation.StartUpgrade(dataDir, req.Key, onUpgraded); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithMessage("已开始下载", c)
}

// GetIPDBUpgradeProgressApi 查询当前下载进度，供前端轮询
func (w *WafIPLocationApi) GetIPDBUpgradeProgressApi(c *gin.Context) {
	response.OkWithDetailed(iplocation.GetProgress(), "获取成功", c)
}

// CancelIPDBUpgradeApi 取消正在进行的下载
//
// 官方源在部分网络下速度很差，用户等不下去时要能停，转而自己从 Gitee/GitHub 下好丢进 data 目录。
func (w *WafIPLocationApi) CancelIPDBUpgradeApi(c *gin.Context) {
	if err := iplocation.CancelUpgrade(); err != nil {
		response.FailWithMessage(err.Error(), c)
		return
	}
	response.OkWithMessage("已取消下载", c)
}

// localizeUpgradeInfo 在非中文请求下本地化升级信息里的文件描述与获取提示。
func localizeUpgradeInfo(lang string, info *iplocation.UpgradeInfo) {
	if info == nil || lang == utils.LangZH {
		return
	}
	for i := range info.Files {
		f := &info.Files[i]
		f.Desc = i18n.IPDatabaseDesc(lang, f.Key, f.Desc)
		f.ObtainHint = i18n.IPDatabaseHint(lang, f.Key, f.ObtainHint)
	}
}

func hasHanText(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Han, r) })
}

func localizeIPField(lang, raw string) string {
	if strings.TrimSpace(raw) == "内网IP" {
		return i18n.CountryName(lang, "LAN")
	}
	return i18n.PlaceholderLabel(lang, raw)
}

func localizeIPCountry(lang, country, code string, isPrivate bool) string {
	if lang == utils.LangZH {
		return country
	}
	switch {
	case isPrivate:
		return i18n.CountryName(lang, "LAN")
	case code != "":
		return i18n.CountryName(lang, code)
	}
	localized := localizeIPField(lang, country)
	if localized != country {
		return localized
	}
	if cc := i18n.CountryCodeFromName(country); cc != "" {
		return i18n.CountryName(lang, cc)
	}
	if hasHanText(country) {
		return i18n.KnownRegionLabel(lang, "未知")
	}
	return localized
}

// buildIPLookupResponse 组装 IP 查询测试接口的响应数据。
// zh_CN 保留库内原始国家名以兼容既有行为，其它语言按 ISO 代码/内网标记本地化。
func buildIPLookupResponse(lang, reqIP, ipType, usedSource, usedFormat string, result *iplocation.IPLocationResult, code string, isPrivate bool) map[string]interface{} {
	country := result.Country
	province, city, isp, region, district := result.Province, result.City, result.ISP, result.Region, result.District
	raw := fmt.Sprintf("%v", result.ToSlice())
	if lang != utils.LangZH {
		country = localizeIPCountry(lang, country, code, isPrivate)
		province = localizeIPField(lang, province)
		province = i18n.GeoDetailLabel(lang, province)
		city = localizeIPField(lang, city)
		city = i18n.GeoDetailLabel(lang, city)
		isp = localizeIPField(lang, isp)
		isp = i18n.GeoDetailLabel(lang, isp)
		region = localizeIPField(lang, region)
		region = i18n.GeoDetailLabel(lang, region)
		district = localizeIPField(lang, district)
		district = i18n.GeoDetailLabel(lang, district)
		localized := *result
		localized.Country, localized.Province, localized.City = country, province, city
		localized.ISP, localized.Region, localized.District = isp, region, district
		raw = fmt.Sprintf("%v", localized.ToSlice())
	}
	return map[string]interface{}{
		"ip":           reqIP,
		"ip_type":      ipType,
		"used_source":  usedSource,
		"used_format":  usedFormat, // 仅 ip2region 时有意义
		"country":      country,
		"country_code": code,
		"is_private":   isPrivate,
		"province":     province,
		"city":         city,
		"isp":          isp,
		"region":       region,
		"district":     district,
		"raw":          raw,
	}
}

func countryForManager(mgr *iplocation.Manager, ip string) (string, bool) {
	trimmed := strings.TrimSpace(ip)
	if _, err := netip.ParseAddr(trimmed); err != nil {
		return "", false
	}
	if iplocation.IsIntranetIP(trimmed) {
		return "", true
	}
	if mgr == nil {
		return "", false
	}
	return mgr.LookupCountryCode(trimmed), false
}

// TestIPLookupApi 测试 IP 查询
func (w *WafIPLocationApi) TestIPLookupApi(c *gin.Context) {
	var req struct {
		IP string `json:"ip" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		response.FailWithMessage("参数解析失败", c)
		return
	}

	mgr := iplocation.ActiveManager()
	if mgr == nil {
		mgr = global.GIPLOCATION_MANAGER
	}
	if mgr == nil {
		response.FailWithMessage("IP 数据库管理器未初始化", c)
		return
	}

	result := mgr.Lookup(req.IP)
	code, isPrivate := countryForManager(mgr, req.IP)

	// 识别 IP 类型 + 实际运行时使用的数据源/格式
	lang := utils.ResolveRequestLang(c)
	ipType, usedSource, usedFormat := "未知", "", ""
	if lang != utils.LangZH {
		ipType = i18n.KnownRegionLabel(lang, "未知")
	}
	st := mgr.GetStatus()
	if parsed := net.ParseIP(req.IP); parsed != nil {
		if parsed.To4() != nil {
			ipType = "IPv4"
			usedSource = st.IPv4Source
			usedFormat = st.IPv4Format
		} else {
			ipType = "IPv6"
			usedSource = st.IPv6Source
			usedFormat = st.IPv6Format
		}
	}

	resp := buildIPLookupResponse(
		lang,
		req.IP, ipType, usedSource, usedFormat,
		result,
		code, isPrivate,
	)

	response.OkWithDetailed(resp, "查询成功", c)
}
