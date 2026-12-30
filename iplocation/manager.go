package iplocation

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ipipdotnet/ipdb-go"
	"github.com/lionsoul2014/ip2region/binding/golang/xdb"
	"github.com/oschwald/geoip2-golang"
)

// Manager IP 地理位置查询管理器
type Manager struct {
	mu sync.RWMutex

	// IPv4 后端
	v4Source     DBSource
	v4Format     DBFormat
	v4Searcher   *xdb.Searcher  // ip2region IPv4 (buffer 模式)
	v4GeoReader  *geoip2.Reader // GeoLite2 (备选)
	v4LoadTime   time.Time
	v4FileSize   int64
	v4CreateTime time.Time // 文件创建时间
	v4Builtin    bool      // 当前 IPv4 后端是否来自内置数据（非磁盘文件）

	// IPv6 后端
	v6Source     DBSource
	v6Format     DBFormat
	v6Searcher   *xdb.Searcher  // ip2region IPv6
	v6GeoReader  *geoip2.Reader // GeoLite2-Country (默认)
	v6LoadTime   time.Time
	v6FileSize   int64
	v6CreateTime time.Time // 文件创建时间
	v6Builtin    bool      // 当前 IPv6 后端是否来自内置数据（非磁盘文件）

	// ipdb 后端（IPv4+IPv6 共用同一个文件）
	ipdbReader     *ipdb.City
	ipdbLoadTime   time.Time
	ipdbFileSize   int64
	ipdbCreateTime time.Time
}

// NewManager 创建新的 IP 地理位置查询管理器
func NewManager() *Manager {
	return &Manager{
		v4Source: SourceIp2Region,
		v4Format: FormatLegacy,
		v6Source: SourceGeoLite2,
		v6Format: FormatOpenSource,
	}
}

// IsIntranetIP 判断 IP 是否属于私网、回环、链路本地或非公网保留地址段。
func IsIntranetIP(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	return isIntranetAddr(addr)
}

func isIntranetAddr(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return true
	}
	for _, prefix := range nonGeographicPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// Lookup 查询 IP 地理位置信息，自动判断 IPv4/IPv6
func (m *Manager) Lookup(ipStr string) *IPLocationResult {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return &IPLocationResult{Country: "无效IP", Unresolved: true}
	}

	// 内网/回环/保留地址统一归为"内网"，避免不同数据源返回 "Reserved" / "局域网" / "" 等不一致的值
	if isIntranetAddr(addr) {
		return &IPLocationResult{
			Country:  "内网",
			Province: "内网",
			City:     "内网",
		}
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	addr = addr.WithZone("").Unmap()
	ip := net.IP(addr.AsSlice())
	if addr.Is4() {
		return m.lookupV4(ip)
	}
	return m.lookupV6(ip)
}

// Search mutates the searcher's I/O counter even in buffer mode. Copying its
// state keeps the counter local while sharing the read-only database bytes.
func searchXDB(searcher *xdb.Searcher, ip []byte) (string, error) {
	local := *searcher
	return local.Search(ip)
}

// sanitizeLookupISP 防止 ISO 国家码落入 ISP 字段（某些冲突格式的 5 字段 xdb 被按 legacy 解析时会出现）。
func sanitizeLookupISP(country, isp string) string {
	code := assignedCountryCode(isp)
	if code == "" {
		return isp
	}
	if NormalizeCountryCode(country) == code {
		return ""
	}
	return isp
}

// lookupV4 查询 IPv4 地址
func (m *Manager) lookupV4(ip net.IP) *IPLocationResult {
	if m.v4Source == SourceIp2Region && m.v4Searcher != nil {
		region, err := searchXDB(m.v4Searcher, ip)
		if err != nil {
			return &IPLocationResult{Country: "查询失败", Unresolved: true}
		}
		if region == "" {
			return &IPLocationResult{Country: "未知"}
		}
		res := ParseRegion(region, m.v4Format)
		res.ISP = sanitizeLookupISP(res.Country, res.ISP)
		return res
	} else if m.v4Source == SourceGeoLite2 && m.v4GeoReader != nil {
		record, err := m.v4GeoReader.Country(ip)
		if err != nil {
			return &IPLocationResult{Country: "查询失败", Unresolved: true}
		}
		countryName := record.Country.Names["zh-CN"]
		if countryName == "" {
			countryName = record.Country.Names["en"]
		}
		return &IPLocationResult{Country: countryName}
	} else if m.v4Source == SourceIpdb && m.ipdbReader != nil {
		info, err := m.ipdbReader.FindMap(ip.String(), "CN")
		if err != nil {
			return &IPLocationResult{Country: "查询失败", Unresolved: true}
		}
		res := parseIpdbMap(info)
		if isIntranetLabel(res.Country) {
			return &IPLocationResult{Country: "内网", Province: "内网", City: "内网"}
		}
		return res
	}

	return &IPLocationResult{Country: "未配置", Unresolved: true}
}

// lookupV6 查询 IPv6 地址
func (m *Manager) lookupV6(ip net.IP) *IPLocationResult {
	// IPv6 侧要留意：GeoLite2 去内嵌后，配置仍是 geolite2 但磁盘没有 mmdb 的老用户，
	// ReloadFromConfig 会把 v6Source 运行时降级成 ip2region；若连 ip2region_v6.xdb 也没有，
	// 就会落到最后的 Unresolved 分支，由调用方放行，而不是返回一个会被规则误判的国家名。
	if m.v6Source == SourceIp2Region && m.v6Searcher != nil {
		region, err := searchXDB(m.v6Searcher, ip)
		if err != nil {
			return &IPLocationResult{Country: "查询失败", Unresolved: true}
		}
		if region == "" {
			return &IPLocationResult{Country: "未知"}
		}
		res := ParseRegion(region, m.v6Format)
		res.ISP = sanitizeLookupISP(res.Country, res.ISP)
		return res
	} else if m.v6Source == SourceGeoLite2 && m.v6GeoReader != nil {
		record, err := m.v6GeoReader.Country(ip)
		if err != nil {
			return &IPLocationResult{Country: "查询失败", Unresolved: true}
		}
		countryName := record.Country.Names["zh-CN"]
		if countryName == "" {
			countryName = record.Country.Names["en"]
		}
		if countryName == "" {
			countryName = "内网"
		}
		return &IPLocationResult{Country: countryName}
	} else if m.v6Source == SourceIpdb && m.ipdbReader != nil {
		info, err := m.ipdbReader.FindMap(ip.String(), "CN")
		if err != nil {
			return &IPLocationResult{Country: "查询失败", Unresolved: true}
		}
		res := parseIpdbMap(info)
		if isIntranetLabel(res.Country) {
			return &IPLocationResult{Country: "内网", Province: "内网", City: "内网"}
		}
		return res
	}

	return &IPLocationResult{Country: "未配置", Unresolved: true}
}

const xdbIndexStart = xdb.HeaderInfoLength + xdb.VectorIndexRows*xdb.VectorIndexCols*xdb.VectorIndexSize

func newXDBSearcher(version *xdb.Version, data []byte) (*xdb.Searcher, error) {
	if len(data) < xdbIndexStart+version.SegmentIndexSize {
		return nil, fmt.Errorf("XDB 文件长度不足")
	}
	header, err := xdb.NewHeader(data[:xdb.HeaderInfoLength])
	if err != nil {
		return nil, err
	}
	actual, err := xdb.VersionFromHeader(header)
	if err != nil {
		return nil, err
	}
	if actual.Id != version.Id {
		return nil, fmt.Errorf("XDB 地址类型为 %s，需要 %s", actual.Name, version.Name)
	}
	start, end, width := uint64(header.StartIndexPtr), uint64(header.EndIndexPtr), uint64(version.SegmentIndexSize)
	if start < xdbIndexStart || end < start || end+width > uint64(len(data)) || (end-start)%width != 0 {
		return nil, fmt.Errorf("XDB 索引范围无效")
	}
	return xdb.NewWithBuffer(version, data)
}

// LoadV4Ip2Region 加载 IPv4 ip2region 数据库
func (m *Manager) LoadV4Ip2Region(data []byte, format DBFormat) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	searcher, err := newXDBSearcher(xdb.IPv4, data)
	if err != nil {
		return fmt.Errorf("创建 IPv4 searcher 失败: %w", err)
	}
	if m.v4Searcher != nil {
		m.v4Searcher.Close()
	}

	m.v4Searcher = searcher
	m.v4Source = SourceIp2Region
	m.v4Format = ResolveXDBFormat(format, searcher, false)
	m.v4LoadTime = time.Now()
	m.v4FileSize = int64(len(data))
	m.v4CreateTime = time.Now() // 记录创建时间
	m.v4Builtin = false         // 内置来源由调用方随后 SetV4Builtin(true) 标记

	return nil
}

// LoadV4GeoLite2 加载 IPv4 GeoLite2 数据库
func (m *Manager) LoadV4GeoLite2(data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	// 关闭旧的 reader
	if m.v4GeoReader != nil {
		m.v4GeoReader.Close()
		m.v4GeoReader = nil
	}

	// 创建新的 reader
	reader, err := geoip2.FromBytes(data)
	if err != nil {
		return fmt.Errorf("创建 IPv4 GeoLite2 reader 失败: %w", err)
	}

	m.v4GeoReader = reader
	m.v4Source = SourceGeoLite2
	m.v4LoadTime = time.Now()
	m.v4FileSize = int64(len(data))
	m.v4CreateTime = time.Now() // 记录创建时间
	m.v4Builtin = false

	return nil
}

// LoadV6Ip2Region 加载 IPv6 ip2region 数据库
func (m *Manager) LoadV6Ip2Region(data []byte, format DBFormat) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	searcher, err := newXDBSearcher(xdb.IPv6, data)
	if err != nil {
		return fmt.Errorf("创建 IPv6 searcher 失败: %w", err)
	}
	if m.v6Searcher != nil {
		m.v6Searcher.Close()
	}

	m.v6Searcher = searcher
	m.v6Source = SourceIp2Region
	m.v6Format = ResolveXDBFormat(format, searcher, true)
	m.v6LoadTime = time.Now()
	m.v6FileSize = int64(len(data))
	m.v6CreateTime = time.Now() // 记录创建时间
	m.v6Builtin = false

	return nil
}

// LoadV6GeoLite2 加载 IPv6 GeoLite2 数据库
func (m *Manager) LoadV6GeoLite2(data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	// 关闭旧的 reader
	if m.v6GeoReader != nil {
		m.v6GeoReader.Close()
		m.v6GeoReader = nil
	}

	// 创建新的 reader
	reader, err := geoip2.FromBytes(data)
	if err != nil {
		return fmt.Errorf("创建 IPv6 GeoLite2 reader 失败: %w", err)
	}

	m.v6GeoReader = reader
	m.v6Source = SourceGeoLite2
	m.v6LoadTime = time.Now()
	m.v6FileSize = int64(len(data))
	m.v6CreateTime = time.Now() // 记录创建时间
	m.v6Builtin = false

	return nil
}

// LoadIpdb 加载 ipdb 数据库（ipdb 支持 IPv4+IPv6，共用同一文件）
func (m *Manager) LoadIpdb(filePath string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	reader, err := ipdb.NewCity(filePath)
	if err != nil {
		return fmt.Errorf("创建 ipdb reader 失败: %w", err)
	}
	m.ipdbReader = reader
	m.ipdbLoadTime = time.Now()
	if fi, err2 := os.Stat(filePath); err2 == nil {
		m.ipdbFileSize = fi.Size()
		m.ipdbCreateTime = fi.ModTime()
	}
	return nil
}

// IsIpdbLoaded 返回 ipdb reader 是否已加载
func (m *Manager) IsIpdbLoaded() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.ipdbReader != nil
}

// SetV4Builtin 标记当前 IPv4 后端是否由内置数据加载。
// Load* 系列会先把标记重置为 false，内置加载后需显式调用本方法置 true。
func (m *Manager) SetV4Builtin(builtin bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.v4Builtin = builtin
}

// SetV6Builtin 标记当前 IPv6 后端是否由内置数据加载。
func (m *Manager) SetV6Builtin(builtin bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.v6Builtin = builtin
}

// ReloadV4 热加载 IPv4 数据库
func (m *Manager) ReloadV4(data []byte, source DBSource, format DBFormat) error {
	if source == SourceIp2Region {
		return m.LoadV4Ip2Region(data, format)
	} else if source == SourceGeoLite2 {
		return m.LoadV4GeoLite2(data)
	}
	return fmt.Errorf("未知的数据源: %s", source)
}

// ReloadV6 热加载 IPv6 数据库
func (m *Manager) ReloadV6(data []byte, source DBSource, format DBFormat) error {
	if source == SourceIp2Region {
		return m.LoadV6Ip2Region(data, format)
	} else if source == SourceGeoLite2 {
		return m.LoadV6GeoLite2(data)
	}
	return fmt.Errorf("未知的数据源: %s", source)
}

// GetStatus 获取当前数据库状态
func (m *Manager) GetStatus() *DBStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()

	status := &DBStatus{
		IPv4Source:   string(m.v4Source),
		IPv4Format:   string(m.v4Format),
		IPv4FileSize: m.v4FileSize,
		IPv4Builtin:  m.v4Builtin,
		IPv6Source:   string(m.v6Source),
		IPv6Format:   string(m.v6Format),
		IPv6FileSize: m.v6FileSize,
		IPv6Builtin:  m.v6Builtin,
	}

	// ipdb 来源使用 ipdb 的文件元数据覆盖对应槽位
	if m.v4Source == SourceIpdb {
		status.IPv4FileSize = m.ipdbFileSize
		if !m.ipdbLoadTime.IsZero() {
			status.IPv4LoadTime = m.ipdbLoadTime.Format("2006-01-02 15:04:05")
		}
		if !m.ipdbCreateTime.IsZero() {
			status.IPv4CreateTime = m.ipdbCreateTime.Format("2006-01-02 15:04:05")
		}
	} else {
		if !m.v4LoadTime.IsZero() {
			status.IPv4LoadTime = m.v4LoadTime.Format("2006-01-02 15:04:05")
		}
		if !m.v4CreateTime.IsZero() {
			status.IPv4CreateTime = m.v4CreateTime.Format("2006-01-02 15:04:05")
		}
	}

	if m.v6Source == SourceIpdb {
		status.IPv6FileSize = m.ipdbFileSize
		if !m.ipdbLoadTime.IsZero() {
			status.IPv6LoadTime = m.ipdbLoadTime.Format("2006-01-02 15:04:05")
		}
		if !m.ipdbCreateTime.IsZero() {
			status.IPv6CreateTime = m.ipdbCreateTime.Format("2006-01-02 15:04:05")
		}
	} else {
		if !m.v6LoadTime.IsZero() {
			status.IPv6LoadTime = m.v6LoadTime.Format("2006-01-02 15:04:05")
		}
		if !m.v6CreateTime.IsZero() {
			status.IPv6CreateTime = m.v6CreateTime.Format("2006-01-02 15:04:05")
		}
	}

	return status
}

// Close 关闭所有数据库连接
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.v4Searcher != nil {
		m.v4Searcher.Close()
		m.v4Searcher = nil
	}
	if m.v4GeoReader != nil {
		m.v4GeoReader.Close()
		m.v4GeoReader = nil
	}
	if m.v6Searcher != nil {
		m.v6Searcher.Close()
		m.v6Searcher = nil
	}
	if m.v6GeoReader != nil {
		m.v6GeoReader.Close()
		m.v6GeoReader = nil
	}
	// ipdb.City 无 Close 方法，置 nil 由 GC 回收
	m.ipdbReader = nil
}

// parseIpdbMap 将 ipdb FindMap 返回的字段映射转换为统一结果结构
func parseIpdbMap(info map[string]string) *IPLocationResult {
	get := func(k string) string { return info[k] }
	return &IPLocationResult{
		Country:  get("country_name"),
		Province: get("region_name"),
		City:     get("city_name"),
		ISP:      get("isp_domain"),
		Region:   get("continent_code"),
	}
}

// SetV4Source 设置 IPv4 数据源
func (m *Manager) SetV4Source(source DBSource) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.v4Source = source
}

// SetV6Source 设置 IPv6 数据源
func (m *Manager) SetV6Source(source DBSource) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.v6Source = source
}

// SetBothSourceIpdb 将 IPv4 和 IPv6 数据源同时设置为 ipdb
func (m *Manager) SetBothSourceIpdb() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.v4Source = SourceIpdb
	m.v6Source = SourceIpdb
	// ipdb 没有内置数据，只能来自上传的文件
	m.v4Builtin = false
	m.v6Builtin = false
}

// readDBFile 读取 dataDir 下的数据库文件，文件不存在或读取失败返回 nil。
func readDBFile(dataDir, name string) []byte {
	path := filepath.Join(dataDir, name)
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return data
}

// ReloadFromConfig 依据传入的 source/format 配置重载所有后端。
// 这是 manager 数据源加载的唯一入口：启动后置加载、API 保存、手动 reload 都走这里。
// format 仅对 ip2region 源有意义，geolite2/ipdb 忽略 format。
//
// 加载优先级：dataDir 下的磁盘文件 > 内置数据（仅 ip2region IPv4）> 同类型的其它可用来源。
//
// 注意 GeoLite2 自 v1.3.21 起不再随程序内置（MaxMind 商业再分发授权所限，见
// SamWafTechDoc/Plan/2026-08-11-GeoLite2去内嵌-实施计划.md）。因此配置写着 geolite2
// 但磁盘上没有 mmdb 的老用户，这里会做一次**运行时降级**：改用 ip2region 对应的库。
// 降级只发生在内存里，不回写 sys_config —— 用户之后把 mmdb 放回 data/ 就能自动恢复。
//
// 所有来源都不可用时跳过该项，让 lookup 走 Unresolved 分支，由调用方放行。
func (m *Manager) ReloadFromConfig(dataDir, v4Source, v6Source, v4Format, v6Format string) error {
	// ipdb 双栈共用，优先处理；ipdb 无内置数据，只能来自上传文件
	if v4Source == string(SourceIpdb) || v6Source == string(SourceIpdb) {
		ipdbPath := filepath.Join(dataDir, "iplocation.ipdb")
		if _, err := os.Stat(ipdbPath); err == nil {
			if err = m.LoadIpdb(ipdbPath); err != nil {
				return fmt.Errorf("重新加载 ipdb 数据库失败: %w", err)
			}
			m.SetBothSourceIpdb()
		}
	}

	// IPv4（非 ipdb 来源）
	loadV4Ip2Region := func() (bool, error) {
		data, builtin := readDBFile(dataDir, "ip2region.xdb"), false
		if data == nil {
			data, builtin = builtinIp2RegionV4, true
		}
		if len(data) == 0 {
			return false, nil
		}
		if err := m.LoadV4Ip2Region(data, DBFormat(v4Format)); err != nil {
			return false, fmt.Errorf("重新加载 IPv4 数据库失败: %w", err)
		}
		m.SetV4Builtin(builtin)
		return true, nil
	}

	switch v4Source {
	case string(SourceIp2Region):
		if _, err := loadV4Ip2Region(); err != nil {
			return err
		}
	case string(SourceGeoLite2):
		// GeoLite2 不再内置，只可能来自用户自己放进 data/ 的 mmdb
		if data := readDBFile(dataDir, "GeoLite2-Country.mmdb"); data != nil {
			if err := m.LoadV4GeoLite2(data); err != nil {
				return fmt.Errorf("重新加载 IPv4 数据库失败: %w", err)
			}
			m.SetV4Builtin(false)
		} else if _, err := loadV4Ip2Region(); err != nil {
			// 降级：IPv4 恒有内置 ip2region 兜底，不会出现完全没有地区数据的情况
			return err
		}
	}

	// IPv6（非 ipdb 来源）
	loadV6Ip2Region := func() error {
		// IPv6 的 ip2region 无内置数据，只能来自 data/ip2region_v6.xdb
		// （在线下载或用户自行从 Gitee/GitHub 下载放入）
		data := readDBFile(dataDir, "ip2region_v6.xdb")
		if data == nil {
			return nil
		}
		if err := m.LoadV6Ip2Region(data, DBFormat(v6Format)); err != nil {
			return fmt.Errorf("重新加载 IPv6 数据库失败: %w", err)
		}
		m.SetV6Builtin(false)
		return nil
	}

	switch v6Source {
	case string(SourceIp2Region):
		if err := loadV6Ip2Region(); err != nil {
			return err
		}
	case string(SourceGeoLite2):
		if data := readDBFile(dataDir, "GeoLite2-Country.mmdb"); data != nil {
			if err := m.LoadV6GeoLite2(data); err != nil {
				return fmt.Errorf("重新加载 IPv6 数据库失败: %w", err)
			}
			m.SetV6Builtin(false)
		} else if err := loadV6Ip2Region(); err != nil {
			// 降级：老用户配置还是 geolite2，但 mmdb 已不再内置，改吃 ip2region v6。
			// 两者都没有时静默跳过，lookupV6 走 Unresolved，由规则层放行。
			return err
		}
	}

	return nil
}

// SetV4Format 设置 IPv4 数据格式
func (m *Manager) SetV4Format(format DBFormat) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.v4Format = format
}

// SetV6Format 设置 IPv6 数据格式
func (m *Manager) SetV6Format(format DBFormat) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.v6Format = format
}
