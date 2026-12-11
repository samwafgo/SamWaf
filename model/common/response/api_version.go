package response

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// HeaderAPIVersion 是客户端声明目标 API 行为日期的请求头（Stripe-Version 的等价物）。
// 未携带时服务端按最新行为响应，与引入该能力之前完全一致。
const HeaderAPIVersion = "X-SamWaf-Api-Version"

// ResponseHeaderAPIVersion 是服务端回显的最终生效日期，方便调用方在日志里自查。
const ResponseHeaderAPIVersion = "X-SamWaf-Api-Version"

// APIVersionLayout 是日期化版本号的唯一合法格式（Stripe 口径：YYYY-MM-DD）。
const APIVersionLayout = "2006-01-02"

// apiVersionFloor 是最早可声明的行为日期。选 SamWaf 首个提交日：合法调用方都晚于它，
// 早于它的声明只可能是写错，明确拒绝好过静默按最早行为处理。
const apiVersionFloor = "2022-09-22"

// latestAPIVersion 是当前代码实现的行为对应的日期。新增破坏性响应变更时同步前移。
const latestAPIVersion = "2026-12-11"

// apiVersionChange 是「某个接口在某天起响应形状不同」的登记项。
type apiVersionChange struct {
	// Date 是变更上线的日期；声明早于该日期的客户端会套用这条改写。
	Date string
	// Route 与 middleware 路由策略表同口径（"METHOD /path"，见 requestRouteKey）。
	// 空串表示作用于全部接口。
	Route string
	// Rewrite 把响应改回 Date 之前的形状。入参是 JSON 通用结构
	// （map[string]interface{} / []interface{}），返回值同样。
	Rewrite func(data interface{}) interface{}
}

const routeAll = ""

// apiVersionChanges 登记「响应形状随声明日期不同」的变更。
//
// 语义与 Stripe 一致：声明日期 D 的客户端会依次执行所有满足 Date > D 的改写，
// 让响应回到 D 那天的形状；未声明版本的调用方永远看到最新形状。
//
// 需要登记的只有两类：
//  1. 破坏性变更（删字段、改字段名、改类型或含义）——不登记就等于对所有钉版客户端食言；
//  2. 新增但属于服务端实现细节的字段（内部诊断量、耗时统计等）——它们不该进入对外契约，
//     钉版客户端拿到的响应里就不该出现。
//
// 纯新增的对外字段不登记：那属于向后兼容变更，所有版本都可见。
var apiVersionChanges = []apiVersionChange{
	{
		// 2026-11-28 (#1091) 推荐 CC 阈值改为带耗时预算的分片扫描，
		// 响应新增了内部诊断字段：覆盖小时数与截断原因。
		// 它们描述的是服务端这次扫描的实现细节，不属于对外契约，
		// 因此只回退给「已声明早于该日行为」的调用方。
		Date:  "2026-11-28",
		Route: "POST /api/v1/wafhost/anticcrule/threshold/recommend",
		Rewrite: func(data interface{}) interface{} {
			deleteKeys(data, "sample_hours", "truncated_by")
			return data
		},
	},
}

type apiVersionEntry struct {
	date    string
	route   string
	rewrite func(interface{}) interface{}
}

var (
	apiVersionCacheMu    sync.RWMutex
	apiVersionByRoute    map[string][]apiVersionEntry
	apiVersionAllRoutes  []apiVersionEntry
	apiVersionCacheErr   error
	apiVersionCacheReady bool
)

// resetAPIVersionCache 在登记表变化后让索引缓存失效。
// 生产代码只在包初始化阶段读取登记表；测试注入用例后需要调用它刷新。
func resetAPIVersionCache() {
	apiVersionCacheMu.Lock()
	defer apiVersionCacheMu.Unlock()
	apiVersionByRoute = nil
	apiVersionAllRoutes = nil
	apiVersionCacheErr = nil
	apiVersionCacheReady = false
}

// buildAPIVersionIndex 校验登记表并建索引：按路由分组，组内按日期升序。
// 校验失败时返回错误而不是部分结果——登记表写错说明服务端无法保证
// 声明了版本的客户端拿到正确形状，此时调用方应退回最新行为。
func buildAPIVersionIndex() (map[string][]apiVersionEntry, []apiVersionEntry, error) {
	byRoute := make(map[string][]apiVersionEntry, len(apiVersionChanges))
	var allRoutes []apiVersionEntry
	for _, change := range apiVersionChanges {
		parsed, err := time.Parse(APIVersionLayout, change.Date)
		if err != nil {
			return nil, nil, fmt.Errorf("API 版本登记表含非法日期 %q", change.Date)
		}
		date := parsed.Format(APIVersionLayout)
		if date > latestAPIVersion {
			return nil, nil, fmt.Errorf("API 版本登记表日期 %q 晚于服务端最新版本 %q", date, latestAPIVersion)
		}
		if change.Rewrite == nil {
			return nil, nil, fmt.Errorf("API 版本登记表 %s %s 缺少改写方法", date, change.Route)
		}
		entry := apiVersionEntry{date: date, route: change.Route, rewrite: change.Rewrite}
		if change.Route == routeAll {
			allRoutes = append(allRoutes, entry)
			continue
		}
		byRoute[change.Route] = append(byRoute[change.Route], entry)
	}
	sortEntries := func(entries []apiVersionEntry) {
		sort.Slice(entries, func(i, j int) bool { return entries[i].date < entries[j].date })
	}
	for _, entries := range byRoute {
		sortEntries(entries)
	}
	sortEntries(allRoutes)
	return byRoute, allRoutes, nil
}

func apiVersionIndex() (map[string][]apiVersionEntry, []apiVersionEntry, error) {
	apiVersionCacheMu.RLock()
	if apiVersionCacheReady {
		byRoute, allRoutes, err := apiVersionByRoute, apiVersionAllRoutes, apiVersionCacheErr
		apiVersionCacheMu.RUnlock()
		return byRoute, allRoutes, err
	}
	apiVersionCacheMu.RUnlock()

	apiVersionCacheMu.Lock()
	defer apiVersionCacheMu.Unlock()
	if apiVersionCacheReady {
		return apiVersionByRoute, apiVersionAllRoutes, apiVersionCacheErr
	}
	byRoute, allRoutes, err := buildAPIVersionIndex()
	apiVersionByRoute, apiVersionAllRoutes = byRoute, allRoutes
	apiVersionCacheErr = err
	apiVersionCacheReady = true
	return byRoute, allRoutes, apiVersionCacheErr
}

// APIVersionFromHeader 解析客户端声明的版本头。
// declared 为 false 表示未声明（空串），按最新行为处理；err 非空表示声明非法。
func APIVersionFromHeader(raw string) (version string, declared bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false, nil
	}
	parsed, parseErr := time.Parse(APIVersionLayout, trimmed)
	if parseErr != nil {
		return "", true, fmt.Errorf("API 版本格式错误，应为 YYYY-MM-DD: %q", trimmed)
	}
	normalized := parsed.Format(APIVersionLayout)
	if normalized < apiVersionFloor {
		return "", true, fmt.Errorf("API 版本 %s 早于最早支持版本 %s", normalized, apiVersionFloor)
	}
	if normalized > latestAPIVersion {
		return "", true, fmt.Errorf("API 版本 %s 晚于服务端最新版本 %s", normalized, latestAPIVersion)
	}
	return normalized, true, nil
}

// LatestAPIVersion 返回服务端当前实现的行为日期，供文档与测试断言。
func LatestAPIVersion() string { return latestAPIVersion }

// ApplyAPIVersion 把响应数据回退到客户端声明的行为日期。
// route 取 gin 的 c.FullPath()，为空则只应用全局登记项。
//
// 未声明版本或该路由没有适用改写时原样返回入参，热路径上不做任何序列化。
// 有适用改写时先 JSON 往返成通用结构再逐条改写：改写函数因此不必知道原始 Go 类型。
func ApplyAPIVersion(route, version string, declared bool, data interface{}) (interface{}, error) {
	if !declared {
		return data, nil
	}
	byRoute, allRoutes, err := apiVersionIndex()
	if err != nil {
		return data, err
	}
	applicable := make([]apiVersionEntry, 0, 4)
	for _, entry := range allRoutes {
		if entry.date > version {
			applicable = append(applicable, entry)
		}
	}
	for _, entry := range byRoute[route] {
		if entry.date > version {
			applicable = append(applicable, entry)
		}
	}
	if len(applicable) == 0 {
		return data, nil
	}
	sort.SliceStable(applicable, func(i, j int) bool { return applicable[i].date < applicable[j].date })

	generic, err := toGenericJSON(data)
	if err != nil {
		return data, err
	}
	for _, entry := range applicable {
		generic = entry.rewrite(generic)
	}
	return generic, nil
}

// rewriteForDeclaredVersion 是 Result/OkWithPlainData 共用的入口：
// 解析版本头、按需回退响应结构、回显生效日期。
//
// 版本头是可选能力：格式错误时按最新行为处理（middleware.APIVersion 会先给出明确失败），
// 这里不能因为一个可选头把请求本身打回。改写失败同理——宁可返回最新形状，
// 也不能让声明了版本的客户端收到空响应。
func rewriteForDeclaredVersion(c *gin.Context, data interface{}) interface{} {
	if c == nil || c.Request == nil {
		return data
	}
	version, declared, err := APIVersionFromHeader(c.Request.Header.Get(HeaderAPIVersion))
	if err != nil || !declared {
		return data
	}
	rewritten, rewriteErr := ApplyAPIVersion(requestRouteKey(c), version, true, data)
	if rewriteErr != nil {
		return data
	}
	c.Header(ResponseHeaderAPIVersion, version)
	return rewritten
}

// requestRouteKey 用与 middleware/route_policy.go 相同的口径标识路由：
// "METHOD /path"。c.FullPath() 只给路径模板，不带方法。
func requestRouteKey(c *gin.Context) string {
	if c == nil || c.Request == nil {
		return ""
	}
	fullPath := c.FullPath()
	if fullPath == "" {
		return ""
	}
	return c.Request.Method + " " + fullPath
}
