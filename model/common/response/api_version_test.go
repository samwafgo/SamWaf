package response

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
)

const recommendRoute = "POST /api/v1/wafhost/anticcrule/threshold/recommend"

// injectChange 临时追加一条登记项并在用例结束后还原，避免影响其它用例。
func injectChange(t *testing.T, change apiVersionChange) {
	t.Helper()
	prior := apiVersionChanges
	apiVersionChanges = append(append([]apiVersionChange{}, prior...), change)
	resetAPIVersionCache()
	t.Cleanup(func() {
		apiVersionChanges = prior
		resetAPIVersionCache()
	})
}

func TestAPIVersionFromHeaderAcceptsValidDate(t *testing.T) {
	version, declared, err := APIVersionFromHeader("2026-01-15")
	if err != nil {
		t.Fatalf("合法日期被拒: %v", err)
	}
	if !declared || version != "2026-01-15" {
		t.Fatalf("declared=%v version=%q", declared, version)
	}
}

// 未携带版本头必须表现为「未声明」：这是存量调用方零改动的硬约束。
func TestAPIVersionFromHeaderEmptyMeansUndeclared(t *testing.T) {
	for _, raw := range []string{"", "   ", "\t"} {
		version, declared, err := APIVersionFromHeader(raw)
		if err != nil || declared || version != "" {
			t.Fatalf("raw=%q 应视为未声明，实际 declared=%v version=%q err=%v", raw, declared, version, err)
		}
	}
}

func TestAPIVersionFromHeaderRejectsMalformed(t *testing.T) {
	for _, raw := range []string{"2026-13-01", "2026/01/15", "20260115", "latest", "2026-1-5"} {
		if _, _, err := APIVersionFromHeader(raw); err == nil {
			t.Fatalf("非法版本 %q 未被拒绝", raw)
		}
	}
}

// 早于最早支持版本、晚于服务端最新版本的声明都说明客户端与服务端理解不一致，
// 必须明确失败而不是静默按另一个形状返回。
func TestAPIVersionFromHeaderRejectsOutOfRange(t *testing.T) {
	if _, _, err := APIVersionFromHeader("2022-01-01"); err == nil {
		t.Fatal("早于最早支持版本的声明未被拒绝")
	}
	if _, _, err := APIVersionFromHeader("2099-01-01"); err == nil {
		t.Fatal("晚于服务端最新版本的声明未被拒绝")
	}
}

// 未声明版本的请求不做任何改写，且必须原样返回同一个入参对象（热路径零拷贝）。
func TestApplyAPIVersionLeavesUndeclaredUntouched(t *testing.T) {
	type payload struct {
		Keep   string `json:"keep"`
		Remove string `json:"remove"`
	}
	in := payload{Keep: "a", Remove: "b"}

	out, err := ApplyAPIVersion(recommendRoute, "", false, in)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := out.(payload)
	if !ok || got != in {
		t.Fatalf("未声明版本不应改写响应: %#v", out)
	}
}

// 声明日期不早于全部登记日期时，改写链为空，同样不做序列化。
func TestApplyAPIVersionSkipsWhenNothingApplies(t *testing.T) {
	in := gin.H{"sample_hours": 1}

	out, err := ApplyAPIVersion(recommendRoute, LatestAPIVersion(), true, in)
	if err != nil {
		t.Fatal(err)
	}
	if _, isMap := out.(gin.H); !isMap {
		t.Fatalf("没有适用改写时应原样返回，实际类型 %T", out)
	}
}

// 真实登记项的核心语义：声明早于 2026-11-28 的调用方看不到分片扫描的内部诊断字段。
func TestRegisteredCCThresholdChangeStripsInternalFields(t *testing.T) {
	out, err := ApplyAPIVersion(recommendRoute, "2026-11-01", true, gin.H{
		"supported":    true,
		"days":         7,
		"sample_hours": 96,
		"truncated_by": "time_budget",
		"p99":          120,
	})
	if err != nil {
		t.Fatal(err)
	}
	obj, ok := out.(map[string]interface{})
	if !ok {
		t.Fatalf("改写后应是通用 JSON 对象，实际 %T", out)
	}
	for _, gone := range []string{"sample_hours", "truncated_by"} {
		if _, exists := obj[gone]; exists {
			t.Fatalf("%s 属于 2026-11-28 之后才有的字段，不应出现在旧版本响应里", gone)
		}
	}
	for _, kept := range []string{"supported", "days", "p99"} {
		if _, exists := obj[kept]; !exists {
			t.Fatalf("对外契约字段 %s 被误删", kept)
		}
	}
}

// 声明日期不早于该变更时，字段必须原样保留——否则等于对所有调用方无条件删字段。
func TestRegisteredCCThresholdChangeKeepsFieldsForNewerDate(t *testing.T) {
	out, err := ApplyAPIVersion(recommendRoute, "2026-12-01", true, gin.H{
		"sample_hours": 96,
		"truncated_by": "time_budget",
	})
	if err != nil {
		t.Fatal(err)
	}
	obj, _ := out.(gin.H)
	if _, exists := obj["sample_hours"]; !exists {
		t.Fatal("声明了新版本却仍被删字段")
	}
}

// 改写必须只作用于登记过的路由：同名字段出现在别的接口上不能被顺手删掉。
func TestApplyAPIVersionDoesNotTouchOtherRoutes(t *testing.T) {
	in := gin.H{"sample_hours": 1, "truncated_by": "rows"}

	out, err := ApplyAPIVersion("GET /api/v1/sysinfo/version", "2026-01-01", true, in)
	if err != nil {
		t.Fatal(err)
	}
	obj, isMap := out.(gin.H)
	if !isMap {
		t.Fatalf("未登记的路由不应改写，实际类型 %T", out)
	}
	if _, exists := obj["sample_hours"]; !exists {
		t.Fatal("未登记的路由被误改写")
	}
}

// 多条登记项必须按日期升序依次执行，不能受 map 迭代顺序影响。
func TestApplyAPIVersionAppliesChangesInDateOrder(t *testing.T) {
	appendLetter := func(letter string) func(interface{}) interface{} {
		return func(data interface{}) interface{} {
			obj, _ := asObject(data)
			obj["order"] = obj["order"].(string) + letter
			return obj
		}
	}
	injectChange(t, apiVersionChange{Date: "2026-05-01", Route: recommendRoute, Rewrite: appendLetter("C")})
	injectChange(t, apiVersionChange{Date: "2026-02-01", Route: recommendRoute, Rewrite: appendLetter("A")})
	injectChange(t, apiVersionChange{Date: "2026-09-01", Route: recommendRoute, Rewrite: appendLetter("D")})
	injectChange(t, apiVersionChange{Date: "2026-07-01", Route: recommendRoute, Rewrite: appendLetter("B")})

	out, err := ApplyAPIVersion(recommendRoute, "2026-01-01", true, map[string]interface{}{"order": ""})
	if err != nil {
		t.Fatal(err)
	}
	obj, _ := out.(map[string]interface{})
	// 升序：02(A) → 05(C) → 07(B) → 09(D)
	if obj["order"] != "ACBD" {
		t.Fatalf("改写顺序不是按日期升序: %q", obj["order"])
	}
}

// 登记表里写了未来日期意味着客户端可能拿到尚未实现的行为，属于登记错误；
// 此时必须退回最新行为，而不是执行这条改写。
func TestApplyAPIVersionFailsClosedOnFutureRegistration(t *testing.T) {
	injectChange(t, apiVersionChange{
		Date:    "2099-01-01",
		Route:   routeAll,
		Rewrite: func(data interface{}) interface{} { deleteKeys(data, "keep"); return data },
	})

	out, err := ApplyAPIVersion(recommendRoute, "2026-01-01", true, gin.H{"keep": "v"})
	if err == nil {
		t.Fatal("未来日期的登记项应被判定为登记错误")
	}
	if _, ok := out.(gin.H); !ok {
		t.Fatalf("登记错误时应原样返回，实际 %T", out)
	}
}

// 缺改写方法的登记项同样是登记错误：静默跳过会让客户端以为自己拿到了旧形状。
func TestApplyAPIVersionFailsClosedOnMissingRewrite(t *testing.T) {
	injectChange(t, apiVersionChange{Date: "2026-05-01", Route: recommendRoute})

	if _, err := ApplyAPIVersion(recommendRoute, "2026-01-01", true, gin.H{}); err == nil {
		t.Fatal("缺少改写方法的登记项应被判定为登记错误")
	}
}

// 改写只该改形状，不该动任何数字。雪花 ID 超过 2^53，
// 走默认的 interface{} 解码会被转成 float64 并丢掉末几位，重新序列化后 ID 就变了。
func TestRewritePreservesLargeIntegerPrecision(t *testing.T) {
	const snowflakeID = "7234567890123456789"

	raw := `{"id":"x","snow_id":` + snowflakeID + `,"nested":{"snow_id":` + snowflakeID + `},"list":[{"snow_id":` + snowflakeID + `}]}`
	var payload map[string]interface{}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&payload); err != nil {
		t.Fatal(err)
	}

	out, err := ApplyAPIVersion(recommendRoute, "2026-11-01", true, payload)
	if err != nil {
		t.Fatal(err)
	}
	rewritten, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rewritten), snowflakeID) {
		t.Fatalf("大整数在改写后失真: %s", rewritten)
	}
}

// 列表接口在某个日期之前没有逐条字段：改写必须只作用于列表项，不动外层结构。
func TestDeleteKeysFromItemsOnlyTouchesListItems(t *testing.T) {
	data := map[string]interface{}{
		"total":   float64(2),
		"summary": map[string]interface{}{"total": "outer"},
		"list": []interface{}{
			map[string]interface{}{"ip": "1.1.1.1", "risk": "high"},
			map[string]interface{}{"ip": "2.2.2.2", "risk": "low"},
		},
	}

	deleteKeysFromItems(data, "list", "risk")

	if data["summary"].(map[string]interface{})["total"] != "outer" {
		t.Fatal("外层同名字段被误删")
	}
	for _, item := range data["list"].([]interface{}) {
		entry := item.(map[string]interface{})
		if _, exists := entry["risk"]; exists {
			t.Fatal("列表项字段未被删除")
		}
		if entry["ip"] == nil {
			t.Fatal("列表项的无关字段被误删")
		}
	}
}

// 列表字段缺失、类型不符或整个响应是标量时不能 panic：
// 改写链会作用在所有声明了版本的响应上。
func TestDeleteKeysFromItemsToleratesUnexpectedShape(t *testing.T) {
	for _, data := range []interface{}{
		"not-an-object",
		map[string]interface{}{"list": "not-an-array"},
		map[string]interface{}{},
		nil,
	} {
		deleteKeysFromItems(data, "list", "x")
	}
}

// serveRouted 经真实 gin 路由渲染响应，让 c.FullPath() 有值。
// 直接 gin.CreateTestContext 拿不到路由模板，只能手填，测不到与路由的真实配合。
func serveRouted(t *testing.T, version string, openAPI bool, data interface{}) map[string]interface{} {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/v1/wafhost/anticcrule/threshold/recommend", func(c *gin.Context) {
		if openAPI {
			c.Set("is_openapi", true)
		}
		OkWithData(data, c)
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/wafhost/anticcrule/threshold/recommend", nil)
	if version != "" {
		req.Header.Set(HeaderAPIVersion, version)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	var resp Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("响应不是合法 JSON: %v，body=%s", err, rec.Body.String())
	}
	body, ok := resp.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("响应 data 不是对象: %#v", resp.Data)
	}
	return body
}

// 声明版本后响应头必须回显生效日期，供客户端确认双方理解一致。
func TestResultEchoesDeclaredVersion(t *testing.T) {
	c, rec := newCtx(t, "")
	c.Request.Header.Set(HeaderAPIVersion, "2026-02-01")

	OkWithData(map[string]string{"hello": "world"}, c)

	if got := rec.Header().Get(ResponseHeaderAPIVersion); got != "2026-02-01" {
		t.Fatalf("响应头未回显版本: %q", got)
	}
}

// 未声明版本时不得凭空造出响应头：存量客户端看到的响应必须逐字节一致。
func TestResultOmitsVersionHeaderWhenUndeclared(t *testing.T) {
	c, rec := newCtx(t, "")

	OkWithData(map[string]string{"hello": "world"}, c)

	if got := rec.Header().Get(ResponseHeaderAPIVersion); got != "" {
		t.Fatalf("未声明版本却回显了响应头: %q", got)
	}
}

// OpenAPI 走明文分支，版本改写同样必须生效——它是最可能被脚本长期钉住版本的入口，
// 而且明文分支下调用方也才有机会看到版本校验的失败原因。
func TestResultAppliesVersionToOpenApiPlainResponse(t *testing.T) {
	body := serveRouted(t, "2026-11-01", true, gin.H{
		"days":         7,
		"sample_hours": 96,
		"truncated_by": "time_budget",
	})

	if _, exists := body["sample_hours"]; exists {
		t.Fatalf("OpenAPI 明文响应未按版本回退: %v", body)
	}
	if body["days"] == nil {
		t.Fatalf("OpenAPI 明文响应丢了对外字段: %v", body)
	}
}

// latestAPIVersion 是文档与客户端看到的「服务端最新行为日期」，它必须不早于任何登记项，
// 否则声明 latestAPIVersion 的客户端仍会被套用一条改写，等于对外公布的版本号说谎。
func TestLatestVersionCoversAllRegisteredChanges(t *testing.T) {
	byRoute, allRoutes, err := apiVersionIndex()
	if err != nil {
		t.Fatalf("登记表校验失败: %v", err)
	}
	check := func(entries []apiVersionEntry) {
		for _, entry := range entries {
			if entry.date > LatestAPIVersion() {
				t.Errorf("登记项 %s %s 晚于最新版本 %s", entry.date, entry.route, LatestAPIVersion())
			}
		}
	}
	check(allRoutes)
	for _, entries := range byRoute {
		check(entries)
	}
}

// 每条登记项都必须能在 router/ 里找到对应路由：写错路径的登记项永远不会生效，
// 却会让人以为旧版本已经受保护。
func TestRegisteredChangesMatchRealRoutes(t *testing.T) {
	registered := registeredRouteKeys(t)
	for _, change := range apiVersionChanges {
		if change.Route == routeAll {
			continue
		}
		if !registered[change.Route] {
			t.Errorf("登记项路由 %q 在 router/ 中不存在", change.Route)
		}
	}
}
// registeredRouteKeys 从 router/ 源码里抽出 "METHOD /path"，与 route_policy 守护测试同一口径。
// response 包不依赖 router（会引入 cgo），所以直接读源码。
func registeredRouteKeys(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "router", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("router 目录不可读: %v", err)
	}
	keys := map[string]bool{}
	fset := token.NewFileSet()
	for _, file := range files {
		parsed, parseErr := parser.ParseFile(fset, file, nil, 0)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", file, parseErr)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "GET", "POST", "PUT", "DELETE", "PATCH":
			default:
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			path, unquoteErr := strconv.Unquote(lit.Value)
			if unquoteErr != nil {
				return true
			}
			keys[sel.Sel.Name+" "+path] = true
			return true
		})
	}
	return keys
}

// 版本索引缓存被所有请求共享，并发声明不同版本时不能读到半构造的索引。
// 这里配合 CI 的 -race 运行；本地无 cgo 时至少验证结果稳定。
func TestConcurrentVersionResolutionIsStable(t *testing.T) {
	versions := []string{"2026-01-01", "2026-11-01", "2026-12-01", "2026-11-28", "2022-09-22"}
	var wg sync.WaitGroup
	errs := make(chan string, 200)
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			version := versions[i%len(versions)]
			out, err := ApplyAPIVersion(recommendRoute, version, true, gin.H{
				"days":         7,
				"sample_hours": 96,
			})
			if err != nil {
				errs <- "unexpected error: " + err.Error()
				return
			}
			// 没有适用改写时原样返回入参类型，有改写时才转成通用 map——两种形态都要接受。
			var obj map[string]interface{}
			switch v := out.(type) {
			case map[string]interface{}:
				obj = v
			case gin.H:
				obj = v
			default:
				errs <- "unexpected type"
				return
			}
			// 早于登记日期的声明必须看不到该字段；不早于的必须看得到。
			_, has := obj["sample_hours"]
			want := version >= "2026-11-28"
			if has != want {
				errs <- "version " + version + " field presence mismatch"
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
}

// 握手接口返回明文，且发生在客户端声明版本之前；这里只保证不 panic 且不破坏载荷。
func TestOkWithPlainDataKeepsPayloadWithoutVersionHeader(t *testing.T) {
	c, rec := newCtx(t, "")

	OkWithPlainData(gin.H{"pub": "abc"}, c)

	var resp Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("握手响应不是合法 JSON: %v", err)
	}
	body, _ := resp.Data.(map[string]interface{})
	if body["pub"] != "abc" {
		t.Fatalf("握手载荷被破坏: %#v", resp.Data)
	}
	if strings.Contains(rec.Body.String(), "sample_hours") {
		t.Fatal("握手响应混入了无关字段")
	}
}
