package wafowasp

import (
	"SamWaf/common/httpbody"
	"SamWaf/common/zlog"
	"SamWaf/innerbean"
	"bytes"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

const (
	// maxRequestBodyBytes 限制直接从请求流读取的检测前缀大小（与 Coraza 默认 12.5MB/13MB 上限对齐）。
	maxRequestBodyBytes = 13 * 1024 * 1024
	// DefaultBodyInspectLimit 默认送入 Coraza 检测的请求体字节上限（1 MB），完整请求体仍原样回源。
	DefaultBodyInspectLimit = 1 << 20
	// BodyInspectUnlimited 显式不限制：全量送入 Coraza 检测（大文件将受 SecRequestBodyLimit 约束）。
	BodyInspectUnlimited = -1
)

// debugEnabled 是否开启 OWASP 详细日志（慢路径：采集全部 collection）。
// 本值由外部 bootstrap（例如 global.GWAF_LOG_DEBUG_ENABLE 变化时）通过 SetDebugEnabled 同步。
// 使用 atomic.Bool 避免与请求并发读的 race。
var debugEnabled atomic.Bool

// SetDebugEnabled 开启/关闭 OWASP 拦截详情的慢路径日志采集。
// 关闭时 handleInterruption 仅记录简短的 MatchedRules 信息，内存/CPU 友好。
func SetDebugEnabled(v bool) {
	debugEnabled.Store(v)
}

// IsDebugEnabled 返回当前是否开启详细日志。
func IsDebugEnabled() bool {
	return debugEnabled.Load()
}

// engineMode 当前引擎模式: "On" / "DetectionOnly" / "Off"。
// 由上层（main 启动、TuningSetApi、系统配置任务）通过 SetEngineMode 同步进来。
// Coraza 的 SecRuleEngine 指令已经负责实际拦截语义，这里只是让热路径能"知道"
// 当前是不是观察模式，以便命中而未拦截时用 INFO 记录"本该拦截"的日志。
var engineMode atomic.Value // string

// SetEngineMode 设置当前引擎工作模式。建议值："On" / "DetectionOnly" / "Off"。
// 空串按 "On" 处理。该值只影响 INFO 级的"观察模式本该拦截"日志，不改变 Coraza 实际行为。
func SetEngineMode(mode string) {
	mode = strings.TrimSpace(mode)
	if mode == "" {
		mode = "On"
	}
	engineMode.Store(mode)
}

// GetEngineMode 返回当前引擎工作模式，未设置时返回 "On"。
func GetEngineMode() string {
	if v := engineMode.Load(); v != nil {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return "On"
}

// bodyInspectLimit 限制送入 Coraza Phase 2 检测的请求体字节数。
// 0 = 默认（1 MB 截断检测，大文件完整透传）；>0 = 最多检测 N 字节；-1 = 显式不限制（全量送检）。
// 超出部分不送入 Coraza，但 r.Body 仍完整还原供下游代理使用。
// 由 TuningSetApi → ApplyTuning → SetBodyInspectLimit 同步。
var bodyInspectLimit atomic.Int64

// SetBodyInspectLimit 设置请求体检测字节上限（0 = 默认 1MB；-1 = 显式不限制；>0 = 指定字节数）。
func SetBodyInspectLimit(n int) {
	if n < BodyInspectUnlimited {
		n = 0
	}
	bodyInspectLimit.Store(int64(n))
}

// GetBodyInspectLimit 返回原始配置值（0 = 默认 1MB；-1 = 不限制；>0 = 指定字节数）。
func GetBodyInspectLimit() int64 {
	return bodyInspectLimit.Load()
}

// EffectiveBodyInspectLimit 返回实际生效的截断字节上限（0 表示显式不截断）。
func EffectiveBodyInspectLimit() int64 {
	v := bodyInspectLimit.Load()
	if v == BodyInspectUnlimited {
		return 0
	}
	if v <= 0 {
		return DefaultBodyInspectLimit
	}
	return v
}

// CustomLogger 自定义日志记录器，用于集成 zlog
type CustomLogger struct{}

func (l *CustomLogger) Error(msg string, fields map[string]interface{}) {
	zlog.Error(msg, fields)
}

type WafOWASP struct {
	IsActive bool       // 是否激活 WAF
	WAF      coraza.WAF // 对 Coraza WAF 实例的引用
	logger   *CustomLogger
}

// NewWafOWASP 创建新的 WAF 实例
func NewWafOWASP(isActive bool, currentDir string) *WafOWASP {
	cfg := coraza.NewWAFConfig().
		WithDirectivesFromFile(currentDir + "/data/owasp/coraza.conf").
		WithDirectivesFromFile(currentDir + "/data/owasp/coreruleset/crs-setup.conf").
		WithDirectivesFromFile(currentDir + "/data/owasp/coreruleset/rules/*.conf")

	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		zlog.Error("Failed to initialize WAF", map[string]interface{}{"error": err.Error()})
		return nil
	}

	logger := &CustomLogger{}

	return &WafOWASP{
		IsActive: isActive,
		WAF:      waf,
		logger:   logger,
	}
}

// ProcessRequest 处理 HTTP 请求。retainBody 登记回源完成后释放请求缓冲的操作。
func (w *WafOWASP) ProcessRequest(r *http.Request, weblog *innerbean.WebLog, retainBody func(func())) (bool, *types.Interruption, error) {
	if !w.IsActive || w.WAF == nil {
		return false, nil, nil
	}

	tx := w.WAF.NewTransaction()
	retained := false
	defer func() {
		if !retained {
			tx.Close()
		}
	}()
	if tx.IsRuleEngineOff() {
		return false, nil, nil
	}

	// 1. 处理连接信息
	if err := w.processConnection(tx, weblog, r); err != nil {
		return false, nil, fmt.Errorf("connection processing error: %v", err)
	}

	// 2. 处理请求行
	w.processRequestLine(tx, r)

	// 3. 处理请求头
	w.processRequestHeaders(tx, r)

	// 4. 检查请求头阶段的中断
	if it := tx.ProcessRequestHeaders(); it != nil {
		return w.handleInterruption(tx, it)
	}

	// 5. 处理请求体
	mediaType, mediaParams, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	isMultipart := mediaType == "multipart/form-data" && r.Header.Get("Content-Encoding") == ""
	bodyTruncated := false
	if isMultipart && tx.IsRequestBodyAccessible() && r.Body != nil && r.Body != http.NoBody {
		it, truncated, err := readMultipartBody(tx, r, mediaParams["boundary"], retainBody)
		if err != nil {
			return false, nil, fmt.Errorf("request body processing error: %w", err)
		}
		retained = true
		bodyTruncated = truncated
		if it != nil {
			return w.handleInterruption(tx, it)
		}
	} else if tx.IsRequestBodyAccessible() {
		truncated, err := w.processRequestBody(tx, r, weblog)
		if err != nil {
			return false, nil, fmt.Errorf("request body processing error: %w", err)
		}
		bodyTruncated = truncated
	}

	// 6. 检查请求体阶段的中断
	if it, err := tx.ProcessRequestBody(); err != nil {
		return false, nil, fmt.Errorf("request body processing error: %v", err)
	} else if it != nil {
		if bodyTruncated && isTruncationParseRule(it.RuleID, isMultipart) {
			zlog.Debug("OWASP truncation parse rule ignored", map[string]interface{}{
				"rule_id":   it.RuleID,
				"multipart": isMultipart,
				"method":    r.Method,
				"uri":       r.URL.RequestURI(),
			})
			return false, nil, nil
		}
		return w.handleInterruption(tx, it)
	}

	// 7. 检查最终的中断状态
	if tx.IsInterrupted() {
		if it := tx.Interruption(); it != nil {
			if bodyTruncated && isTruncationParseRule(it.RuleID, isMultipart) {
				zlog.Debug("OWASP truncation parse rule ignored", map[string]interface{}{
					"rule_id":   it.RuleID,
					"multipart": isMultipart,
					"method":    r.Method,
					"uri":       r.URL.RequestURI(),
				})
				return false, nil, nil
			}
			return w.handleInterruption(tx, it)
		}
		return true, nil, nil
	}

	// DetectionOnly 模式：Coraza 不会触发 disruptive action，tx.IsInterrupted 为 false。
	// 这里补一条 INFO 日志，告知管理员"本次若在 On 模式下会被拦截"，否则观察模式下用户看不到拦截痕迹。
	if GetEngineMode() == "DetectionOnly" {
		w.logDetectionOnlyWouldBlock(tx, r, weblog)
	}

	// 未拦截但 debug 模式打开：打出 Coraza 事务内所有 MatchedRules 和关键累计分，
	// 方便排查"真实访问没拦、沙盒能拦"这类差异（原因通常是：凑分规则未命中 / 阈值调太高 / 规则被禁用）。
	if debugEnabled.Load() {
		w.logNonInterruptTrace(tx)
	}

	return false, nil, nil
}

// logDetectionOnlyWouldBlock 观察模式下记录"本该被拦截"的请求。
//
// 判定条件：blocking_inbound_anomaly_score >= inbound_anomaly_score_threshold。
// 即：按当前 blocking_paranoia 口径累积的 PL 分数已经达到了拦截阈值。
//
// 由于 DetectionOnly 下 Coraza 会抑制 disruptive action，tx.IsInterrupted() 始终为 false；
// 用户只有在 On 模式切回去之前没机会看到任何命中记录，这里用 INFO 级别明确提示。
func (w *WafOWASP) logDetectionOnlyWouldBlock(tx types.Transaction, r *http.Request, weblog *innerbean.WebLog) {
	txState, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return
	}
	readInt := func(name string) int {
		if vals := txState.Variables().TX().Get(name); len(vals) > 0 {
			if v, err := strconv.Atoi(vals[0]); err == nil {
				return v
			}
		}
		return 0
	}

	threshold := readInt("inbound_anomaly_score_threshold")
	score := readInt("blocking_inbound_anomaly_score")
	if score == 0 {
		// 某些 CRS 版本下变量名不同，兜底再尝试两个常见别名
		if alt := readInt("anomaly_score"); alt > 0 {
			score = alt
		} else if alt := readInt("inbound_anomaly_score"); alt > 0 {
			score = alt
		}
	}
	if threshold <= 0 || score < threshold {
		return
	}

	matched := tx.MatchedRules()
	hits := make([]map[string]interface{}, 0, len(matched))
	for _, mr := range matched {
		if mr.Message() == "" {
			continue
		}
		rm := mr.Rule()
		hits = append(hits, map[string]interface{}{
			"id":       rm.ID(),
			"phase":    rm.Phase(),
			"severity": rm.Severity().String(),
			"msg":      mr.Message(),
		})
		// 命中统计：DetectionOnly 下记录观察模式命中
		if rm.ID() > 0 {
			GlobalHitStats.RecordDetected(rm.ID(), mr.Message(), rm.Severity().String())
		}
	}

	srcIP := ""
	if weblog != nil {
		srcIP = weblog.SRC_IP
	}

	zlog.Info("OWASP DetectionOnly 命中但未拦截(观察模式)", map[string]interface{}{
		"would_block":   true,
		"score":         score,
		"threshold":     threshold,
		"matched_total": len(hits),
		"matched":       hits,
		"method":        r.Method,
		"uri":           r.URL.RequestURI(),
		"host":          r.Host,
		"src_ip":        srcIP,
	})
}

// logNonInterruptTrace 在 debug 模式下输出未拦截事务的命中清单与 anomaly 分，供线下排查。
// 注：只有 debug 开关打开才会调用，热路径无开销。
func (w *WafOWASP) logNonInterruptTrace(tx types.Transaction) {
	matched := tx.MatchedRules()
	hits := make([]map[string]interface{}, 0, len(matched))
	for _, mr := range matched {
		if mr.Message() == "" {
			continue
		}
		rm := mr.Rule()
		hits = append(hits, map[string]interface{}{
			"id":       rm.ID(),
			"phase":    rm.Phase(),
			"severity": rm.Severity().String(),
			"msg":      mr.Message(),
		})
	}

	readInt := func(key string) int {
		if txState, ok := tx.(plugintypes.TransactionState); ok {
			if vals := txState.Variables().TX().Get(key); len(vals) > 0 {
				if v, err := strconv.Atoi(vals[0]); err == nil {
					return v
				}
			}
		}
		return 0
	}

	zlog.Debug("OWASP tx non-interrupt trace", map[string]interface{}{
		"matched_total":             len(hits),
		"matched":                   hits,
		"blocking_inbound_score":    readInt("blocking_inbound_anomaly_score"),
		"detection_inbound_score":   readInt("detection_inbound_anomaly_score"),
		"inbound_anomaly_score_pl1": readInt("inbound_anomaly_score_pl1"),
		"inbound_anomaly_score_pl2": readInt("inbound_anomaly_score_pl2"),
		"inbound_anomaly_threshold": readInt("inbound_anomaly_score_threshold"),
	})
}

// processConnection 处理连接信息
func (w *WafOWASP) processConnection(tx types.Transaction, weblog *innerbean.WebLog, r *http.Request) error {
	clientIP := ""
	if weblog != nil {
		clientIP = weblog.SRC_IP
	}
	if clientIP == "" {
		clientIP = r.RemoteAddr
		if idx := strings.LastIndex(clientIP, ":"); idx != -1 {
			clientIP = clientIP[:idx]
		}
	}

	clientPort := 0
	if weblog != nil && weblog.SRC_PORT != "" {
		if port, err := strconv.Atoi(weblog.SRC_PORT); err == nil {
			clientPort = port
		}
	}

	// 获取服务器信息
	serverIP := "127.0.0.1"
	serverPort := 80

	if r.Host != "" {
		host := r.Host
		if idx := strings.LastIndex(host, ":"); idx != -1 {
			serverIP = host[:idx]
			if port, err := strconv.Atoi(host[idx+1:]); err == nil {
				serverPort = port
			}
		} else {
			serverIP = host
			if r.TLS != nil {
				serverPort = 443
			}
		}
	}

	tx.ProcessConnection(clientIP, clientPort, serverIP, serverPort)
	return nil
}

// processRequestLine 处理请求行
func (w *WafOWASP) processRequestLine(tx types.Transaction, r *http.Request) {
	uri := r.URL.RequestURI()
	if uri == "" {
		uri = r.URL.Path
		if r.URL.RawQuery != "" {
			uri += "?" + r.URL.RawQuery
		}
	}
	tx.ProcessURI(uri, r.Method, r.Proto)
}

// processRequestHeaders 处理请求头
func (w *WafOWASP) processRequestHeaders(tx types.Transaction, r *http.Request) {
	for name, values := range r.Header {
		for _, value := range values {
			tx.AddRequestHeader(name, value)
		}
	}

	if r.Host != "" && r.Header.Get("Host") == "" {
		tx.AddRequestHeader("Host", r.Host)
	}
}

// isTruncationParseRule 判断命中的规则是否属于主动截断请求体导致的结构解析失败规则。
// 200002 = REQBODY_ERROR；200003 = MULTIPART_STRICT_ERROR（仅限 multipart 截断边界场景）。
func isTruncationParseRule(ruleID int, isMultipart bool) bool {
	if ruleID == 200002 {
		return true
	}
	return isMultipart && ruleID == 200003
}

// readMultipartBody 使用 Coraza 的缓冲保留已读数据，供检测和回源共同使用。
// 当配置了检测字节上限且请求体实际超出该上限时，仅向 Coraza 事务末尾补齐合成结束边界，
// 保证前 limit 字节的表单与文件名正常走完 Phase 2 规则，同时回源流严格只输出原始字节。
func readMultipartBody(tx types.Transaction, r *http.Request, boundary string, retainBody func(func())) (*types.Interruption, bool, error) {
	var source io.Reader = r.Body
	limit := EffectiveBodyInspectLimit()
	if limit > 0 {
		source = io.LimitReader(source, limit)
	}
	it, written, err := tx.ReadRequestBodyFrom(source)
	if err != nil {
		httpbody.Replay(r, nil, err)
		return nil, false, err
	}

	var (
		truncated bool
		probe     [1]byte
		probeN    int
		probeErr  error
	)
	if limit > 0 && it == nil && int64(written) == limit {
		// 探测 1 字节确认流是否还有未读内容（兼容 chunked 无 Content-Length 场景）
		probeN, probeErr = r.Body.Read(probe[:])
		if probeN > 0 {
			truncated = true
		}
		if probeErr == io.EOF {
			probeErr = nil
		}
	}

	// 先向 Coraza 事务写入合成结束边界，再取 RequestBodyReader 并用 LimitReader 截回原始长度，
	// 避免先建 reader 后写缓冲的并发/扩容风险，且彻底隔离合成字节不进入回源流。
	if truncated && boundary != "" {
		closing := []byte("\r\n--" + boundary + "--\r\n")
		if synthIt, _, synthErr := tx.WriteRequestBody(closing); synthErr != nil {
			zlog.Debug("readMultipartBody synthetic closing boundary skipped", map[string]interface{}{
				"error": synthErr.Error(),
			})
		} else if synthIt != nil && synthIt.RuleID != 0 {
			it = synthIt
		}
	}

	prefix, err := tx.RequestBodyReader()
	if err != nil {
		httpbody.Replay(r, nil, err)
		return nil, truncated, err
	}
	var replayPrefix io.Reader = io.LimitReader(prefix, int64(written))
	if probeN > 0 {
		replayPrefix = io.MultiReader(replayPrefix, bytes.NewReader(probe[:probeN]))
	}
	replay := &multipartReplay{prefix: replayPrefix}
	httpbody.Replay(r, replay, probeErr)
	retainBody(func() { replay.release(tx) })
	return it, truncated, nil
}

// multipartReplay 同步回源读取和请求结束时的缓冲释放。
type multipartReplay struct {
	mu     sync.Mutex
	prefix io.Reader
}

func (r *multipartReplay) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.prefix == nil {
		return 0, io.ErrClosedPipe
	}
	return r.prefix.Read(p)
}

func (r *multipartReplay) release(tx types.Transaction) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prefix = nil
	tx.Close()
}

// processRequestBody 将检测预算内的数据交给 Coraza，保留完整的下游请求流，并返回是否发生了主动截断。
func (w *WafOWASP) processRequestBody(tx types.Transaction, r *http.Request, weblog *innerbean.WebLog) (bool, error) {
	// 优先使用上游已经读取好的 body，避免二次读 r.Body
	if weblog != nil && weblog.BODY != "" {
		limit := EffectiveBodyInspectLimit()
		bodyLen := int64(len(weblog.BODY))
		truncated := false
		// strings.NewReader 与底层字符串共享只读数据，零拷贝
		var reader io.Reader = strings.NewReader(weblog.BODY)
		if limit > 0 && bodyLen > limit {
			reader = io.LimitReader(reader, limit)
			truncated = true
			zlog.Warn("processRequestBody: body truncated for Coraza inspection", map[string]interface{}{
				"original_bytes": bodyLen,
				"inspect_limit":  limit,
			})
		} else if limit > 0 && r.ContentLength > bodyLen {
			truncated = true
		}
		if _, _, err := tx.ReadRequestBodyFrom(reader); err != nil {
			return false, fmt.Errorf("failed to feed weblog body to coraza: %v", err)
		}
		return truncated, nil
	}

	limit := EffectiveBodyInspectLimit()
	inspectConfigured := limit > 0
	if limit == 0 || limit > maxRequestBodyBytes {
		limit = maxRequestBodyBytes
	}
	readLimit := limit
	if inspectConfigured && readLimit < maxRequestBodyBytes {
		readLimit = limit + 1
	}
	prefix, err := httpbody.ReadPrefix(r, readLimit)
	if err != nil {
		return false, fmt.Errorf("failed to read request body: %w", err)
	}
	truncated := false
	feed := prefix
	if inspectConfigured && int64(len(prefix)) > limit {
		truncated = true
		feed = prefix[:limit]
	} else if inspectConfigured && int64(len(prefix)) == limit && r.ContentLength > limit {
		truncated = true
	}
	if len(feed) > 0 {
		if _, _, err := tx.WriteRequestBody(feed); err != nil {
			return false, fmt.Errorf("failed to write request body: %w", err)
		}
	}

	return truncated, nil
}

// handleInterruption 处理中断情况
//
// 热路径优化：
//   - 默认仅从 MatchedRules 提取最关键信息，strings.Builder 预分配
//   - 仅当 global.GWAF_LOG_DEBUG_ENABLE 为 true 时才去遍历 Variables().All() 收集完整上下文
//     （原实现每次命中都全量扫描所有 collection，成百上千次 map 分配压垮 GC）
func (w *WafOWASP) handleInterruption(tx types.Transaction, it *types.Interruption) (bool, *types.Interruption, error) {
	matched := tx.MatchedRules()

	// 不向上层暴露命中规则详情：it.Data 保持空，完整细节通过 zlog 记录。
	// 这样 checkowasp.go 拼出的 result.Title 只有 "OWASP:<ruleID>"，不会把规则消息泄漏给访客或塞满通知面板。
	if it != nil {
		it.Data = ""
	}

	// 命中统计：只记录有 message 的规则（排除 CRS 初始化类 SecAction，它们 message 为空）。
	for _, mr := range matched {
		rm := mr.Rule()
		if rm.ID() > 0 && mr.Message() != "" {
			GlobalHitStats.RecordBlocked(rm.ID(), mr.Message(), rm.Severity().String())
		}
	}

	// 慢路径：仅 debug 模式下采集完整上下文
	if debugEnabled.Load() {
		details := w.collectTransactionDetails(tx, matched)
		w.logger.Error("OWASP WAF Interruption", details)
	}

	return true, it, nil
}

// collectTransactionDetails 收集事务详细信息（仅 debug 模式调用）
func (w *WafOWASP) collectTransactionDetails(tx types.Transaction, matched []types.MatchedRule) map[string]interface{} {
	details := map[string]interface{}{
		"transaction_id": tx.ID(),
		"interrupted":    tx.IsInterrupted(),
	}

	// 匹配的规则信息
	matchedRules := make([]map[string]interface{}, 0, len(matched))
	for _, rule := range matched {
		if rule.Message() == "" {
			continue
		}
		matchedRules = append(matchedRules, map[string]interface{}{
			"id":      rule.Rule().ID(),
			"message": rule.Message(),
			"file":    rule.Rule().File(),
			"line":    rule.Rule().Line(),
		})
	}
	details["matched_rules"] = matchedRules
	details["rules_matched_total"] = len(matchedRules)

	// 变量信息：仅 debug 模式收集，在大请求下成本极高
	if txState, ok := tx.(plugintypes.TransactionState); ok {
		collections := []map[string]interface{}{}
		txState.Variables().All(func(_ variables.RuleVariable, v collection.Collection) bool {
			for index, md := range v.FindAll() {
				collections = append(collections, map[string]interface{}{
					"collection": v.Name(),
					"key":        md.Key(),
					"index":      index,
					"value":      md.Value(),
				})
			}
			return true
		})
		details["collections"] = collections
	}

	if it := tx.Interruption(); it != nil {
		details["interruption"] = map[string]interface{}{
			"action":  it.Action,
			"rule_id": it.RuleID,
			"status":  it.Status,
		}
	}

	return details
}

// 处理响应
func (w *WafOWASP) ProcessResponse(tx types.Transaction, statusCode int, headers http.Header, body []byte) (*types.Interruption, error) {
	if !w.IsActive {
		return nil, nil
	}

	for name, values := range headers {
		for _, value := range values {
			tx.AddResponseHeader(name, value)
		}
	}

	if it := tx.ProcessResponseHeaders(statusCode, "HTTP/1.1"); it != nil {
		return it, nil
	}

	if len(body) > 0 {
		if _, _, err := tx.WriteResponseBody(body); err != nil {
			return nil, fmt.Errorf("failed to write response body: %v", err)
		}
	}

	if it, err := tx.ProcessResponseBody(); err != nil {
		return nil, fmt.Errorf("response body processing error: %v", err)
	} else if it != nil {
		return it, nil
	}

	return nil, nil
}
