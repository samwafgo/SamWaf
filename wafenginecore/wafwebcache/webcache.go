package wafwebcache

import (
	"SamWaf/common/zlog"
	"SamWaf/enums"
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"SamWaf/utils"
	"SamWaf/wafenginecore/accessgate"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/ioutil"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// webCacheKeyVersion 是缓存键格式版本前缀，用于与旧格式缓存键隔离。
const webCacheKeyVersion = "v2-"

// CacheBodyHash returns the POST/PUT cache-key body hash and records it in weblog.BodyHash once.
// BodyHash is the source of truth so clearing SrcByteBody for logging before StoreWebDataCache
// does not change the key; direct callers that only set SrcByteBody still get it filled here.
func CacheBodyHash(weblog *innerbean.WebLog) string {
	if weblog == nil {
		return ""
	}
	if weblog.BodyHash != "" {
		return weblog.BodyHash
	}
	if len(weblog.SrcByteBody) == 0 {
		return ""
	}
	sum := sha256.Sum256(weblog.SrcByteBody)
	weblog.BodyHash = hex.EncodeToString(sum[:])
	return weblog.BodyHash
}

func webCacheKey(method, requestURI, bodyHash, encodingKey string) string {
	requestMethod := strings.ToLower(method)
	base := requestMethod + requestURI
	if requestMethod == "post" || requestMethod == "put" {
		base += bodyHash
	}
	if encodingKey != "" {
		base += "|ae=" + encodingKey
	}
	return webCacheKeyVersion + utils.Md5String(base)
}

// normalizeAcceptEncoding 将客户端 Accept-Encoding 归一化为固定顺序的标准编码集合，
// 避免请求头顺序/空白差异造成缓存键碎片化，同时跳过 q=0（明确拒绝）的编码。
func normalizeAcceptEncoding(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	var hasBr, hasDeflate, hasGzip, hasZstd bool
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.Split(item, ";")
		enc := strings.ToLower(strings.TrimSpace(parts[0]))
		rejected := false
		for _, param := range parts[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
				continue
			}
			if q, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && q <= 0 {
				rejected = true
			}
		}
		if rejected {
			continue
		}
		switch enc {
		case "br":
			hasBr = true
		case "deflate":
			hasDeflate = true
		case "gzip", "x-gzip":
			hasGzip = true
		case "zstd":
			hasZstd = true
		}
	}
	var out []string
	if hasBr {
		out = append(out, "br")
	}
	if hasDeflate {
		out = append(out, "deflate")
	}
	if hasGzip {
		out = append(out, "gzip")
	}
	if hasZstd {
		out = append(out, "zstd")
	}
	return strings.Join(out, ",")
}

// clientAcceptEncodingKey 提取客户端原始 Accept-Encoding 的归一化键。
// 优先从进入 WAF 时的 weblog.HEADER 快照读取，避免 http.Transport 改写影响 Load/Store 一致性。
func clientAcceptEncodingKey(r *http.Request, weblog *innerbean.WebLog) string {
	if weblog != nil && weblog.HEADER != "" {
		var vals []string
		for _, line := range strings.Split(weblog.HEADER, "\r\n") {
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(key), "accept-encoding") && strings.TrimSpace(value) != "" {
				vals = append(vals, strings.TrimSpace(value))
			}
		}
		if len(vals) > 0 {
			return normalizeAcceptEncoding(strings.Join(vals, ", "))
		}
	}
	if r != nil && r.Header != nil {
		if vals := r.Header.Values("Accept-Encoding"); len(vals) > 0 {
			return normalizeAcceptEncoding(strings.Join(vals, ", "))
		}
	}
	return ""
}

// varyDisallowsCache 判断响应的 Vary 头是否包含缓存键未覆盖的维度。
// 仅含 Accept-Encoding 时允许缓存（缓存键已按归一化编码隔离）；含 * 或其他请求头时拒绝共享缓存。
func varyDisallowsCache(h http.Header) bool {
	for k, vals := range h {
		if !strings.EqualFold(strings.TrimSpace(k), "vary") {
			continue
		}
		for _, v := range vals {
			for _, part := range strings.Split(v, ",") {
				token := strings.ToLower(strings.TrimSpace(part))
				if token == "" {
					continue
				}
				if token != "accept-encoding" {
					return true
				}
			}
		}
	}
	return false
}

func hasNonEmptyHeader(h http.Header, lowerNames ...string) bool {
	for k, vals := range h {
		name := strings.ToLower(strings.TrimSpace(k))
		for _, want := range lowerNames {
			if name != want {
				continue
			}
			for _, v := range vals {
				if strings.TrimSpace(v) != "" {
					return true
				}
			}
		}
	}
	return false
}

func requestHasRangeHeader(h http.Header) bool {
	return hasNonEmptyHeader(h, "range", "if-range")
}

func weblogHasRangeHeader(weblog *innerbean.WebLog) bool {
	if weblog == nil {
		return false
	}
	for _, line := range strings.Split(weblog.HEADER, "\r\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(value) == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "range", "if-range":
			return true
		}
	}
	return false
}

// isCacheCredentialHeader reports whether name is a header that carries
// user-specific credentials or a trusted Access identity.
func isCacheCredentialHeader(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "cookie", "authorization", "proxy-authorization",
		"x-samwaf-access-user", "x-samwaf-access-session":
		return true
	}
	if st := strings.TrimSpace(accessgate.Get().ServiceTokenHeader); st != "" {
		return n == strings.ToLower(st)
	}
	return false
}

// headerHasCacheCredentials reports whether h has any credential header with a
// non-empty value.
func headerHasCacheCredentials(h http.Header) bool {
	for k, vals := range h {
		if !isCacheCredentialHeader(k) {
			continue
		}
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				return true
			}
		}
	}
	return false
}

// weblogHasCacheCredentials reports whether the original client request snapshot
// in weblog carried credentials. weblog.HEADER no longer retains Cookie after
// AccessGate (refreshWeblogCookies strips it); Access authentication itself is
// tracked by the accessgate.IsAccessAuthenticated context marker.
// Store 用这个客户端快照而不是 resp.Request.Header：WAF 可能向回源请求追加
// Cookie/Authorization，那不是客户端凭据，直接查 resp.Request.Header 会误伤正常缓存。
func weblogHasCacheCredentials(weblog *innerbean.WebLog) bool {
	if weblog == nil {
		return false
	}
	for _, line := range strings.Split(weblog.HEADER, "\r\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(value) == "" {
			continue
		}
		if isCacheCredentialHeader(key) {
			return true
		}
	}
	cookies := strings.TrimSpace(weblog.COOKIES)
	return cookies != "" && cookies != "[]" && cookies != "null"
}

// hasAccessIdentityHeader reports whether h carries a trusted Access identity header.
func hasAccessIdentityHeader(h http.Header) bool {
	for _, name := range []string{"X-SamWaf-Access-User", "X-SamWaf-Access-Session"} {
		for _, v := range h.Values(name) {
			if strings.TrimSpace(v) != "" {
				return true
			}
		}
	}
	return false
}

// responseDisallowsCache reports whether response headers forbid shared caching.
func responseDisallowsCache(h http.Header) bool {
	if len(h.Values("Set-Cookie")) > 0 {
		return true
	}
	for _, cc := range h.Values("Cache-Control") {
		for _, part := range strings.Split(cc, ",") {
			token := strings.ToLower(strings.TrimSpace(part))
			if i := strings.IndexByte(token, '='); i >= 0 {
				token = strings.TrimSpace(token[:i])
			}
			switch token {
			case "private", "no-store", "no-cache":
				return true
			}
		}
	}
	// 缓存键已按归一化 Accept-Encoding 隔离，仅含 Vary: Accept-Encoding 允许缓存；其他 Vary 头仍拒绝共享缓存。
	if varyDisallowsCache(h) {
		return true
	}
	if hasNonEmptyHeader(h, "content-range") {
		return true
	}
	return false
}

// LoadWebDataFormCache  从缓存里面拿数据
func LoadWebDataFormCache(w http.ResponseWriter, r *http.Request, hostSafe *wafenginmodel.HostSafe, cacheConfig model.CacheConfig, weblog *innerbean.WebLog) *http.Response {
	if hostSafe == nil || weblog == nil || r == nil {
		return nil
	}
	if weblog.CacheBodyIncomplete {
		return nil
	}
	bodyHashKey := CacheBodyHash(weblog)
	if accessgate.IsAccessAuthenticated(r) || weblogHasCacheCredentials(weblog) || headerHasCacheCredentials(r.Header) ||
		requestHasRangeHeader(r.Header) {
		return nil
	}
	requestMethod := strings.ToLower(r.Method)
	requestURI := r.RequestURI

	zlog.Debug(fmt.Sprintf("缓存键组成部分 (加载) - 方法: %s, URI: %s", requestMethod, requestURI))

	encodingKey := clientAcceptEncodingKey(r, weblog)
	key := webCacheKey(r.Method, requestURI, bodyHashKey, encodingKey)
	if requestMethod == "post" || requestMethod == "put" {
		zlog.Debug(fmt.Sprintf("缓存键组成部分 (加载) - BodyHash: %s (用于POST/PUT请求)", bodyHashKey))
	}
	zlog.Debug(fmt.Sprintf("尝试从缓存加载数据 URL: %s, 缓存键: %s, 主机代码: %s, 缓存位置: %s",
		requestURI, key, hostSafe.Host.Code, cacheConfig.CacheLocation))

	//规则匹配查询
	timeout, err2 := checkCacheRule(hostSafe, cacheConfig, r)
	if err2 != nil || timeout <= 0 {
		return nil
	}

	var data []byte = nil
	if cacheConfig.CacheLocation == "memory" || cacheConfig.CacheLocation == "all" {
		zlog.Debug(fmt.Sprintf("尝试从内存缓存加载 主机代码: %s, 缓存键: %s", hostSafe.Host.Code, key))
		memoryData := loadFormMemory(hostSafe.Host.Code, key)
		if memoryData == nil {
			zlog.Debug(fmt.Sprintf("内存缓存未命中 主机代码: %s, 缓存键: %s", hostSafe.Host.Code, key))
		} else {
			zlog.Debug(fmt.Sprintf("内存缓存命中 主机代码: %s, 缓存键: %s, 数据大小: %d",
				hostSafe.Host.Code, key, len(memoryData)))
			data = memoryData
		}
	}

	if data == nil && (cacheConfig.CacheLocation == "file" || cacheConfig.CacheLocation == "all") {
		zlog.Debug(fmt.Sprintf("尝试从文件缓存加载 主机代码: %s, 缓存键: %s, 缓存目录: %s",
			hostSafe.Host.Code, key, cacheConfig.CacheDir))
		fileData := loadFormFile(hostSafe.Host.Code, key, cacheConfig.CacheDir)
		if fileData == nil {
			zlog.Debug(fmt.Sprintf("文件缓存未命中 主机代码: %s, 缓存键: %s", hostSafe.Host.Code, key))
		} else {
			zlog.Debug(fmt.Sprintf("文件缓存命中 主机代码: %s, 缓存键: %s, 数据大小: %d",
				hostSafe.Host.Code, key, len(fileData)))
			data = fileData
		}
	}

	if data == nil {
		zlog.Debug(fmt.Sprintf("缓存完全未命中 URL: %s, 缓存键: %s", r.RequestURI, key))
		return nil
	}

	buf := bufio.NewReader(bytes.NewReader(data))
	resp, err := http.ReadResponse(buf, nil)
	if err != nil {
		zlog.Error(fmt.Sprintf("解析缓存响应失败 URL: %s, 缓存键: %s, 错误: %v", r.RequestURI, key, err))
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		zlog.Debug(fmt.Sprintf("缓存响应状态码 %d 非200 URL: %s, 缓存键: %s", resp.StatusCode, r.RequestURI, key))
		resp.Body.Close()
		return nil
	}
	if responseDisallowsCache(resp.Header) {
		resp.Body.Close()
		return nil
	}

	zlog.Debug(fmt.Sprintf("成功从缓存加载响应 URL: %s, 缓存键: %s, 状态码: %d, 响应头数量: %d",
		r.RequestURI, key, resp.StatusCode, len(resp.Header)))
	return resp
}

// StoreWebDataCache 缓存web数据到cache里面
func StoreWebDataCache(resp *http.Response, hostSafe *wafenginmodel.HostSafe, cacheConfig model.CacheConfig, weblog *innerbean.WebLog) {
	if resp == nil || resp.Request == nil || hostSafe == nil || weblog == nil {
		return
	}
	if weblog.CacheBodyIncomplete {
		return
	}
	// 只缓存完整的 200 OK（206/Content-Range 与 Range 请求不参与共享缓存）
	if resp.StatusCode != http.StatusOK {
		zlog.Debug(fmt.Sprintf("响应状态码 %d 不符合缓存条件 (200)，不进行缓存 URL: %s",
			resp.StatusCode, resp.Request.RequestURI))
		return
	}
	// 客户端凭据看 weblog.HEADER/COOKIES（进入 WAF 时的客户端快照；Access 会话另行用上下文标记），
	// 不看 resp.Request.Header：WAF 可能向回源请求追加 Cookie/Authorization，不应因此破坏缓存。
	if accessgate.IsAccessAuthenticated(resp.Request) || weblogHasCacheCredentials(weblog) ||
		hasAccessIdentityHeader(resp.Request.Header) || requestHasRangeHeader(resp.Request.Header) ||
		weblogHasRangeHeader(weblog) || responseDisallowsCache(resp.Header) {
		return
	}

	requestMethod := strings.ToLower(resp.Request.Method)
	requestURI := resp.Request.RequestURI
	bodyHash := CacheBodyHash(weblog)
	zlog.Debug(fmt.Sprintf("缓存键组成部分 - 方法: %s, URI: %s", requestMethod, requestURI))
	encodingKey := clientAcceptEncodingKey(resp.Request, weblog)
	key := webCacheKey(resp.Request.Method, requestURI, bodyHash, encodingKey)
	if requestMethod == "post" || requestMethod == "put" {
		zlog.Debug(fmt.Sprintf("缓存键组成部分 - BodyHash: %s (用于POST/PUT请求)", bodyHash))
	}
	zlog.Debug(fmt.Sprintf("尝试存储响应到缓存 URL: %s, 缓存键: %s, 主机代码: %s, 缓存位置: %s",
		requestURI, key, hostSafe.Host.Code, cacheConfig.CacheLocation))

	//规则匹配查询 获取缓存时间
	timeout, err2 := checkCacheRule(hostSafe, cacheConfig, resp.Request)
	if err2 != nil || timeout <= 0 {
		return
	}

	data, err := httputil.DumpResponse(resp, true)
	if err != nil {
		zlog.Error(fmt.Sprintf("序列化响应失败 URL: %s, 错误: %v", requestURI, err))
		return
	}

	zlog.Debug(fmt.Sprintf("响应序列化成功 URL: %s, 数据大小: %d", requestURI, len(data)))

	if cacheConfig.CacheLocation == "memory" || cacheConfig.CacheLocation == "all" {
		zlog.Debug(fmt.Sprintf("存储到内存缓存 主机代码: %s, 缓存键: %s, 超时时间(秒): %d",
			hostSafe.Host.Code, key, timeout))
		storeMemory(hostSafe.Host.Code, key, data, timeout, cacheConfig.MaxMemorySizeMB)
	}

	if cacheConfig.CacheLocation == "file" || cacheConfig.CacheLocation == "all" {
		zlog.Debug(fmt.Sprintf("存储到文件缓存 主机代码: %s, 缓存键: %s, 缓存目录: %s, 超时时间(秒): %d",
			hostSafe.Host.Code, key, cacheConfig.CacheDir, timeout))
		storeFile(hostSafe.Host.Code, key, data, cacheConfig.CacheDir, timeout, cacheConfig.MaxFileSizeMB)
	}

	zlog.Debug(fmt.Sprintf("响应缓存完成 URL: %s, 缓存键: %s", resp.Request.RequestURI, key))
}

func loadFormMemory(hostCode string, key string) []byte {
	cacheKey := enums.CACHE_WEBFILE + hostCode + key
	zlog.Debug(fmt.Sprintf("检查内存缓存键 缓存键: %s", cacheKey))

	isKeyExist := global.GCACHE_WAFCACHE.IsKeyExist(cacheKey)
	if isKeyExist {
		zlog.Debug(fmt.Sprintf("内存缓存键存在 缓存键: %s", cacheKey))
		data, err := global.GCACHE_WAFCACHE.GetBytes(cacheKey)
		if err == nil {
			zlog.Debug(fmt.Sprintf("成功获取内存缓存数据 缓存键: %s, 数据大小: %d", cacheKey, len(data)))
			return data
		}
		zlog.Error(fmt.Sprintf("获取内存缓存数据失败 缓存键: %s, 错误: %v", cacheKey, err))
	} else {
		zlog.Debug(fmt.Sprintf("内存缓存键不存在 缓存键: %s", cacheKey))
	}
	return nil
}

func loadFormFile(hostCode string, key string, path string) []byte {
	safePath := filepath.Join(path, hostCode)

	// 获取目录中所有可能的缓存文件
	pattern := filepath.Join(safePath, key+".*.cache")
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		zlog.Debug(fmt.Sprintf("文件缓存不存在 匹配模式: %s, 错误: %v", pattern, err))
		return nil
	}

	// 当前时间戳
	now := time.Now().Unix()

	// 查找有效的缓存文件（未过期的）
	var validFile string
	var latestExpire int64

	for _, match := range matches {
		// 从文件名中提取过期时间戳
		base := filepath.Base(match)
		parts := strings.Split(base, ".")
		if len(parts) < 3 {
			continue
		}

		expireStr := parts[len(parts)-2]
		expire, err := strconv.ParseInt(expireStr, 10, 64)
		if err != nil {
			continue
		}

		// 检查是否过期
		if expire > now {
			// 如果有多个有效文件，选择过期时间最晚的
			if expire > latestExpire {
				validFile = match
				latestExpire = expire
			}
		} else {
			// 文件已过期，可以选择删除
			zlog.Debug(fmt.Sprintf("缓存文件已过期，准备删除: %s", match))
			os.Remove(match)
		}
	}

	if validFile == "" {
		zlog.Debug(fmt.Sprintf("没有找到有效的缓存文件 键: %s", key))
		return nil
	}

	zlog.Debug(fmt.Sprintf("找到有效的缓存文件: %s, 过期时间戳: %d", validFile, latestExpire))

	data, err := ioutil.ReadFile(validFile)
	if err != nil {
		zlog.Error(fmt.Sprintf("读取文件缓存失败 文件路径: %s, 错误: %v", validFile, err))
		return nil
	}

	zlog.Debug(fmt.Sprintf("成功读取文件缓存 文件路径: %s, 数据大小: %d", validFile, len(data)))
	return data
}

func storeMemory(hostCode string, key string, data []byte, timeout int, maxSize float64) {
	cacheKey := enums.CACHE_WEBFILE + hostCode + key
	zlog.Debug(fmt.Sprintf("存储到内存缓存 缓存键: %s, 数据大小: %d", cacheKey, len(data)))

	// 检查内存大小限制
	dataSizeMB := float64(len(data)) / (1024 * 1024)
	if maxSize > 0 && dataSizeMB > maxSize {
		zlog.Warn(fmt.Sprintf("内存缓存大小超过限制 缓存键: %s, 数据大小: %.2fMB, 最大限制: %.2fMB",
			cacheKey, dataSizeMB, maxSize))
		return
	}

	if timeout > 0 {
		zlog.Debug(fmt.Sprintf("设置内存缓存带超时 缓存键: %s, 超时时间(秒): %d", cacheKey, timeout))
		global.GCACHE_WAFCACHE.SetWithTTlRenewTime(cacheKey, data, time.Duration(timeout)*time.Second)
	} else {
		zlog.Debug(fmt.Sprintf("设置内存缓存长期有效 缓存键: %s", cacheKey))
		global.GCACHE_WAFCACHE.SetWithTTlRenewTime(cacheKey, data, time.Duration(87600)*time.Hour)
	}
}

func storeFile(hostCode string, key string, data []byte, path string, timeout int, maxSize float64) {
	safePath := filepath.Join(path, hostCode)
	zlog.Debug(fmt.Sprintf("准备存储文件缓存 目录路径: %s, 缓存键: %s", safePath, key))

	// 确保缓存目录存在
	if _, err := os.Stat(safePath); os.IsNotExist(err) {
		zlog.Debug(fmt.Sprintf("缓存目录不存在，创建目录 目录路径: %s", safePath))
		err := os.MkdirAll(safePath, 0755)
		if err != nil {
			zlog.Error(fmt.Sprintf("创建缓存目录失败 目录路径: %s, 错误: %v", safePath, err))
			return
		}
	}

	// 计算过期时间戳
	var expireTimestamp int64
	if timeout > 0 {
		expireTimestamp = time.Now().Unix() + int64(timeout)
	} else {
		// 如果没有设置超时，使用一个很大的值（10年）
		expireTimestamp = time.Now().Unix() + 315360000
	}

	// 文件名中包含过期时间戳
	filename := filepath.Join(safePath, fmt.Sprintf("%s.%d.cache", key, expireTimestamp))
	zlog.Debug(fmt.Sprintf("写入文件缓存 文件路径: %s, 数据大小: %d, 过期时间戳: %d", filename, len(data), expireTimestamp))

	// 检查文件大小限制
	dataSizeMB := float64(len(data)) / (1024 * 1024)
	if maxSize > 0 && dataSizeMB > maxSize {
		zlog.Warn(fmt.Sprintf("文件缓存大小超过限制 文件路径: %s, 数据大小: %.2fMB, 最大限制: %.2fMB",
			filename, dataSizeMB, maxSize))
		return
	}

	err := ioutil.WriteFile(filename, data, 0644)
	if err != nil {
		zlog.Error(fmt.Sprintf("写入文件缓存失败 文件路径: %s, 错误: %v", filename, err))
		return
	}

	zlog.Debug(fmt.Sprintf("文件缓存写入成功 文件路径: %s", filename))
}

func checkCacheRule(hostSafe *wafenginmodel.HostSafe, cacheConfig model.CacheConfig, r *http.Request) (int, error) {
	if hostSafe == nil {
		return 0, fmt.Errorf("没有配置缓存规则")
	}
	//规则匹配查询
	if hostSafe.CacheRule == nil || len(hostSafe.CacheRule) == 0 {
		return 0, fmt.Errorf("没有配置缓存规则")
	}

	requestURI := r.URL.RequestURI()
	requestMethod := r.Method
	pureRequestUrl := r.URL.Path

	// 只读扫描：不排序、不改写共享的 hostSafe.CacheRule；优先级最高者胜，平手取切片中第一个
	bestFound := false
	bestPriority := 0
	bestTimeout := 0
	bestRuleName := ""
	for _, rule := range hostSafe.CacheRule {
		finalUrl := requestURI
		if rule.ParamType == 1 {
			finalUrl = pureRequestUrl
		}

		// 检查请求方法是否匹配
		if !checkRequestMethod(requestMethod, rule.RequestMethod) {
			continue
		}

		// 根据规则类型进行匹配
		matched := false
		switch rule.RuleType {
		case 1: // 后缀匹配
			matched = checkSuffixMatch(finalUrl, rule.RuleContent)
		case 2: // 指定目录
			matched = checkDirectoryMatch(finalUrl, rule.RuleContent)
		case 3: // 指定文件
			matched = checkExactFileMatch(finalUrl, rule.RuleContent)
		}

		if matched && (!bestFound || rule.Priority > bestPriority) {
			bestFound = true
			bestPriority = rule.Priority
			bestTimeout = rule.CacheTime
			bestRuleName = rule.RuleName
		}
	}

	if bestFound {
		if bestTimeout <= 0 {
			zlog.Debug(fmt.Sprintf("缓存规则匹配成功但缓存时间无效: %s, 缓存时间: %d秒", bestRuleName, bestTimeout))
			return 0, fmt.Errorf("缓存规则缓存时间无效: %s (%d秒)", bestRuleName, bestTimeout)
		}
		zlog.Debug(fmt.Sprintf("缓存规则匹配成功: %s, 缓存时间: %d秒", bestRuleName, bestTimeout))
		return bestTimeout, nil
	}

	// 没有匹配的规则
	return 0, fmt.Errorf("没有匹配的缓存规则")
}

// 检查请求方法是否匹配
func checkRequestMethod(requestMethod, ruleMethods string) bool {
	if ruleMethods == "" {
		return true // 空字符串表示匹配所有方法
	}

	methods := strings.Split(ruleMethods, ";")
	for _, method := range methods {
		if strings.TrimSpace(method) == requestMethod {
			return true
		}
	}
	return false
}

// 检查后缀匹配
func checkSuffixMatch(path, suffixes string) bool {
	if suffixes == "" {
		return false
	}

	suffixList := strings.Split(suffixes, ";")
	for _, suffix := range suffixList {
		suffix = strings.TrimSpace(suffix)
		if suffix != "" && strings.HasSuffix(strings.ToLower(path), strings.ToLower(suffix)) {
			return true
		}
	}
	return false
}

// 检查目录匹配
func checkDirectoryMatch(path, directories string) bool {
	if directories == "" {
		return false
	}

	dirList := strings.Split(directories, ";")
	for _, dir := range dirList {
		dir = strings.TrimSpace(dir)
		if dir != "" && strings.HasPrefix(strings.ToLower(path), strings.ToLower(dir)) {
			return true
		}
	}
	return false
}

// 检查精确文件匹配
func checkExactFileMatch(path, files string) bool {
	if files == "" {
		return false
	}

	fileList := strings.Split(files, ";")
	for _, file := range fileList {
		file = strings.TrimSpace(file)
		if file != "" && strings.ToLower(path) == strings.ToLower(file) {
			return true
		}
	}
	return false
}

// CleanExpiredCache 清理过期的缓存文件
func CleanExpiredCache(cacheDir string) {
	zlog.Debug(fmt.Sprintf("开始清理过期缓存文件 目录: %s", cacheDir))

	// 获取当前时间戳
	now := time.Now().Unix()

	// 遍历缓存目录
	err := filepath.Walk(cacheDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// 只处理文件
		if !info.IsDir() {
			// 检查是否是缓存文件
			if strings.HasSuffix(path, ".cache") {
				// 从文件名中提取过期时间戳
				base := filepath.Base(path)
				parts := strings.Split(base, ".")
				if len(parts) >= 3 {
					expireStr := parts[len(parts)-2]
					expire, err := strconv.ParseInt(expireStr, 10, 64)
					if err == nil && expire <= now {
						// 文件已过期，删除
						zlog.Debug(fmt.Sprintf("删除过期缓存文件: %s", path))
						os.Remove(path)
					}
				}
			}
		}
		return nil
	})

	if err != nil {
		zlog.Error(fmt.Sprintf("清理过期缓存文件失败: %v", err))
	} else {
		zlog.Debug(fmt.Sprintf("清理过期缓存文件完成"))
	}
}
