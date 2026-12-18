package libinjection

import (
	"SamWaf/innerbean"
	"strings"
)

// ScanMatch 描述一次扫描工具命中的结构化归因信息。
type ScanMatch struct {
	Location    string // "header" / "path"
	Field       string // 命中请求头名（如 User-Agent / X-Probe），路径命中时为空
	Fingerprint string // 命中的指纹词或探测标记
	Sample      string // 原始命中片段
}

// 独特工具指纹：在 URL 或请求头命中即判定。
// 短指纹（长度 <= 6）要求满足非字母数字词边界，避免在 Base64 / 随机 Token 中偶然子串碰撞。
var scannerSigsAny = []string{
	"sqlmap", "nikto", "nessus", "acunetix", "appscan",
	"masscan", "wpscan", "gobuster", "dirbuster", "feroxbuster",
	"ffuf", "wfuzz", "zgrab", "openvas", "w3af",
	"skipfish", "whatweb", "netsparker",
}

// 像普通英文/科学词的工具名(nuclei/nmap/arachni)：只在 UA 里判，避免正常 URL/内容误伤。
var scannerSigsUA = []string{"nuclei", "nmap", "arachni"}

// D2-6：扫描器注入的特定头名/标记(对标 CRS 913110 scanners-headers)。均为扫描器特有、正常
// 流量不出现，命中即判。acunetix/netsparker 等厂商名已由 scannerSigsAny 覆盖(查非认证头)。
var scannerHeaderMarkers = []string{
	"x-scan-memo", "x-scanner", "x-wipp", "x-ratproxy-loop", "wvstest", "x-wf-scanner",
}

// D2-7：扫描器探测路径/文件名指纹(对标 CRS 913120 scanners-urls)。不含工具名、但为已知扫描
// 探测串。含工具名的探测路径(acunetix-wvs-test 等)已由 scannerSigsAny 覆盖。
var scannerUrlProbes = []string{
	"w00tw00t", "muieblackcat", "thereisnowaythat-you-canbe-a-search-engine", "cybercop",
}

// scanSkipAuthHeaders 高熵认证/凭据头：不对其值做工具名子串扫描，避免 JWT/Base64 随机碰撞。
var scanSkipAuthHeaders = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"cookie2":             {},
	"set-cookie":          {},
	"x-user-token":        {},
	"x-auth-token":        {},
	"x-access-token":      {},
	"x-api-key":           {},
	"x-session-token":     {},
	"x-csrf-token":        {},
	"x-xsrf-token":        {},
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// containsScannerSig 匹配扫描器指纹；对短词（<=6字节）循环检查所有出现位置，要求前后非字母数字词边界。
func containsScannerSig(lowerText, sig string) bool {
	if len(sig) > 6 {
		return strings.Contains(lowerText, sig)
	}
	offset := 0
	for offset <= len(lowerText)-len(sig) {
		idx := strings.Index(lowerText[offset:], sig)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(sig)
		leftOK := start == 0 || !isASCIIAlphaNum(lowerText[start-1])
		rightOK := end == len(lowerText) || !isASCIIAlphaNum(lowerText[end])
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
	}
	return false
}

// IsScan 检测已知扫描/攻击工具（兼容旧签名）。
func IsScan(log *innerbean.WebLog) bool {
	ok, _ := IsScanInspect(log)
	return ok
}

// IsScanInspect 检测已知扫描/攻击工具并返回结构化归因信息。
// 工具名查 URL + 非认证请求头(含 UA、自定义头)、大小写不敏感，短指纹要求词边界；
// 另叠扫描器头名标记(D2-6)与探测路径指纹(D2-7)。未纳入 curl/python-requests/Go-http-client 等常见客户端。
func IsScanInspect(log *innerbean.WebLog) (bool, ScanMatch) {
	if log == nil {
		return false, ScanMatch{}
	}

	// 1) User-Agent 检测（工具名 + UA 专属短词）
	if log.USER_AGENT != "" {
		uaLow := strings.ToLower(log.USER_AGENT)
		for _, s := range scannerSigsAny {
			if containsScannerSig(uaLow, s) {
				return true, ScanMatch{Location: "header", Field: "User-Agent", Fingerprint: s, Sample: log.USER_AGENT}
			}
		}
		for _, s := range scannerSigsUA {
			if containsScannerSig(uaLow, s) {
				return true, ScanMatch{Location: "header", Field: "User-Agent", Fingerprint: s, Sample: log.USER_AGENT}
			}
		}
	}

	// 2) 逐行检查请求头（跳过高熵认证头的值，防止 Base64/JWT 随机碰撞）
	if log.HEADER != "" {
		for _, rawLine := range strings.Split(log.HEADER, "\n") {
			line := strings.TrimRight(rawLine, "\r")
			if strings.TrimSpace(line) == "" {
				continue
			}
			lineLow := strings.ToLower(line)
			nameRaw, valRaw, hasColon := strings.Cut(line, ":")
			nameTrim := strings.TrimSpace(nameRaw)
			nameLow := strings.ToLower(nameTrim)
			valTrim := strings.TrimSpace(valRaw)

			// D2-6 扫描器专属头名/标记（无论是否认证头均检查头名）
			for _, m := range scannerHeaderMarkers {
				if (hasColon && strings.Contains(nameLow, m)) || (!hasColon && strings.Contains(lineLow, m)) {
					field := nameTrim
					if !hasColon {
						field = ""
					}
					return true, ScanMatch{Location: "header", Field: field, Fingerprint: m, Sample: line}
				}
			}

			if hasColon {
				if _, skip := scanSkipAuthHeaders[nameLow]; skip {
					continue
				}
				valLow := strings.ToLower(valTrim)
				for _, m := range scannerHeaderMarkers {
					if strings.Contains(valLow, m) {
						return true, ScanMatch{Location: "header", Field: nameTrim, Fingerprint: m, Sample: valTrim}
					}
				}
				for _, s := range scannerSigsAny {
					if containsScannerSig(valLow, s) {
						return true, ScanMatch{Location: "header", Field: nameTrim, Fingerprint: s, Sample: valTrim}
					}
				}
				if nameLow == "user-agent" {
					for _, s := range scannerSigsUA {
						if containsScannerSig(valLow, s) {
							return true, ScanMatch{Location: "header", Field: nameTrim, Fingerprint: s, Sample: valTrim}
						}
					}
				}
			} else {
				for _, s := range scannerSigsAny {
					if containsScannerSig(lineLow, s) {
						return true, ScanMatch{Location: "header", Field: "", Fingerprint: s, Sample: line}
					}
				}
			}
		}
	}

	// 3) URL 检测（工具名 + D2-7 探测路径指纹）
	if log.URL != "" {
		urlLow := strings.ToLower(log.URL)
		for _, s := range scannerSigsAny {
			if containsScannerSig(urlLow, s) {
				return true, ScanMatch{Location: "path", Field: "", Fingerprint: s, Sample: log.URL}
			}
		}
		for _, s := range scannerUrlProbes {
			if strings.Contains(urlLow, s) {
				return true, ScanMatch{Location: "path", Field: "", Fingerprint: s, Sample: log.URL}
			}
		}
	}

	return false, ScanMatch{}
}
