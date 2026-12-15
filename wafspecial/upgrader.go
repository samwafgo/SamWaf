package wafspecial

import (
	"SamWaf/utils"
	"SamWaf/wafsec"
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

var reSafeRuleVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

const (
	ArtifactTypeSpecRule = "samwafspecrule"
	maxRuleZipBytes      = 10 * 1024 * 1024 // 10MB 上限，防恶意超大响应
	upgradeHTTPTimeout   = 60 * time.Second
)

// UpgradeConfig 升级所需外部配置（由 main 启动时注入，避免循环依赖）
type UpgradeConfig struct {
	UpdateVersionURL string
	ClientQuery      func() string
	NotifyFunc       func(success bool, msg string)
}

var (
	upgradeCfg atomic.Pointer[UpgradeConfig]
	upgrading  atomic.Bool
)

func ConfigureUpgrader(c UpgradeConfig) {
	cp := c
	upgradeCfg.Store(&cp)
}

func currentUpgradeCfg() UpgradeConfig {
	if c := upgradeCfg.Load(); c != nil {
		return *c
	}
	return UpgradeConfig{}
}

// RuleChangeItem 升级包中抽取的规则变更明细，供前端弹窗展示“升级了哪些、针对哪些 CVE”
type RuleChangeItem struct {
	ChangeType    string   `json:"change_type"` // added | updated | deprecated
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	CVEs          []string `json:"cves,omitempty"`
	Summary       string   `json:"summary"`
	DefaultAction string   `json:"default_action"`
}

// UpgradeInfo 返回给前端的升级检查结果
type UpgradeInfo struct {
	CurrentVersion string           `json:"current_version"`
	LatestVersion  string           `json:"latest_version"`
	URL            string           `json:"url"`
	SHA256         string           `json:"sha256"`
	KeyID          string           `json:"key_id"`
	Signature      string           `json:"signature"`
	Changelog      string           `json:"changelog"`
	Changes        []RuleChangeItem `json:"changes"`
	NeedUpdate     bool             `json:"need_update"`
	Locked         bool             `json:"locked"`
	LastCheckAt    string           `json:"last_check_at"`
}

type remoteManifest struct {
	ArtifactType string           `json:"artifact_type"`
	Version      string           `json:"version"`
	URL          string           `json:"url"`
	SHA256       string           `json:"sha256"`
	KeyID        string           `json:"key_id"`
	Signature    string           `json:"signature"`
	Changelog    string           `json:"changelog"`
	Changes      []RuleChangeItem `json:"changes"`
	BuiltAt      string           `json:"built_at"`
}

// ValidateRulePack 校验规则包中全部 ID 格式、唯一性、号段一致性与 CVE 格式（打包/升级共用守护）
func ValidateRulePack(pack RulePack) error {
	reID := regexp.MustCompile(`^SAMWAF-(\d{2})\d{4}$`)
	reCVE := regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	if len(pack.Rules) == 0 {
		return fmt.Errorf("规则包 rules 不能为空")
	}
	seen := make(map[string]bool, len(pack.Rules))
	for _, r := range pack.Rules {
		m := reID.FindStringSubmatch(r.ID)
		if m == nil {
			return fmt.Errorf("非法规则编号: %q", r.ID)
		}
		if seen[r.ID] {
			return fmt.Errorf("规则编号重复: %q", r.ID)
		}
		seen[r.ID] = true
		if m[1] != r.Category {
			return fmt.Errorf("规则 %s 号段 %s 与 category %s 不一致", r.ID, m[1], r.Category)
		}
		for _, cve := range r.CVEs {
			if !reCVE.MatchString(cve) {
				return fmt.Errorf("规则 %s CVE 格式非法: %q", r.ID, cve)
			}
		}
		if !r.Deprecated && !IsValidAction(r.DefaultAction, false) {
			return fmt.Errorf("规则 %s default_action 非法: %q", r.ID, r.DefaultAction)
		}
	}
	return nil
}

// CheckUpgrade 查询远端 latest.json 并强制执行 Ed25519 验签（fail-closed）
func CheckUpgrade() (*UpgradeInfo, error) {
	dir := RuleDir()
	cur := ReadLocalVersion(dir)
	info := &UpgradeInfo{
		CurrentVersion: cur,
		Locked:         IsLocked(dir),
		Changes:        []RuleChangeItem{},
		LastCheckAt:    time.Now().Format(time.RFC3339),
	}
	cfg := currentUpgradeCfg()
	if cfg.UpdateVersionURL == "" {
		return info, fmt.Errorf("未配置升级源 GUPDATE_VERSION_URL")
	}
	manifestURL := strings.TrimRight(cfg.UpdateVersionURL, "/") + "/samwafspecrule/latest.json"
	if cfg.ClientQuery != nil {
		if q := cfg.ClientQuery(); q != "" {
			manifestURL += "?" + q
		}
	}
	manifest, err := fetchSpecManifest(manifestURL)
	if err != nil {
		return info, err
	}
	if err := verifyRemoteManifest(manifest); err != nil {
		return info, fmt.Errorf("规则清单签名校验失败: %w", err)
	}
	info.LatestVersion = manifest.Version
	info.URL = manifest.URL
	info.SHA256 = manifest.SHA256
	info.KeyID = manifest.KeyID
	info.Signature = manifest.Signature
	info.Changelog = manifest.Changelog
	if manifest.Changes != nil {
		info.Changes = diffChangesAgainstLocal(CurrentSnapshot(), manifest.Changes)
	}
	info.NeedUpdate = manifest.Version != "" && CompareRuleVersion(manifest.Version, cur) > 0
	return info, nil
}

// diffChangesAgainstLocal 将远端 manifest.Changes 与本机当前已加载的规则快照做动态比对：
//   - 本机不存在的规则 → 保留为 added；
//   - 本机已存在且元数据完全一致、远端又标为 added（如首包全量清单）→ 过滤掉，不误报为“新增”；
//   - 本机已存在但名称/摘要/CVE/默认动作有变化 → 归类为 updated；
//   - 远端标为 deprecated 且本机仍存在 → 保留为 deprecated。
func diffChangesAgainstLocal(snap *GlobalSnapshot, remote []RuleChangeItem) []RuleChangeItem {
	if snap == nil || len(remote) == 0 {
		return remote
	}
	out := make([]RuleChangeItem, 0, len(remote))
	for _, c := range remote {
		localRule, exists := snap.RuleByID[c.ID]
		if !exists {
			if c.ChangeType != "deprecated" {
				c.ChangeType = "added"
				out = append(out, c)
			}
			continue
		}
		if c.ChangeType == "deprecated" {
			out = append(out, c)
			continue
		}
		sp := localRule.spec
		same := sp.Name == c.Name &&
			sp.Summary == c.Summary &&
			sp.DefaultAction == c.DefaultAction &&
			strings.Join(sp.CVEs, ",") == strings.Join(c.CVEs, ",")
		if same && c.ChangeType == "added" {
			// 本机已具备相同规则，跳过不展示
			continue
		}
		c.ChangeType = "updated"
		out = append(out, c)
	}
	return out
}

func verifyRemoteManifest(m *remoteManifest) error {
	if m == nil {
		return fmt.Errorf("清单为空")
	}
	if m.ArtifactType != ArtifactTypeSpecRule {
		return fmt.Errorf("artifact_type 不匹配: 期望 %s, 实际 %q", ArtifactTypeSpecRule, m.ArtifactType)
	}
	if m.URL == "" {
		return fmt.Errorf("清单缺少下载 URL")
	}
	filename := filepath.Base(m.URL)
	return wafsec.VerifyArtifactSignature(m.KeyID, m.Signature, m.ArtifactType, m.Version, m.SHA256, filename)
}

// ApplyUpgrade 执行专项规则库安全升级：
// lock.txt 检查 → 验签 → 下载 ZIP → SHA256 → 防 Zip Slip → 内存预编译校验 → .bak 原子替换 → 热重载（失败回滚）
func ApplyUpgrade() (*UpgradeInfo, error) {
	if !upgrading.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("正在升级中，请稍后")
	}
	defer upgrading.Store(false)

	dir := RuleDir()
	if IsLocked(dir) {
		return nil, fmt.Errorf("检测到 lock.txt，本地专项规则已被用户锁定，跳过升级")
	}

	info, err := CheckUpgrade()
	if err != nil {
		return nil, err
	}
	if !info.NeedUpdate {
		return info, fmt.Errorf("当前已是最新版本: %s", info.CurrentVersion)
	}

	if !reSafeRuleVersion.MatchString(info.LatestVersion) {
		return nil, fmt.Errorf("规则包版本号格式非法: %q", info.LatestVersion)
	}

	tmpDir := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmpDir, 0755); err != nil {
		return nil, fmt.Errorf("创建临时目录失败: %w", err)
	}
	zipPath := filepath.Join(tmpDir, fmt.Sprintf("samwafspecrule-%s.zip", info.LatestVersion))
	if err := downloadSpecZip(currentUpgradeCfg().UpdateVersionURL, info.URL, zipPath); err != nil {
		return nil, fmt.Errorf("下载规则包失败: %w", err)
	}
	defer os.Remove(zipPath)

	actualSHA, err := computeFileSHA256(zipPath)
	if err != nil {
		return nil, fmt.Errorf("计算 SHA256 失败: %w", err)
	}
	if !strings.EqualFold(actualSHA, info.SHA256) {
		return nil, fmt.Errorf("SHA256 校验失败，预期 %s, 实际 %s", info.SHA256, actualSHA)
	}

	yamlBytes, verText, err := extractSpecFromZip(zipPath)
	if err != nil {
		return nil, fmt.Errorf("解压规则包失败: %w", err)
	}
	if verText == "" {
		verText = info.LatestVersion
	}

	// 先在内存预编译与强校验，通过后再触碰磁盘文件
	if err := ApplyRawYAML(yamlBytes); err != nil {
		return nil, fmt.Errorf("新规则包校验失败，已中止升级（线上规则未受影响）: %w", err)
	}

	yamlPath := filepath.Join(dir, RuleFileName)
	bakPath := yamlPath + ".bak"
	verPath := filepath.Join(dir, VersionFileName)

	var oldYAML []byte
	if b, err := os.ReadFile(yamlPath); err == nil {
		oldYAML = b
		_ = writeFileAtomic(bakPath, b)
	}

	if err := writeFileAtomic(yamlPath, yamlBytes); err != nil {
		// 回滚内存与磁盘
		if len(oldYAML) > 0 {
			_ = ApplyRawYAML(oldYAML)
		}
		return nil, fmt.Errorf("写入新规则文件失败: %w", err)
	}
	_ = writeFileAtomic(verPath, []byte(verText+"\n"))

	info.CurrentVersion = verText
	info.NeedUpdate = false
	if cfg := currentUpgradeCfg(); cfg.NotifyFunc != nil {
		cfg.NotifyFunc(true, fmt.Sprintf("内置专项防护规则库已升级至 %s 并热生效", verText))
	}
	return info, nil
}

func fetchSpecManifest(manifestURL string) (*remoteManifest, error) {
	client := &http.Client{Timeout: upgradeHTTPTimeout}
	resp, err := client.Get(manifestURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("升级源返回状态码 %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
	if err != nil {
		return nil, err
	}
	var m remoteManifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("解析 latest.json 失败: %w", err)
	}
	return &m, nil
}

func isSameOriginURL(baseRaw, targetRaw string) bool {
	bu, err1 := url.Parse(strings.TrimSpace(baseRaw))
	tu, err2 := url.Parse(strings.TrimSpace(targetRaw))
	if err1 != nil || err2 != nil || bu.Host == "" || tu.Host == "" {
		return false
	}
	return strings.EqualFold(bu.Scheme, tu.Scheme) && strings.EqualFold(bu.Host, tu.Host)
}

// validateDownloadURL 校验规则包下载地址：
//   - 仅允许 http/https；
//   - 与已配置升级源同源时直接放行（兼容内网镜像与本地单测）；
//   - 跨源下载地址必须通过 utils.IsAllowedOutboundURL 外联守卫，拒绝内网/回环/元数据地址。
func validateDownloadURL(baseRaw, downloadRaw string) (sameOrigin bool, err error) {
	tu, err := url.Parse(strings.TrimSpace(downloadRaw))
	if err != nil || tu.Host == "" {
		return false, fmt.Errorf("非法的下载地址")
	}
	scheme := strings.ToLower(tu.Scheme)
	if scheme != "http" && scheme != "https" {
		return false, fmt.Errorf("不支持的下载地址协议: %s", scheme)
	}
	if isSameOriginURL(baseRaw, downloadRaw) {
		return true, nil
	}
	if ok, reason := utils.IsAllowedOutboundURL(downloadRaw); !ok {
		return false, fmt.Errorf("下载地址未通过外联安全校验: %s", reason)
	}
	return false, nil
}

func downloadSpecZip(baseURL, downloadURL, dstPath string) error {
	sameOrigin, err := validateDownloadURL(baseURL, downloadURL)
	if err != nil {
		return err
	}
	var client *http.Client
	if sameOrigin {
		client = &http.Client{
			Timeout: upgradeHTTPTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return fmt.Errorf("重定向次数过多")
				}
				if _, err := validateDownloadURL(baseURL, req.URL.String()); err != nil {
					return err
				}
				return nil
			},
		}
	} else {
		client = utils.SafeOutboundHTTPClient(upgradeHTTPTimeout)
	}
	resp, err := client.Get(downloadURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载返回状态码 %d", resp.StatusCode)
	}
	f, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxRuleZipBytes+1))
	if err != nil {
		return err
	}
	if n > maxRuleZipBytes {
		return fmt.Errorf("规则包体积超过 %d 字节上限", maxRuleZipBytes)
	}
	return f.Close()
}

func computeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// extractSpecFromZip 严格防 Zip Slip：仅白名单读取 builtin.yaml 与 version 普通文件，拒绝目录穿越与软链接。
func extractSpecFromZip(zipPath string) ([]byte, string, error) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, "", err
	}
	defer r.Close()

	var yamlBytes []byte
	var verText string
	for _, f := range r.File {
		name := filepath.ToSlash(f.Name)
		if strings.Contains(name, "..") || strings.HasPrefix(name, "/") {
			return nil, "", fmt.Errorf("检测到非法路径条目: %q", f.Name)
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, "", fmt.Errorf("拒绝包含软链接的规则包: %q", f.Name)
		}
		if name != RuleFileName && name != VersionFileName {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, "", err
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxRuleZipBytes))
		_ = rc.Close()
		if err != nil {
			return nil, "", err
		}
		if name == RuleFileName {
			yamlBytes = b
		} else {
			verText = strings.TrimSpace(string(b))
		}
	}
	if len(yamlBytes) == 0 {
		return nil, "", fmt.Errorf("规则包内缺少 %s", RuleFileName)
	}
	return yamlBytes, verText, nil
}
