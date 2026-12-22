package wafbot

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

var reSafePackVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

const (
	ArtifactTypeBotPack = "samwafbotpack"
	maxPackZipBytes     = 10 * 1024 * 1024 // 10MB 上限
	upgradeHTTPTimeout  = 60 * time.Second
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

// ConfigureUpgrader 注入升级源配置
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

// PackChangeItem 爬虫包变更明细，供前端升级确认弹窗展示
type PackChangeItem struct {
	ChangeType string `json:"change_type"` // added | updated | removed
	Code       string `json:"code"`
	Name       string `json:"name"`
	Summary    string `json:"summary"`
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
	Changes        []PackChangeItem `json:"changes"`
	NeedUpdate     bool             `json:"need_update"`
	Locked         bool             `json:"locked"`
	LastCheckAt    string           `json:"last_check_at"`
}

type remoteBotManifest struct {
	ArtifactType string           `json:"artifact_type"`
	Version      string           `json:"version"`
	URL          string           `json:"url"`
	SHA256       string           `json:"sha256"`
	KeyID        string           `json:"key_id"`
	Signature    string           `json:"signature"`
	Changelog    string           `json:"changelog"`
	Changes      []PackChangeItem `json:"changes"`
	BuiltAt      string           `json:"built_at"`
}

// CheckUpgrade 查询远端 samwafbotpack/latest.json 并强制执行 Ed25519 验签（fail-closed）
func CheckUpgrade() (*UpgradeInfo, error) {
	dir := PackDir()
	cur := ReadLocalVersion(dir)
	info := &UpgradeInfo{
		CurrentVersion: cur,
		Locked:         IsLocked(dir),
		Changes:        []PackChangeItem{},
		LastCheckAt:    time.Now().Format(time.RFC3339),
	}
	cfg := currentUpgradeCfg()
	if cfg.UpdateVersionURL == "" {
		return info, fmt.Errorf("未配置升级源 GUPDATE_VERSION_URL")
	}
	manifestURL := strings.TrimRight(cfg.UpdateVersionURL, "/") + "/samwafbotpack/latest.json"
	if cfg.ClientQuery != nil {
		if q := cfg.ClientQuery(); q != "" {
			manifestURL += "?" + q
		}
	}
	manifest, err := fetchBotManifest(manifestURL)
	if err != nil {
		return info, err
	}
	if err := verifyRemoteManifest(manifest); err != nil {
		return info, fmt.Errorf("爬虫库清单签名校验失败: %w", err)
	}
	info.LatestVersion = manifest.Version
	info.URL = manifest.URL
	info.SHA256 = manifest.SHA256
	info.KeyID = manifest.KeyID
	info.Signature = manifest.Signature
	info.Changelog = manifest.Changelog
	if manifest.Changes != nil {
		info.Changes = manifest.Changes
	}
	info.NeedUpdate = manifest.Version != "" && ComparePackVersion(manifest.Version, cur) > 0
	return info, nil
}

func verifyRemoteManifest(m *remoteBotManifest) error {
	if m == nil {
		return fmt.Errorf("清单为空")
	}
	if m.ArtifactType != ArtifactTypeBotPack {
		return fmt.Errorf("artifact_type 不匹配: 期望 %s, 实际 %q", ArtifactTypeBotPack, m.ArtifactType)
	}
	if m.URL == "" {
		return fmt.Errorf("清单缺少下载 URL")
	}
	filename := filepath.Base(m.URL)
	return wafsec.VerifyArtifactSignature(m.KeyID, m.Signature, m.ArtifactType, m.Version, m.SHA256, filename)
}

// ApplyUpgrade 执行爬虫库安全升级（与 wafspecial.ApplyUpgrade 同构）：
// lock.txt 检查 → 验签 → 下载 ZIP → SHA256 → 防 Zip Slip → 内存预编译校验 → .bak 原子替换 → 热重载
func ApplyUpgrade() (*UpgradeInfo, error) {
	if !upgrading.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("正在升级中，请稍后")
	}
	defer upgrading.Store(false)

	dir := PackDir()
	if IsLocked(dir) {
		return nil, fmt.Errorf("检测到 lock.txt，本地爬虫库已被用户锁定，跳过升级")
	}

	info, err := CheckUpgrade()
	if err != nil {
		return nil, err
	}
	if !info.NeedUpdate {
		return info, fmt.Errorf("当前已是最新版本: %s", info.CurrentVersion)
	}
	if !reSafePackVersion.MatchString(info.LatestVersion) {
		return nil, fmt.Errorf("爬虫包版本号格式非法: %q", info.LatestVersion)
	}

	tmpDir := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmpDir, 0755); err != nil {
		return nil, fmt.Errorf("创建临时目录失败: %w", err)
	}
	zipPath := filepath.Join(tmpDir, fmt.Sprintf("samwafbotpack-%s.zip", info.LatestVersion))
	if err := downloadBotZip(currentUpgradeCfg().UpdateVersionURL, info.URL, zipPath); err != nil {
		return nil, fmt.Errorf("下载爬虫包失败: %w", err)
	}
	defer os.Remove(zipPath)

	actualSHA, err := computeFileSHA256(zipPath)
	if err != nil {
		return nil, fmt.Errorf("计算 SHA256 失败: %w", err)
	}
	if !strings.EqualFold(actualSHA, info.SHA256) {
		return nil, fmt.Errorf("SHA256 校验失败，预期 %s, 实际 %s", info.SHA256, actualSHA)
	}

	yamlBytes, verText, err := extractPackFromZip(zipPath)
	if err != nil {
		return nil, fmt.Errorf("解压爬虫包失败: %w", err)
	}
	if verText == "" {
		verText = info.LatestVersion
	}

	// 先在内存预编译与强校验，通过后再触碰磁盘文件
	if err := ApplyRawYAML(yamlBytes); err != nil {
		return nil, fmt.Errorf("新爬虫包校验失败，已中止升级（线上识别未受影响）: %w", err)
	}

	yamlPath := filepath.Join(dir, PackFileName)
	bakPath := yamlPath + ".bak"
	verPath := filepath.Join(dir, VersionFileName)

	var oldYAML []byte
	if b, err := os.ReadFile(yamlPath); err == nil {
		oldYAML = b
		_ = writeFileAtomic(bakPath, b)
	}
	if err := writeFileAtomic(yamlPath, yamlBytes); err != nil {
		if len(oldYAML) > 0 {
			_ = ApplyRawYAML(oldYAML)
		}
		return nil, fmt.Errorf("写入新爬虫包文件失败: %w", err)
	}
	_ = writeFileAtomic(verPath, []byte(verText+"\n"))

	info.CurrentVersion = verText
	info.NeedUpdate = false
	if cfg := currentUpgradeCfg(); cfg.NotifyFunc != nil {
		cfg.NotifyFunc(true, fmt.Sprintf("搜索引擎爬虫库已升级至 %s 并热生效", verText))
	}
	return info, nil
}

func fetchBotManifest(manifestURL string) (*remoteBotManifest, error) {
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
	var m remoteBotManifest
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

func downloadBotZip(baseURL, downloadURL, dstPath string) error {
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
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxPackZipBytes+1))
	if err != nil {
		return err
	}
	if n > maxPackZipBytes {
		return fmt.Errorf("爬虫包体积超过 %d 字节上限", maxPackZipBytes)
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

func extractPackFromZip(zipPath string) ([]byte, string, error) {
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
			return nil, "", fmt.Errorf("拒绝包含软链接的爬虫包: %q", f.Name)
		}
		if name != PackFileName && name != VersionFileName {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, "", err
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxPackZipBytes))
		_ = rc.Close()
		if err != nil {
			return nil, "", err
		}
		if name == PackFileName {
			yamlBytes = b
		} else {
			verText = strings.TrimSpace(string(b))
		}
	}
	if len(yamlBytes) == 0 {
		return nil, "", fmt.Errorf("爬虫包内缺少 %s", PackFileName)
	}
	return yamlBytes, verText, nil
}
