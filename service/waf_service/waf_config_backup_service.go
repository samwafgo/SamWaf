package waf_service

import (
	"SamWaf/global"
	"SamWaf/utils"
	"SamWaf/wafbackup"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	previewTokenTTL     = 10 * time.Minute
	maxPreviewStoreSize = 3
)

type previewSession struct {
	Token     string
	Account   string
	CreatedAt time.Time
	ExpiresAt time.Time
	Manifest  *wafbackup.Manifest
	Payload   *wafbackup.Payload
}

// ReloadItemResult 描述单个子系统在导入后的热重载状态。
type ReloadItemResult struct {
	Key    string `json:"key"`
	Name   string `json:"name"`
	Status string `json:"status"` // "ok" | "skipped" | "warn"
	Detail string `json:"detail"`
}

// ConfigBackupSummaryResp 返回导出首屏所需全部汇总数据及本机快照列表。
type ConfigBackupSummaryResp struct {
	*wafbackup.InstanceSummary
	Snapshots []wafbackup.SnapshotInfo `json:"snapshots"`
}

// ConfigBackupPreviewResp 预检结果 + 短效 preview_token。
type ConfigBackupPreviewResp struct {
	PreviewToken string                   `json:"preview_token"`
	ExpiresAt    string                   `json:"expires_at"`
	Preview      *wafbackup.PreviewResult `json:"preview"`
}

// ConfigBackupApplyResp 导入/回滚执行结果。
type ConfigBackupApplyResp struct {
	Apply         *wafbackup.ApplyResult `json:"apply"`
	SnapshotFile  string                 `json:"snapshot_file,omitempty"`
	ReloadResults []ReloadItemResult     `json:"reload_results"`
	ElapsedMs     int64                  `json:"elapsed_ms"`
}

type WafConfigBackupService struct {
	previewMu sync.Mutex
	previews  map[string]*previewSession
	applyMu   sync.Mutex
}

var WafConfigBackupServiceApp = &WafConfigBackupService{
	previews: make(map[string]*previewSession),
}

// GetSummary 获取当前实例可备份模块计数、排除清单与本机回滚快照列表。
func (s *WafConfigBackupService) GetSummary() (*ConfigBackupSummaryResp, error) {
	sum, err := wafbackup.BuildSummary(
		global.GWAF_LOCAL_DB,
		global.GWAF_TENANT_ID,
		global.GWAF_USER_CODE,
		global.GWAF_RELEASE_VERSION,
	)
	if err != nil {
		return nil, err
	}
	snaps, err := wafbackup.ListLocalSnapshots(utils.GetCurrentDir())
	if err != nil {
		snaps = []wafbackup.SnapshotInfo{}
	}
	return &ConfigBackupSummaryResp{
		InstanceSummary: sum,
		Snapshots:       snaps,
	}, nil
}

// Export 生成加密的 .samwafconfig 配置包。
func (s *WafConfigBackupService) Export(req wafbackup.ExportRequest) (*wafbackup.ExportResult, error) {
	req.TenantID = global.GWAF_TENANT_ID
	req.UserCode = global.GWAF_USER_CODE
	req.SamWafVersion = global.GWAF_RELEASE_VERSION
	return wafbackup.ExportArchive(global.GWAF_LOCAL_DB, req)
}

// Inspect 只读识别 .samwafconfig 包头（不需口令）。
func (s *WafConfigBackupService) Inspect(raw []byte) (*wafbackup.Manifest, error) {
	return wafbackup.InspectArchive(raw)
}

// PreviewUpload 解密上传的 .samwafconfig 并执行只读预检，签发绑定当前账号的 10 分钟 preview_token。
func (s *WafConfigBackupService) PreviewUpload(raw []byte, passphrase, account string) (*ConfigBackupPreviewResp, error) {
	manifest, payload, err := wafbackup.DecodeArchive(raw, passphrase)
	if err != nil {
		return nil, err
	}
	prev, err := wafbackup.PreviewImport(global.GWAF_LOCAL_DB, manifest, payload, wafbackup.ImportOptions{
		Mode:          wafbackup.ImportModeReplace,
		TenantID:      global.GWAF_TENANT_ID,
		UserCode:      global.GWAF_USER_CODE,
		TargetVersion: global.GWAF_RELEASE_VERSION,
	})
	if err != nil {
		return nil, err
	}

	token, err := genPreviewToken()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	sess := &previewSession{
		Token:     token,
		Account:   account,
		CreatedAt: now,
		ExpiresAt: now.Add(previewTokenTTL),
		Manifest:  manifest,
		Payload:   payload,
	}

	s.previewMu.Lock()
	s.evictExpiredLocked(now)
	// 上限控制：超出最大缓存数时淘汰最旧的一条，防止内存堆积。
	for len(s.previews) >= maxPreviewStoreSize {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range s.previews {
			if oldestKey == "" || v.CreatedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.CreatedAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(s.previews, oldestKey)
	}
	s.previews[token] = sess
	s.previewMu.Unlock()

	return &ConfigBackupPreviewResp{
		PreviewToken: token,
		ExpiresAt:    sess.ExpiresAt.Format(time.RFC3339),
		Preview:      prev,
	}, nil
}

// RePreview 使用已颁发的 preview_token 重新计算勾选模块/导入模式下的差异与孤儿统计（无需重传文件）。
func (s *WafConfigBackupService) RePreview(token, account string, modules []string, mode, conflictPolicy string) (*ConfigBackupPreviewResp, error) {
	sess, err := s.getPreviewSession(token, account)
	if err != nil {
		return nil, err
	}
	if mode == "" {
		mode = wafbackup.ImportModeReplace
	}
	prev, err := wafbackup.PreviewImport(global.GWAF_LOCAL_DB, sess.Manifest, sess.Payload, wafbackup.ImportOptions{
		Modules:        modules,
		Mode:           mode,
		ConflictPolicy: conflictPolicy,
		TenantID:       global.GWAF_TENANT_ID,
		UserCode:       global.GWAF_USER_CODE,
		TargetVersion:  global.GWAF_RELEASE_VERSION,
	})
	if err != nil {
		return nil, err
	}
	return &ConfigBackupPreviewResp{
		PreviewToken: sess.Token,
		ExpiresAt:    sess.ExpiresAt.Format(time.RFC3339),
		Preview:      prev,
	}, nil
}

// Apply 持互斥锁执行：自动本机快照 → 单事务原子写入 → 消费 preview_token → 触发全子系统零空档热重载。
func (s *WafConfigBackupService) Apply(
	token, account string,
	modules []string,
	mode, conflictPolicy string,
	reloadFn func([]string) []ReloadItemResult,
) (*ConfigBackupApplyResp, error) {
	if !s.applyMu.TryLock() {
		return nil, errors.New("当前已有配置导入或回滚任务正在执行，请稍后再试")
	}
	defer s.applyMu.Unlock()

	start := time.Now()
	sess, err := s.getPreviewSession(token, account)
	if err != nil {
		return nil, err
	}

	// 1. 导入前先自动保存一份本机 DEK 加密快照，供误操作一键回滚。
	snapNote := fmt.Sprintf("%s导入前自动留档 · %s", modeDisplayName(mode), account)
	snapRes, err := wafbackup.ExportAllAsLocalSnapshot(
		global.GWAF_LOCAL_DB,
		global.GWAF_TENANT_ID,
		global.GWAF_USER_CODE,
		global.GWAF_RELEASE_VERSION,
		snapNote,
	)
	if err != nil {
		return nil, fmt.Errorf("导入前生成本机自动回滚快照失败（已终止导入以保护现网配置）: %w", err)
	}
	snapFile, err := wafbackup.SaveLocalSnapshot(utils.GetCurrentDir(), snapRes.ArchiveBytes)
	if err != nil {
		return nil, fmt.Errorf("保存本机自动回滚快照失败（已终止导入）: %w", err)
	}

	// 2. 单事务原子写入。
	applyRes, err := wafbackup.ApplyImport(global.GWAF_LOCAL_DB, sess.Manifest, sess.Payload, wafbackup.ImportOptions{
		Modules:        modules,
		Mode:           mode,
		ConflictPolicy: conflictPolicy,
		TenantID:       global.GWAF_TENANT_ID,
		UserCode:       global.GWAF_USER_CODE,
		TargetVersion:  global.GWAF_RELEASE_VERSION,
	})
	if err != nil {
		return nil, err
	}

	// 3. 成功后销毁一次性 preview_token。
	s.deletePreviewSession(token)

	// 4. 触发全子系统零空档热重载。
	var reloads []ReloadItemResult
	if reloadFn != nil {
		reloads = reloadFn(applyRes.ImportedModules)
	}

	return &ConfigBackupApplyResp{
		Apply:         applyRes,
		SnapshotFile:  snapFile,
		ReloadResults: reloads,
		ElapsedMs:     time.Since(start).Milliseconds(),
	}, nil
}

// Rollback 从本机自动快照一键还原配置并热重载。
func (s *WafConfigBackupService) Rollback(
	fileName, account string,
	reloadFn func([]string) []ReloadItemResult,
) (*ConfigBackupApplyResp, error) {
	if !s.applyMu.TryLock() {
		return nil, errors.New("当前已有配置导入或回滚任务正在执行，请稍后再试")
	}
	defer s.applyMu.Unlock()

	start := time.Now()
	raw, err := wafbackup.ReadLocalSnapshot(utils.GetCurrentDir(), fileName)
	if err != nil {
		return nil, err
	}
	manifest, payload, err := wafbackup.DecodeLocalDEKArchive(raw)
	if err != nil {
		return nil, err
	}

	applyRes, err := wafbackup.ApplyImport(global.GWAF_LOCAL_DB, manifest, payload, wafbackup.ImportOptions{
		Mode:          wafbackup.ImportModeReplace,
		TenantID:      global.GWAF_TENANT_ID,
		UserCode:      global.GWAF_USER_CODE,
		TargetVersion: global.GWAF_RELEASE_VERSION,
	})
	if err != nil {
		return nil, err
	}

	var reloads []ReloadItemResult
	if reloadFn != nil {
		reloads = reloadFn(applyRes.ImportedModules)
	}
	return &ConfigBackupApplyResp{
		Apply:         applyRes,
		SnapshotFile:  fileName,
		ReloadResults: reloads,
		ElapsedMs:     time.Since(start).Milliseconds(),
	}, nil
}

// DeleteSnapshot 删除指定本机自动快照。
func (s *WafConfigBackupService) DeleteSnapshot(fileName string) error {
	return wafbackup.DeleteLocalSnapshot(utils.GetCurrentDir(), fileName)
}

func (s *WafConfigBackupService) getPreviewSession(token, account string) (*previewSession, error) {
	if token == "" {
		return nil, errors.New("缺少预检凭证 preview_token")
	}
	s.previewMu.Lock()
	defer s.previewMu.Unlock()
	now := time.Now()
	s.evictExpiredLocked(now)
	sess, ok := s.previews[token]
	if !ok {
		return nil, errors.New("预检凭证已过期或不存在，请重新上传备份文件")
	}
	if sess.Account != account {
		return nil, errors.New("预检凭证与当前登录账号不匹配")
	}
	return sess, nil
}

func (s *WafConfigBackupService) deletePreviewSession(token string) {
	s.previewMu.Lock()
	delete(s.previews, token)
	s.previewMu.Unlock()
}

func (s *WafConfigBackupService) evictExpiredLocked(now time.Time) {
	for k, v := range s.previews {
		if now.After(v.ExpiresAt) {
			delete(s.previews, k)
		}
	}
}

func genPreviewToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func modeDisplayName(mode string) string {
	if mode == wafbackup.ImportModeMerge {
		return "合并"
	}
	return "覆盖"
}
