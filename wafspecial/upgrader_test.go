package wafspecial

import (
	"SamWaf/wafsec"
	"archive/zip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitFromDir_ExtractAndLock(t *testing.T) {
	tmp := t.TempDir()
	specDir := filepath.Join(tmp, "samwafspecrule")

	// 1. 首次启动自动释放 builtin.yaml 与 version
	if err := InitFromDir(specDir); err != nil {
		t.Fatalf("InitFromDir failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(specDir, RuleFileName)); err != nil {
		t.Fatalf("expected builtin.yaml extracted: %v", err)
	}
	if ReadLocalVersion(specDir) != basePack.Version {
		t.Fatalf("unexpected local version: %q", ReadLocalVersion(specDir))
	}

	// 2. 创建 lock.txt 后，写入低版本号不会被覆写
	if err := os.WriteFile(filepath.Join(specDir, LockFileName), []byte("locked"), 0644); err != nil {
		t.Fatalf("write lock.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(specDir, VersionFileName), []byte("2020.01.01.1\n"), 0644); err != nil {
		t.Fatalf("write version: %v", err)
	}
	if err := InitFromDir(specDir); err != nil {
		t.Fatalf("InitFromDir with lock.txt failed: %v", err)
	}
	if got := ReadLocalVersion(specDir); got != "2020.01.01.1" {
		t.Fatalf("lock.txt should prevent overwrite, got version %q", got)
	}
}

func TestUpgrade_Ed25519VerifyAndTamperReject(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	const testKeyID = "test-key-2026"
	wafsec.BuiltinReleasePublicKeys[testKeyID] = base64.StdEncoding.EncodeToString(pub)
	defer delete(wafsec.BuiltinReleasePublicKeys, testKeyID)

	tmp := t.TempDir()
	specDir := filepath.Join(tmp, "samwafspecrule")
	if err := InitFromDir(specDir); err != nil {
		t.Fatalf("InitFromDir: %v", err)
	}
	defer func() { _ = ApplyRawYAML(builtinYAML) }()

	// 构造新版 YAML（版本号递增为 2099.01.01.1）
	newVer := "2099.01.01.1"
	newYAML := strings.Replace(string(builtinYAML), basePack.Version, newVer, 1)
	zipName := "samwafspecrule-" + newVer + ".zip"
	zipPath := filepath.Join(tmp, zipName)
	{
		f, _ := os.Create(zipPath)
		zw := zip.NewWriter(f)
		w1, _ := zw.Create("builtin.yaml")
		_, _ = w1.Write([]byte(newYAML))
		w2, _ := zw.Create("version")
		_, _ = w2.Write([]byte(newVer + "\n"))
		_ = zw.Close()
		_ = f.Close()
	}
	zipBytes, _ := os.ReadFile(zipPath)
	sum := sha256.Sum256(zipBytes)
	shaHex := hex.EncodeToString(sum[:])
	sigB64 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv,
		wafsec.CanonicalArtifactPayload(ArtifactTypeSpecRule, newVer, shaHex, zipName)))

	tamperSig := false
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/samwafspecrule/latest.json"):
			sig := sigB64
			if tamperSig {
				sig = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
			}
			_ = json.NewEncoder(w).Encode(remoteManifest{
				ArtifactType: ArtifactTypeSpecRule,
				Version:      newVer,
				URL:          srv.URL + "/samwafspecrule/" + zipName,
				SHA256:       shaHex,
				KeyID:        testKeyID,
				Signature:    sig,
				Changelog:    "测试新版规则包",
				Changes: []RuleChangeItem{
					{ChangeType: "added", ID: "SAMWAF-200001", Name: "NemesIIS", CVEs: []string{"CVE-2026-142748"}},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/"+zipName):
			_, _ = w.Write(zipBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ConfigureUpgrader(UpgradeConfig{UpdateVersionURL: srv.URL})

	// 1. 篡改签名必须被 CheckUpgrade 拒绝
	tamperSig = true
	if _, err := CheckUpgrade(); err == nil {
		t.Fatalf("expected tampered signature to be rejected")
	}

	// 2. 正常签名 CheckUpgrade 通过并返回 changes 明细
	tamperSig = false
	info, err := CheckUpgrade()
	if err != nil {
		t.Fatalf("CheckUpgrade failed: %v", err)
	}
	if !info.NeedUpdate || len(info.Changes) != 1 || info.Changes[0].ID != "SAMWAF-200001" {
		t.Fatalf("unexpected upgrade info: %+v", info)
	}
	if info.Changes[0].ChangeType != "updated" {
		t.Fatalf("expected existing rule with different metadata to be classified as updated, got %q", info.Changes[0].ChangeType)
	}

	// 3. ApplyUpgrade 成功热更新到 2099.01.01.1
	applied, err := ApplyUpgrade()
	if err != nil {
		t.Fatalf("ApplyUpgrade failed: %v", err)
	}
	if applied.CurrentVersion != newVer || CurrentSnapshot().PackVersion != newVer {
		t.Fatalf("expected upgraded version %s, got %s / %s", newVer, applied.CurrentVersion, CurrentSnapshot().PackVersion)
	}

	// 4. 存在 lock.txt 时 ApplyUpgrade 必须拒绝
	_ = os.WriteFile(filepath.Join(specDir, LockFileName), []byte("1"), 0644)
	if _, err := ApplyUpgrade(); err == nil || !strings.Contains(err.Error(), "lock.txt") {
		t.Fatalf("expected lock.txt rejection, got %v", err)
	}
}

func TestValidateDownloadURLBlocksCrossOriginPrivateTargets(t *testing.T) {
	base := "https://update.samwaf.com"

	same, err := validateDownloadURL(base, "https://update.samwaf.com/samwafspecrule/samwafspecrule-2026.12.15.1.zip")
	if err != nil || !same {
		t.Fatalf("same-origin official download should be allowed, got same=%v err=%v", same, err)
	}

	blocked := []string{
		"http://127.0.0.1:26666/samwafspecrule-2026.12.15.1.zip",
		"http://169.254.169.254/latest/meta-data/samwafspecrule-2026.12.15.1.zip",
		"http://10.0.0.1/samwafspecrule-2026.12.15.1.zip",
		"file:///etc/passwd",
	}
	for _, u := range blocked {
		if _, err := validateDownloadURL(base, u); err == nil {
			t.Fatalf("expected cross-origin private/non-http URL %q to be rejected", u)
		}
	}
}
