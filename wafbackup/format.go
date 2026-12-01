package wafbackup

import (
	"SamWaf/wafsec"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	FormatVersionCurrent = 1
	ProductName          = "SamWaf"
	SchemaModeGenericV1  = "gorm_generic_v1"

	EntryManifest   = "manifest.json"
	EntryPayloadEnc = "payload.enc"

	MaxUploadBytes       = 32 << 20  // 32 MB 上传上限
	MaxManifestBytes     = 64 << 10  // 64 KB manifest 上限
	MaxPayloadEncBytes   = 64 << 20  // 64 MB 密文载荷上限
	MaxDecompressedBytes = 128 << 20 // 128 MB 解压后 JSON 上限（防 Zip Bomb）

	MinPassphraseLen = 8

	// KDF 安全上下界（防止恶意包构造超大内存参数触发 OOM DoS）
	minKDFTime      uint32 = 1
	maxKDFTime      uint32 = 10
	minKDFMemoryKiB uint32 = 8 * 1024
	maxKDFMemoryKiB uint32 = 256 * 1024
	minKDFThreads   uint8  = 1
	maxKDFThreads   uint8  = 8
	kdfKeyLen       uint32 = 32
	kdfSaltLen             = 16
	gcmNonceLen            = 12
)

// 默认 Argon2id 参数（单测中可通过包内变量调小加速）。
var (
	defaultKDFTime      uint32 = 3
	defaultKDFMemoryKiB uint32 = 64 * 1024
	defaultKDFThreads   uint8  = 2
)

// KDFParams 描述 Argon2id 派生参数。
type KDFParams struct {
	Name      string `json:"name"`
	SaltB64   string `json:"salt_b64"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
	KeyLen    uint32 `json:"key_len"`
}

// Manifest 是 .samwafconfig 包头明文元信息，不含任何业务域名/IP/密钥。
type Manifest struct {
	FormatVersion   int            `json:"format_version"`
	Product         string         `json:"product"`
	SamWafVersion   string         `json:"samwaf_version"`
	SchemaMode      string         `json:"schema_mode"`
	ExportedAt      string         `json:"exported_at"`
	Encrypted       bool           `json:"encrypted"`
	KeyMode         string         `json:"key_mode,omitempty"` // "passphrase"（默认）| "local_dek"（本机自动快照）
	KDF             *KDFParams     `json:"kdf,omitempty"`
	Cipher          string         `json:"cipher"`
	ContainsSecrets bool           `json:"contains_secrets"`
	Note            string         `json:"note"`
	Modules         map[string]int `json:"modules"`
	PayloadSHA256   string         `json:"payload_sha256"`
}

// PayloadMeta 保存跨机迁移必需的元信息（存放在加密载荷内部）。
type PayloadMeta struct {
	GlobalHostCode string `json:"global_host_code"`
	SourceVersion  string `json:"source_version"`
	ExportedAt     string `json:"exported_at"`
}

// Payload 是加密压缩载荷的明文结构：按真实表名存放通用行数组。
type Payload struct {
	Meta   PayloadMeta                 `json:"meta"`
	Tables map[string][]map[string]any `json:"tables"`
}

// ValidatePassphrase 校验导出备份口令强度。
func ValidatePassphrase(passphrase string) error {
	if len([]rune(passphrase)) < MinPassphraseLen {
		return fmt.Errorf("备份口令长度不能少于 %d 位", MinPassphraseLen)
	}
	return nil
}

// EncodeArchive 使用口令（Argon2id + AES-256-GCM，AAD 绑定 manifest.json 原文）生成 .samwafconfig。
func EncodeArchive(manifest Manifest, payload Payload, passphrase string) ([]byte, error) {
	if err := ValidatePassphrase(passphrase); err != nil {
		return nil, err
	}
	salt := make([]byte, kdfSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("生成随机盐失败: %w", err)
	}
	kdf := &KDFParams{
		Name:      "argon2id",
		SaltB64:   base64.StdEncoding.EncodeToString(salt),
		Time:      defaultKDFTime,
		MemoryKiB: defaultKDFMemoryKiB,
		Threads:   defaultKDFThreads,
		KeyLen:    kdfKeyLen,
	}
	key := argon2.IDKey([]byte(passphrase), salt, kdf.Time, kdf.MemoryKiB, kdf.Threads, kdf.KeyLen)
	manifest.KeyMode = "passphrase"
	manifest.KDF = kdf
	return encodeArchiveWithKey(manifest, payload, key)
}

// EncodeLocalDEKArchive 使用本机 DEK 生成本地自动快照（不依赖用户口令）。
func EncodeLocalDEKArchive(manifest Manifest, payload Payload) ([]byte, error) {
	if !wafsec.DataKeyReady() {
		return nil, errors.New("本机数据密钥未初始化，无法生成本地快照")
	}
	rawKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, rawKey); err != nil {
		return nil, fmt.Errorf("生成快照随机密钥失败: %w", err)
	}
	wrapped, err := wafsec.DataEncrypt(base64.StdEncoding.EncodeToString(rawKey))
	if err != nil {
		return nil, fmt.Errorf("封装快照密钥失败: %w", err)
	}
	manifest.KeyMode = "local_dek"
	manifest.KDF = &KDFParams{
		Name:    "local_dek_wrap",
		SaltB64: wrapped,
	}
	return encodeArchiveWithKey(manifest, payload, rawKey)
}

func encodeArchiveWithKey(manifest Manifest, payload Payload, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("加密密钥长度非法")
	}
	gzBytes, err := marshalAndGzip(payload)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(gzBytes)

	manifest.FormatVersion = FormatVersionCurrent
	manifest.Product = ProductName
	manifest.SchemaMode = SchemaModeGenericV1
	if manifest.ExportedAt == "" {
		manifest.ExportedAt = time.Now().Format(time.RFC3339)
	}
	manifest.Encrypted = true
	manifest.Cipher = "aes-256-gcm"
	manifest.PayloadSHA256 = hex.EncodeToString(sum[:])
	if manifest.Modules == nil {
		manifest.Modules = map[string]int{}
	}
	manifest.Note = strings.TrimSpace(manifest.Note)
	if runes := []rune(manifest.Note); len(runes) > 120 {
		manifest.Note = string(runes[:120])
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("序列化 manifest 失败: %w", err)
	}
	if len(manifestBytes) > MaxManifestBytes {
		return nil, errors.New("manifest 体积超出上限")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	// AAD 绑定 manifest.json 原文字节：任何对包头的篡改都会在解密验签阶段被拒。
	sealed := gcm.Seal(nonce, nonce, gzBytes, manifestBytes)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if err := writeZipEntry(zw, EntryManifest, manifestBytes); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := writeZipEntry(zw, EntryPayloadEnc, sealed); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("完成 ZIP 写入失败: %w", err)
	}
	return buf.Bytes(), nil
}

// InspectArchive 只读解析并校验 .samwafconfig 包头（不需要口令）。
func InspectArchive(data []byte) (*Manifest, error) {
	manifestBytes, _, err := extractZipEntries(data)
	if err != nil {
		return nil, err
	}
	m, err := parseAndValidateManifest(manifestBytes)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// DecodeArchive 使用备份口令解开并校验 .samwafconfig。
func DecodeArchive(data []byte, passphrase string) (*Manifest, *Payload, error) {
	if passphrase == "" {
		return nil, nil, errors.New("请输入备份口令")
	}
	manifestBytes, encBytes, err := extractZipEntries(data)
	if err != nil {
		return nil, nil, err
	}
	m, err := parseAndValidateManifest(manifestBytes)
	if err != nil {
		return nil, nil, err
	}
	if m.KeyMode != "" && m.KeyMode != "passphrase" {
		return nil, nil, errors.New("该文件为本机内部快照格式，请通过回滚接口恢复")
	}
	if m.KDF == nil || m.KDF.Name != "argon2id" {
		return nil, nil, errors.New("不支持的密钥派生算法")
	}
	if err := validateKDFBounds(m.KDF); err != nil {
		return nil, nil, err
	}
	salt, err := base64.StdEncoding.DecodeString(m.KDF.SaltB64)
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return nil, nil, errors.New("备份文件盐值格式非法")
	}
	key := argon2.IDKey([]byte(passphrase), salt, m.KDF.Time, m.KDF.MemoryKiB, m.KDF.Threads, m.KDF.KeyLen)
	payload, err := decryptAndUnpack(manifestBytes, encBytes, m, key)
	if err != nil {
		return nil, nil, err
	}
	return m, payload, nil
}

// DecodeLocalDEKArchive 使用本机 DEK 解开自动快照文件。
func DecodeLocalDEKArchive(data []byte) (*Manifest, *Payload, error) {
	if !wafsec.DataKeyReady() {
		return nil, nil, errors.New("本机数据密钥未初始化")
	}
	manifestBytes, encBytes, err := extractZipEntries(data)
	if err != nil {
		return nil, nil, err
	}
	m, err := parseAndValidateManifest(manifestBytes)
	if err != nil {
		return nil, nil, err
	}
	if m.KeyMode != "local_dek" || m.KDF == nil || m.KDF.Name != "local_dek_wrap" {
		return nil, nil, errors.New("文件不是有效的本机自动快照")
	}
	plainKeyB64, err := wafsec.DataDecrypt(m.KDF.SaltB64, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("解封本机快照密钥失败: %w", err)
	}
	rawKey, err := base64.StdEncoding.DecodeString(plainKeyB64)
	if err != nil || len(rawKey) != 32 {
		return nil, nil, errors.New("本机快照密钥内容损坏")
	}
	payload, err := decryptAndUnpack(manifestBytes, encBytes, m, rawKey)
	if err != nil {
		return nil, nil, err
	}
	return m, payload, nil
}

func decryptAndUnpack(manifestBytes, encBytes []byte, m *Manifest, key []byte) (*Payload, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(encBytes) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("备份文件密文载荷损坏或被截断")
	}
	nonce := encBytes[:gcm.NonceSize()]
	ct := encBytes[gcm.NonceSize():]
	gzBytes, err := gcm.Open(nil, nonce, ct, manifestBytes)
	if err != nil {
		return nil, errors.New("解密失败：备份口令错误或文件已被篡改")
	}
	sum := sha256.Sum256(gzBytes)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), m.PayloadSHA256) {
		return nil, errors.New("备份文件完整性校验失败（SHA-256 不匹配）")
	}
	payload, err := gunzipAndUnmarshal(gzBytes)
	if err != nil {
		return nil, err
	}
	return payload, nil
}

func extractZipEntries(data []byte) (manifestBytes, encBytes []byte, err error) {
	if len(data) == 0 {
		return nil, nil, errors.New("备份文件内容为空")
	}
	if len(data) > MaxPayloadEncBytes+MaxManifestBytes {
		return nil, nil, errors.New("备份文件体积超出安全上限")
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, nil, errors.New("不是合法的 .samwafconfig 文件（ZIP 结构解析失败）")
	}
	if len(zr.File) != 2 {
		return nil, nil, fmt.Errorf("备份包结构非法：期望 2 个顶层条目，实际 %d 个", len(zr.File))
	}
	seen := map[string]bool{}
	for _, f := range zr.File {
		name := f.Name
		if f.FileInfo().IsDir() || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
			return nil, nil, fmt.Errorf("备份包包含非法条目路径: %s", name)
		}
		if seen[name] {
			return nil, nil, fmt.Errorf("备份包包含重复条目: %s", name)
		}
		seen[name] = true
		switch name {
		case EntryManifest:
			manifestBytes, err = readLimitedZipFile(f, MaxManifestBytes)
			if err != nil {
				return nil, nil, fmt.Errorf("读取 %s 失败: %w", EntryManifest, err)
			}
		case EntryPayloadEnc:
			encBytes, err = readLimitedZipFile(f, MaxPayloadEncBytes)
			if err != nil {
				return nil, nil, fmt.Errorf("读取 %s 失败: %w", EntryPayloadEnc, err)
			}
		default:
			return nil, nil, fmt.Errorf("备份包包含未允许的条目: %s", name)
		}
	}
	if len(manifestBytes) == 0 || len(encBytes) == 0 {
		return nil, nil, errors.New("备份包缺少必要条目")
	}
	return manifestBytes, encBytes, nil
}

func readLimitedZipFile(f *zip.File, maxBytes int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("条目 %s 超过大小上限 (%d 字节)", f.Name, maxBytes)
	}
	return b, nil
}

func parseAndValidateManifest(raw []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("manifest.json 解析失败: %w", err)
	}
	if m.Product != ProductName {
		return nil, fmt.Errorf("不是 SamWaf 配置备份包（product=%q）", m.Product)
	}
	if m.FormatVersion < 1 || m.FormatVersion > FormatVersionCurrent {
		return nil, fmt.Errorf("不支持的备份格式版本 %d（当前支持到版本 %d，请先升级 SamWaf）", m.FormatVersion, FormatVersionCurrent)
	}
	if !m.Encrypted || m.Cipher != "aes-256-gcm" {
		return nil, errors.New("备份包加密元数据非法")
	}
	if len(m.PayloadSHA256) != 64 {
		return nil, errors.New("备份包缺少有效的完整性摘要")
	}
	return &m, nil
}

func validateKDFBounds(k *KDFParams) error {
	if k.Time < minKDFTime || k.Time > maxKDFTime {
		return fmt.Errorf("KDF time 参数超出安全范围: %d", k.Time)
	}
	if k.MemoryKiB < minKDFMemoryKiB || k.MemoryKiB > maxKDFMemoryKiB {
		return fmt.Errorf("KDF memory 参数超出安全范围: %d", k.MemoryKiB)
	}
	if k.Threads < minKDFThreads || k.Threads > maxKDFThreads {
		return fmt.Errorf("KDF threads 参数超出安全范围: %d", k.Threads)
	}
	if k.KeyLen != kdfKeyLen {
		return fmt.Errorf("KDF key_len 非法: %d", k.KeyLen)
	}
	return nil
}

func writeZipEntry(zw *zip.Writer, name string, data []byte) error {
	hdr := &zip.FileHeader{
		Name:     name,
		Method:   zip.Store, // payload 已经过 gzip+加密，不再重复 deflate
		Modified: time.Now(),
	}
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func marshalAndGzip(payload Payload) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("序列化载荷失败: %w", err)
	}
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func gunzipAndUnmarshal(gzBytes []byte) (*Payload, error) {
	gr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		return nil, fmt.Errorf("解压备份载荷失败: %w", err)
	}
	defer gr.Close()
	raw, err := io.ReadAll(io.LimitReader(gr, MaxDecompressedBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取解压载荷失败: %w", err)
	}
	if int64(len(raw)) > MaxDecompressedBytes {
		return nil, errors.New("解压后配置数据超过安全大小上限")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // 保留大整数精度（避免 float64 截断 int64）
	var p Payload
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("解析备份载荷 JSON 失败: %w", err)
	}
	if p.Tables == nil {
		p.Tables = map[string][]map[string]any{}
	}
	return &p, nil
}
