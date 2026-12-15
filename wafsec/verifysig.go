package wafsec

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const ArtifactSigProtocolV1 = "samwaf-sig-v1"

// BuiltinReleasePublicKeys 内置官方发布验签公钥表（按 key_id 索引，支持多钥平滑轮换）。
// 可供专项规则库(samwafspecrule)、OWASP 规则库、IP 库、离线升级包(.swup)等所有发布制品复用。
var BuiltinReleasePublicKeys = map[string]string{
	"samwaf-rel-2026": "Umj23pV51NOE9eGzIMNFgYZYdFaaFI6n4AhhdI3HFng=",
}

// CanonicalArtifactPayload 构造防歧义的规范化签名原文：
// 将协议版本、制品类型(防跨包替换)、版本号、SHA256 与文件名按固定 5 行锁定。
func CanonicalArtifactPayload(artifactType, version, sha256Hex, filename string) []byte {
	s := fmt.Sprintf("%s\n%s\n%s\n%s\n%s",
		ArtifactSigProtocolV1,
		strings.TrimSpace(artifactType),
		strings.TrimSpace(version),
		strings.ToLower(strings.TrimSpace(sha256Hex)),
		strings.TrimSpace(filename),
	)
	return []byte(s)
}

// LookupReleasePublicKey 按 key_id 查找内置 Ed25519 公钥。
func LookupReleasePublicKey(keyID string) (ed25519.PublicKey, error) {
	b64, ok := BuiltinReleasePublicKeys[strings.TrimSpace(keyID)]
	if !ok || b64 == "" {
		return nil, fmt.Errorf("未知的签名公钥标识 key_id=%q", keyID)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("内置公钥格式异常 key_id=%q", keyID)
	}
	return ed25519.PublicKey(raw), nil
}

// VerifyArtifactSignature 使用内置公钥表对发布制品清单执行 Ed25519 验签（严格 fail-closed）。
func VerifyArtifactSignature(keyID, sigBase64, artifactType, version, sha256Hex, filename string) error {
	pub, err := LookupReleasePublicKey(keyID)
	if err != nil {
		return err
	}
	return VerifyArtifactWithPubKey(pub, sigBase64, artifactType, version, sha256Hex, filename)
}

// VerifyArtifactWithPubKey 使用指定 Ed25519 公钥执行制品验签（便于单元测试与密钥轮换测试）。
func VerifyArtifactWithPubKey(pub ed25519.PublicKey, sigBase64, artifactType, version, sha256Hex, filename string) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("公钥长度非法")
	}
	sigBase64 = strings.TrimSpace(sigBase64)
	if sigBase64 == "" {
		return errors.New("缺少发布签名 signature")
	}
	sig, err := base64.StdEncoding.DecodeString(sigBase64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("发布签名格式非法")
	}
	if strings.TrimSpace(artifactType) == "" || strings.TrimSpace(version) == "" ||
		len(strings.TrimSpace(sha256Hex)) != 64 || strings.TrimSpace(filename) == "" {
		return errors.New("签名元数据字段不完整")
	}
	payload := CanonicalArtifactPayload(artifactType, version, sha256Hex, filename)
	if !ed25519.Verify(pub, payload, sig) {
		return errors.New("Ed25519 签名验证失败，制品可能已被篡改")
	}
	return nil
}
