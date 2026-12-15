package wafsec

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func TestVerifyArtifactSignature(t *testing.T) {
	if _, err := LookupReleasePublicKey("samwaf-rel-2026"); err != nil {
		t.Fatalf("builtin public key samwaf-rel-2026 should be valid: %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sha := strings.Repeat("a", 64)
	payload := CanonicalArtifactPayload("samwafspecrule", "2026.12.15.1", sha, "samwafspecrule-2026.12.15.1.zip")
	sigB64 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))

	if err := VerifyArtifactWithPubKey(pub, sigB64, "samwafspecrule", "2026.12.15.1", sha, "samwafspecrule-2026.12.15.1.zip"); err != nil {
		t.Fatalf("expected valid signature to pass, got %v", err)
	}
	// 跨包替换 artifact_type 必须失败
	if err := VerifyArtifactWithPubKey(pub, sigB64, "owasp-ruleset", "2026.12.15.1", sha, "samwafspecrule-2026.12.15.1.zip"); err == nil {
		t.Fatalf("expected artifact_type mismatch to fail")
	}
	// 篡改 version 必须失败
	if err := VerifyArtifactWithPubKey(pub, sigB64, "samwafspecrule", "2026.12.15.2", sha, "samwafspecrule-2026.12.15.1.zip"); err == nil {
		t.Fatalf("expected version tamper to fail")
	}
	// 空签名必须 fail-closed 拒绝
	if err := VerifyArtifactWithPubKey(pub, "", "samwafspecrule", "2026.12.15.1", sha, "samwafspecrule-2026.12.15.1.zip"); err == nil {
		t.Fatalf("expected empty signature to fail")
	}
	// 未知 key_id 必须拒绝
	if err := VerifyArtifactSignature("unknown-key", sigB64, "samwafspecrule", "2026.12.15.1", sha, "samwafspecrule-2026.12.15.1.zip"); err == nil {
		t.Fatalf("expected unknown key_id to fail")
	}
}
