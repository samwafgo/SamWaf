package wafbackup

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func withFastKDF(t *testing.T) {
	t.Helper()
	ot, om, oth := defaultKDFTime, defaultKDFMemoryKiB, defaultKDFThreads
	defaultKDFTime = 1
	defaultKDFMemoryKiB = 8 * 1024
	defaultKDFThreads = 1
	t.Cleanup(func() {
		defaultKDFTime, defaultKDFMemoryKiB, defaultKDFThreads = ot, om, oth
	})
}

func TestArchiveRoundTripAndTamperDetection(t *testing.T) {
	withFastKDF(t)
	m := Manifest{
		SamWafVersion:   "v1.3.26",
		ContainsSecrets: true,
		Note:            "测试备份",
		Modules:         map[string]int{"hosts": 1, "rules": 2},
	}
	p := Payload{
		Meta: PayloadMeta{GlobalHostCode: "g-uuid-a", SourceVersion: "v1.3.26"},
		Tables: map[string][]map[string]any{
			"hosts": {{"code": "h1", "host": "demo.xxxx.com", "port": 80}},
		},
	}

	raw, err := EncodeArchive(m, p, "Passphrase#123")
	if err != nil {
		t.Fatalf("EncodeArchive 失败: %v", err)
	}

	// 1. 不输口令可只读 Inspect
	insp, err := InspectArchive(raw)
	if err != nil {
		t.Fatalf("InspectArchive 失败: %v", err)
	}
	if insp.SamWafVersion != "v1.3.26" || insp.Modules["rules"] != 2 || !insp.Encrypted {
		t.Fatalf("Inspect 结果异常: %+v", insp)
	}

	// 2. 正确口令解包一致
	gotM, gotP, err := DecodeArchive(raw, "Passphrase#123")
	if err != nil {
		t.Fatalf("DecodeArchive 失败: %v", err)
	}
	if gotM.Note != "测试备份" || gotP.Meta.GlobalHostCode != "g-uuid-a" || len(gotP.Tables["hosts"]) != 1 {
		t.Fatalf("解包数据不一致: m=%+v p=%+v", gotM, gotP)
	}

	// 3. 错误口令被拒
	if _, _, err := DecodeArchive(raw, "WrongPass#999"); err == nil {
		t.Fatal("错误口令应当解密失败")
	}

	// 4. 篡改 manifest.json 必须触发 GCM AAD 校验失败
	tampered := tamperZipManifest(t, raw, func(mm map[string]any) {
		mm["note"] = "已被篡改"
	})
	if _, _, err := DecodeArchive(tampered, "Passphrase#123"); err == nil {
		t.Fatal("篡改 manifest.json 后应因 AAD 校验失败而被拒")
	}

	// 5. 恶意超大 KDF memory 参数应被上界拦截（防 OOM DoS）
	dosArchive := tamperZipManifest(t, raw, func(mm map[string]any) {
		kdf := mm["kdf"].(map[string]any)
		kdf["memory_kib"] = 99999999
	})
	if _, _, err := DecodeArchive(dosArchive, "Passphrase#123"); err == nil || !strings.Contains(err.Error(), "安全范围") {
		t.Fatalf("超大 KDF 参数应被拦截，实际 err=%v", err)
	}
}

func TestArchiveRejectsBadZipEntries(t *testing.T) {
	// 含路径穿越条目的 ZIP
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("../evil.txt")
	_, _ = w.Write([]byte("bad"))
	w2, _ := zw.Create(EntryManifest)
	_, _ = w2.Write([]byte("{}"))
	_ = zw.Close()

	if _, err := InspectArchive(buf.Bytes()); err == nil {
		t.Fatal("包含路径穿越条目的 ZIP 应当被拒绝")
	}

	// 少于 8 位口令被拒
	if err := ValidatePassphrase("1234567"); err == nil {
		t.Fatal("少于 8 位口令应被拒")
	}
}

func tamperZipManifest(t *testing.T, orig []byte, mutate func(map[string]any)) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(orig), int64(len(orig)))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, f := range zr.File {
		rc, _ := f.Open()
		var data bytes.Buffer
		_, _ = data.ReadFrom(rc)
		_ = rc.Close()
		b := data.Bytes()
		if f.Name == EntryManifest {
			var mm map[string]any
			_ = json.Unmarshal(b, &mm)
			mutate(mm)
			b, _ = json.Marshal(mm)
		}
		w, _ := zw.Create(f.Name)
		_, _ = w.Write(b)
	}
	_ = zw.Close()
	return out.Bytes()
}
