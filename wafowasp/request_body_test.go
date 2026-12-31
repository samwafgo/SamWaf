package wafowasp

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

func TestProcessRequestBodyPreservesLargeUpload(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 33554432
`))
	if err != nil {
		t.Fatal(err)
	}
	w := &WafOWASP{WAF: waf}
	originalLimit := GetBodyInspectLimit()
	t.Cleanup(func() { SetBodyInspectLimit(int(originalLimit)) })
	body := bytes.Repeat([]byte("file data\n"), (14<<20)/10+1)
	wantHash := sha256.Sum256(body)

	for _, tc := range []struct {
		name          string
		configured    int
		wantRead      int
		wantTruncated bool
	}{
		{"default budget (1MB)", 0, DefaultBodyInspectLimit, true},
		{"explicit unlimited (-1)", BodyInspectUnlimited, maxRequestBodyBytes, false},
		{"configured budget", 32 << 10, 32 << 10, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetBodyInspectLimit(tc.configured)
			source := bytes.NewReader(body)
			r := httptest.NewRequest(http.MethodPost, "/upload", source)
			originalLength := r.ContentLength
			tx := waf.NewTransaction()
			defer tx.Close()
			truncated, err := w.processRequestBody(tx, r, nil)
			if err != nil {
				t.Fatal(err)
			}
			if truncated != tc.wantTruncated {
				t.Fatalf("truncated = %v, want %v", truncated, tc.wantTruncated)
			}

			h := sha256.New()
			n, err := io.Copy(h, r.Body)
			if err != nil || n != int64(len(body)) || !bytes.Equal(h.Sum(nil), wantHash[:]) || r.ContentLength != originalLength {
				t.Fatalf("replayed %d/%d bytes (hash %x), ContentLength=%d, err=%v", n, len(body), h.Sum(nil), r.ContentLength, err)
			}

			inspected, err := tx.RequestBodyReader()
			if err != nil {
				t.Fatal(err)
			}
			h.Reset()
			n, err = io.Copy(h, inspected)
			wantPrefixHash := sha256.Sum256(body[:tc.wantRead])
			if err != nil || n != int64(tc.wantRead) || !bytes.Equal(h.Sum(nil), wantPrefixHash[:]) {
				t.Fatalf("Coraza received %d/%d bytes (hash %x), err=%v", n, tc.wantRead, h.Sum(nil), err)
			}
		})
	}
}

func TestReadMultipartBodyDefault1MBVsUnlimited(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyLimitAction Reject
`))
	if err != nil {
		t.Fatal(err)
	}
	w := &WafOWASP{WAF: waf, IsActive: true}
	originalLimit := GetBodyInspectLimit()
	t.Cleanup(func() { SetBodyInspectLimit(int(originalLimit)) })

	boundary := "----SamWafTestBoundary123"
	var buf bytes.Buffer
	buf.WriteString("--" + boundary + "\r\n")
	buf.WriteString("Content-Disposition: form-data; name=\"file\"; filename=\"big.zip\"\r\n")
	buf.WriteString("Content-Type: application/zip\r\n\r\n")
	buf.Write([]byte("PK\x03\x04"))
	buf.Write(bytes.Repeat([]byte("A"), 14<<20)) // 14 MB > 12.5 MB SecRequestBodyLimit
	buf.WriteString("\r\n--" + boundary + "--\r\n")
	raw := buf.Bytes()
	wantHash := sha256.Sum256(raw)

	// 1) 默认配置 (0 = 1MB 截断)：不触发 OWASP:0，且回源字节完整无损
	SetBodyInspectLimit(0)
	r1 := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(raw))
	r1.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	var release1 func()
	interrupted, it, err := w.ProcessRequest(r1, nil, func(fn func()) { release1 = fn })
	if release1 != nil {
		defer release1()
	}
	if err != nil {
		t.Fatalf("默认 1MB 模式不应报错: %v", err)
	}
	if interrupted || it != nil {
		t.Fatalf("默认 1MB 模式不应触发 OWASP:0 中断: interrupted=%v it=%+v", interrupted, it)
	}
	h := sha256.New()
	n, err := io.Copy(h, r1.Body)
	if err != nil || n != int64(len(raw)) || !bytes.Equal(h.Sum(nil), wantHash[:]) {
		t.Fatalf("默认 1MB 模式回源数据损坏: %d/%d err=%v", n, len(raw), err)
	}

	// 2) 显式不限制 (-1)：灌入超过 12.5MB 时触发 Coraza 内置 RuleID=0 (413) 中断
	SetBodyInspectLimit(BodyInspectUnlimited)
	r2 := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(raw))
	r2.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	var release2 func()
	interrupted2, it2, err2 := w.ProcessRequest(r2, nil, func(fn func()) { release2 = fn })
	if release2 != nil {
		defer release2()
	}
	if err2 != nil {
		t.Fatalf("显式不限制模式返回意外 error: %v", err2)
	}
	if !interrupted2 || it2 == nil || it2.RuleID != 0 {
		t.Fatalf("显式不限制模式超 12.5MB 应触发 RuleID=0 中断，实际 interrupted=%v it=%+v", interrupted2, it2)
	}
}

func TestTruncatedBodyWithBundledCorazaConf(t *testing.T) {
	root := filepath.Join("..", "cmd", "samwaf", "exedata", "owasp")
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectivesFromFile(filepath.Join(root, "coraza.conf")).
		WithDirectivesFromFile(filepath.Join(root, "coreruleset", "crs-setup.conf")).
		WithDirectivesFromFile(filepath.Join(root, "coreruleset", "rules", "*.conf")))
	if err != nil {
		t.Fatal(err)
	}
	w := &WafOWASP{WAF: waf, IsActive: true}
	originalLimit := GetBodyInspectLimit()
	t.Cleanup(func() { SetBodyInspectLimit(int(originalLimit)) })
	SetBodyInspectLimit(0) // 默认 1 MB

	boundary := "----SamWafBundledCorazaBoundary"

	t.Run("multipart_14mb_default_1mb_pass_and_intact", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteString("--" + boundary + "\r\n")
		buf.WriteString("Content-Disposition: form-data; name=\"file\"; filename=\"report.txt\"\r\n")
		buf.WriteString("Content-Type: application/octet-stream\r\n\r\n")
		buf.Write(bytes.Repeat([]byte("0123456789abcde\n"), (14<<20)/16))
		buf.WriteString("\r\n--" + boundary + "--\r\n")
		raw := buf.Bytes()
		wantHash := sha256.Sum256(raw)

		r := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
		var release func()
		interrupted, it, err := w.ProcessRequest(r, nil, func(fn func()) { release = fn })
		if release != nil {
			defer release()
		}
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if interrupted || it != nil {
			t.Fatalf("14MB valid multipart should pass under default 1MB limit, got interrupted=%v it=%+v", interrupted, it)
		}
		h := sha256.New()
		n, err := io.Copy(h, r.Body)
		if err != nil || n != int64(len(raw)) || !bytes.Equal(h.Sum(nil), wantHash[:]) {
			t.Fatalf("upstream body corrupted: got %d/%d bytes err=%v", n, len(raw), err)
		}
	})

	t.Run("multipart_14mb_attack_in_prefix_still_blocked", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteString("--" + boundary + "\r\n")
		buf.WriteString("Content-Disposition: form-data; name=\"comment\"\r\n\r\n")
		buf.WriteString("1' UNION SELECT username,password FROM users WHERE '1'='1' -- <script>alert(1)</script>")
		buf.WriteString("\r\n--" + boundary + "\r\n")
		buf.WriteString("Content-Disposition: form-data; name=\"file\"; filename=\"report.txt\"\r\n")
		buf.WriteString("Content-Type: application/octet-stream\r\n\r\n")
		buf.Write(bytes.Repeat([]byte("0123456789abcde\n"), (14<<20)/16))
		buf.WriteString("\r\n--" + boundary + "--\r\n")
		raw := buf.Bytes()

		r := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
		var release func()
		interrupted, it, err := w.ProcessRequest(r, nil, func(fn func()) { release = fn })
		if release != nil {
			defer release()
		}
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !interrupted || it == nil {
			t.Fatalf("attack in first 1MB of large multipart should still be blocked")
		}
		if it.RuleID == 200002 || it.RuleID == 200003 {
			t.Fatalf("expected CRS attack rule block, not parser error rule %d", it.RuleID)
		}
	})

	t.Run("multipart_small_malformed_still_blocked_200002", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteString("--" + boundary + "\r\n")
		buf.WriteString("Content-Disposition: form-data; name=\"file\"; filename=\"broken.txt\"\r\n")
		buf.WriteString("Content-Type: text/plain\r\n\r\n")
		buf.WriteString("missing closing boundary")
		raw := buf.Bytes()

		r := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
		var release func()
		interrupted, it, err := w.ProcessRequest(r, nil, func(fn func()) { release = fn })
		if release != nil {
			defer release()
		}
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !interrupted || it == nil || it.RuleID != 200002 {
			t.Fatalf("small malformed multipart should still hit rule 200002, got interrupted=%v it=%+v", interrupted, it)
		}
	})

	t.Run("json_over_1mb_valid_default_1mb_pass", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteString(`{"payload":"`)
		buf.Write(bytes.Repeat([]byte("a"), DefaultBodyInspectLimit+4096))
		buf.WriteString(`"}`)
		raw := buf.Bytes()
		wantHash := sha256.Sum256(raw)

		r := httptest.NewRequest(http.MethodPost, "/api/bulk", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		interrupted, it, err := w.ProcessRequest(r, nil, func(func()) {})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if interrupted || it != nil {
			t.Fatalf("valid >1MB JSON should not be blocked by 200002 under default 1MB limit, got interrupted=%v it=%+v", interrupted, it)
		}
		h := sha256.New()
		n, err := io.Copy(h, r.Body)
		if err != nil || n != int64(len(raw)) || !bytes.Equal(h.Sum(nil), wantHash[:]) {
			t.Fatalf("upstream JSON body corrupted: got %d/%d bytes err=%v", n, len(raw), err)
		}
	})

	t.Run("xml_over_1mb_valid_default_1mb_pass", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteString("<root><payload>")
		buf.Write(bytes.Repeat([]byte("a"), DefaultBodyInspectLimit+4096))
		buf.WriteString("</payload></root>")
		raw := buf.Bytes()
		wantHash := sha256.Sum256(raw)

		r := httptest.NewRequest(http.MethodPost, "/api/xml", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/xml")
		interrupted, it, err := w.ProcessRequest(r, nil, func(func()) {})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if interrupted || it != nil {
			t.Fatalf("valid >1MB XML should not be blocked by 200002 under default 1MB limit, got interrupted=%v it=%+v", interrupted, it)
		}
		h := sha256.New()
		n, err := io.Copy(h, r.Body)
		if err != nil || n != int64(len(raw)) || !bytes.Equal(h.Sum(nil), wantHash[:]) {
			t.Fatalf("upstream XML body corrupted: got %d/%d bytes err=%v", n, len(raw), err)
		}
	})

	t.Run("xml_small_malformed_still_blocked_200002", func(t *testing.T) {
		raw := []byte(`<root><broken>`)
		r := httptest.NewRequest(http.MethodPost, "/api/xml", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/xml")
		interrupted, it, err := w.ProcessRequest(r, nil, func(func()) {})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !interrupted || it == nil || it.RuleID != 200002 {
			t.Fatalf("small malformed XML should still hit rule 200002, got interrupted=%v it=%+v", interrupted, it)
		}
	})
}
