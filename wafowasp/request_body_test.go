package wafowasp

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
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
		name       string
		configured int
		wantRead   int
	}{
		{"default budget (1MB)", 0, DefaultBodyInspectLimit},
		{"explicit unlimited (-1)", BodyInspectUnlimited, maxRequestBodyBytes},
		{"configured budget", 32 << 10, 32 << 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetBodyInspectLimit(tc.configured)
			source := bytes.NewReader(body)
			r := httptest.NewRequest(http.MethodPost, "/upload", source)
			originalLength := r.ContentLength
			tx := waf.NewTransaction()
			defer tx.Close()
			if err := w.processRequestBody(tx, r, nil); err != nil {
				t.Fatal(err)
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
