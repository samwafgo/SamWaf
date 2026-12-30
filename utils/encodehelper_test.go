package utils

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
)

func TestGZipEncode_PooledRoundTripConcurrent(t *testing.T) {
	cases := [][]byte{
		{},
		[]byte("hello samwaf"),
		bytes.Repeat([]byte("SamWaf-GZip-Pool-Test-0123456789\n"), 512),
	}

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				src := cases[i%len(cases)]
				if len(src) > 0 {
					src = append([]byte(fmt.Sprintf("g%d-i%d:", id, i)), src...)
				}
				enc, err := GZipEncode(src)
				if err != nil {
					t.Errorf("GZipEncode failed: %v", err)
					return
				}
				dec, err := GZipDecode(enc)
				if err != nil {
					t.Errorf("GZipDecode failed: %v", err)
					return
				}
				if !bytes.Equal(dec, src) {
					t.Errorf("round-trip mismatch: got len %d want len %d", len(dec), len(src))
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func BenchmarkGZipEncode(b *testing.B) {
	payload := bytes.Repeat([]byte(`{"code":0,"msg":"ok","data":{"host":"xxxx.com","pv":4974}}`), 64)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := GZipEncode(payload); err != nil {
			b.Fatal(err)
		}
	}
}
