package i18n

import (
	"os"
	"strings"
	"testing"
	"unicode"
)

func geoTestHasHan(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Han, r) })
}

func TestGeoPlaceExtraCoverage(t *testing.T) {
	rawBytes, err := os.ReadFile("testdata/geo_xdb_han_tokens.txt")
	if err != nil {
		t.Fatalf("read geo token list: %v", err)
	}
	var tokens []string
	seen := make(map[string]struct{})
	for _, line := range strings.Split(string(rawBytes), "\n") {
		tok := strings.TrimSpace(line)
		if tok == "" {
			continue
		}
		if _, dup := seen[tok]; dup {
			t.Fatalf("duplicate token in testdata: %q", tok)
		}
		seen[tok] = struct{}{}
		tokens = append(tokens, tok)
	}
	if len(tokens) != 1289 {
		t.Fatalf("testdata token count = %d, want 1289", len(tokens))
	}
	if len(geoPlaceExtraEntries) != 1289 {
		t.Fatalf("geoPlaceExtraEntries count = %d, want 1289", len(geoPlaceExtraEntries))
	}
	if len(seen) != len(geoPlaceExtraEntries) {
		t.Fatalf("unique testdata tokens = %d, map entries = %d", len(seen), len(geoPlaceExtraEntries))
	}

	for _, tok := range tokens {
		e, ok := geoPlaceExtraEntries[tok]
		if !ok {
			t.Errorf("geoPlaceExtraEntries missing testdata token %q", tok)
			continue
		}
		if e.Zh == "" || e.En == "" || e.Ru == "" {
			t.Errorf("geoPlaceExtraEntries[%q] has empty field: %+v", tok, e)
		}
	}
	normalized := make(map[string]string, len(geoPlaceExtraEntries))
	for k, e := range geoPlaceExtraEntries {
		if _, ok := seen[k]; !ok {
			t.Errorf("geoPlaceExtraEntries key %q missing from testdata", k)
		}
		norm := countryNameKey(k)
		if prev, dup := normalized[norm]; dup {
			t.Errorf("geoPlaceExtraEntries has duplicate normalized keys %q and %q", prev, k)
		}
		normalized[norm] = k
		if !geoTestHasHan(k) {
			t.Fatalf("geoPlaceExtraEntries key %q has no Han character", k)
		}
		if e.Zh == "" || e.En == "" || e.Ru == "" {
			t.Errorf("geoPlaceExtraEntries[%q] has empty field: %+v", k, e)
		}
	}

	for _, tok := range tokens {
		if !geoTestHasHan(tok) {
			t.Fatalf("testdata token %q has no Han character", tok)
		}
		if got := GeoDetailLabel("zh_CN", tok); got != tok {
			t.Errorf("zh_CN GeoDetailLabel(%q) = %q, want unchanged", tok, got)
		}
		en := GeoDetailLabel("en_US", tok)
		if en == "" || geoTestHasHan(en) || en == tok {
			t.Errorf("en_US GeoDetailLabel(%q) = %q, want non-empty, no Han, translated", tok, en)
		}
		ru := GeoDetailLabel("ru_RU", tok)
		if ru == "" || geoTestHasHan(ru) || ru == tok {
			t.Errorf("ru_RU GeoDetailLabel(%q) = %q, want non-empty, no Han, translated", tok, ru)
		}
	}

	for _, tc := range []struct {
		raw    string
		en, ru string
	}{
		{"中国", "China", "Китай"},
		{"中华人民共和国", "China", "Китай"},
	} {
		if got := GeoDetailLabel("zh_CN", tc.raw); got != tc.raw {
			t.Errorf("zh_CN GeoDetailLabel(%q) = %q, want raw", tc.raw, got)
		}
		if got := GeoDetailLabel("en_US", tc.raw); got != tc.en {
			t.Errorf("en_US GeoDetailLabel(%q) = %q, want %q", tc.raw, got, tc.en)
		}
		if got := GeoDetailLabel("ru_RU", tc.raw); got != tc.ru {
			t.Errorf("ru_RU GeoDetailLabel(%q) = %q, want %q", tc.raw, got, tc.ru)
		}
	}
}
