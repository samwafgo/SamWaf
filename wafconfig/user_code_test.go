package wafconfig

import (
	"errors"
	"strings"
	"testing"
)

func TestResolveInitialUserCode(t *testing.T) {
	t.Run("normal machine id trimmed", func(t *testing.T) {
		got := resolveInitialUserCode(func() (string, error) { return "  abc-123\n", nil })
		if got != "abc-123" {
			t.Fatalf("expected abc-123, got %q", got)
		}
	})

	t.Run("empty machine id falls back to RAD uuid", func(t *testing.T) {
		for _, raw := range []string{"", "   ", "\n\t"} {
			got := resolveInitialUserCode(func() (string, error) { return raw, nil })
			if !strings.HasPrefix(got, "RAD") || len(got) <= 3 {
				t.Fatalf("raw=%q: expected RAD-prefixed fallback, got %q", raw, got)
			}
		}
	})

	t.Run("error falls back to RAD uuid", func(t *testing.T) {
		got := resolveInitialUserCode(func() (string, error) { return "", errors.New("unavailable") })
		if !strings.HasPrefix(got, "RAD") || len(got) <= 3 {
			t.Fatalf("expected RAD-prefixed fallback, got %q", got)
		}
	})
}
