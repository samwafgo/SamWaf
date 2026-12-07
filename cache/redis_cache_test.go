package cache

import (
	"errors"
	"strings"
	"testing"
)

func TestRedisConnectHint(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantPart string
	}{
		{
			name:     "noauth",
			err:      errors.New("NOAUTH Authentication required."),
			wantPart: "cache.redis.password",
		},
		{
			name:     "wrongpass",
			err:      errors.New("WRONGPASS invalid username-password pair or user is disabled."),
			wantPart: "认证失败",
		},
		{
			name:     "protected mode",
			err:      errors.New("DENIED Redis is running in protected mode because protected mode is enabled and no password is set"),
			wantPart: "保护模式",
		},
		{
			name:     "connection refused",
			err:      errors.New("dial tcp 10.0.0.1:16379: connect: connection refused"),
			wantPart: "无法连接到 Redis",
		},
		{
			name:     "timeout",
			err:      errors.New("dial tcp 10.0.0.1:16379: i/o timeout"),
			wantPart: "无法连接到 Redis",
		},
		{
			name:     "unknown",
			err:      errors.New("EOF"),
			wantPart: "",
		},
		{
			name:     "nil",
			err:      nil,
			wantPart: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redisConnectHint(tc.err)
			if tc.wantPart == "" {
				if got != "" {
					t.Fatalf("expected empty hint, got %q", got)
				}
				return
			}
			if !strings.Contains(got, tc.wantPart) {
				t.Fatalf("expected hint to contain %q, got %q", tc.wantPart, got)
			}
		})
	}
}
