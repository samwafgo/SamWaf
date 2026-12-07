package utils

import "testing"

func TestGetPureDomainIPv4IPv6AndDomain(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{in: "nas.xxxx.com", want: "nas.xxxx.com"},
		{in: "nas.xxxx.com:8080", want: "nas.xxxx.com"},
		{in: " 192.0.2.10:8080 ", want: "192.0.2.10"},
		{in: "192.0.2.10", want: "192.0.2.10"},
		{in: "[240e:db8::1]:8080", want: "240e:db8::1"},
		{in: "[240e:db8::1]", want: "240e:db8::1"},
		{in: "240e:db8::1", want: "240e:db8::1"},
		{in: "[::1]:443", want: "::1"},
		{in: "[::1]", want: "::1"},
		{in: "*", want: "*"},
		{in: "*:8080", want: "*"},
		{in: "", want: ""},
		{in: "   ", want: ""},
	}
	for _, tc := range tests {
		if got := GetPureDomain(tc.in); got != tc.want {
			t.Errorf("GetPureDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
