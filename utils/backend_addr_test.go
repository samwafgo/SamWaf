package utils

import (
	"net/url"
	"testing"
)

func TestNormalizeRemoteIP(t *testing.T) {
	tests := []struct {
		name       string
		raw        string
		allowEmpty bool
		want       string
		wantErr    bool
	}{
		{name: "ipv4", raw: "127.0.0.1", want: "127.0.0.1"},
		{name: "ipv4 trim", raw: "  192.168.1.10  ", want: "192.168.1.10"},
		{name: "ipv6 bare", raw: "240e:3b0:1::1", want: "240e:3b0:1::1"},
		{name: "ipv6 loopback", raw: "::1", want: "::1"},
		{name: "ipv6 bracketed", raw: "[240e:3b0:1::1]", want: "240e:3b0:1::1"},
		{name: "ipv6 loopback bracketed", raw: "[::1]", want: "::1"},
		{name: "ipv6 zone", raw: "fe80::1%eth0", want: "fe80::1%eth0"},
		{name: "ddns domain", raw: "nas.xxxx.com", want: "nas.xxxx.com"},
		{name: "localhost", raw: "localhost", want: "localhost"},
		{name: "empty allowed", raw: "  ", allowEmpty: true, want: ""},
		{name: "empty rejected", raw: "", allowEmpty: false, wantErr: true},
		{name: "http scheme ipv6", raw: "http://[240e::1]", wantErr: true},
		{name: "https scheme ipv4", raw: "https://192.168.1.10", wantErr: true},
		{name: "ipv4 with port", raw: "192.168.1.10:8080", wantErr: true},
		{name: "domain with port", raw: "nas.xxxx.com:5000", wantErr: true},
		{name: "bracketed ipv6 with port", raw: "[240e::1]:5000", wantErr: true},
		{name: "path included", raw: "192.168.1.10/api", wantErr: true},
		{name: "unclosed bracket", raw: "[240e::1", wantErr: true},
		{name: "invalid bracketed ip", raw: "[not-an-ip]", wantErr: true},
		{name: "invalid ipv6", raw: "240e:::1", wantErr: true},
		{name: "whitespace inside", raw: "127.0.0.1 80", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeRemoteIP(tc.raw, tc.allowEmpty)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NormalizeRemoteIP(%q) = %q, nil; want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeRemoteIP(%q) unexpected error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("NormalizeRemoteIP(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestNormalizeRemoteHost(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "http domain", raw: "http://nas.xxxx.com", want: "http://nas.xxxx.com"},
		{name: "https domain", raw: "HTTPS://nas.xxxx.com", want: "https://nas.xxxx.com"},
		{name: "http ipv4", raw: "http://127.0.0.1", want: "http://127.0.0.1"},
		{name: "http bracketed ipv6", raw: "http://[240e::1]", want: "http://[240e::1]"},
		{name: "http bare ipv6 auto bracket", raw: "http://240e::1", want: "http://[240e::1]"},
		{name: "http loopback bare ipv6", raw: "http://::1", want: "http://[::1]"},
		{name: "wildcard", raw: "http://*", want: "http://*"},
		{name: "wildcard subdomain", raw: "https://*.xxxx.com", want: "https://*.xxxx.com"},
		{name: "missing scheme", raw: "nas.xxxx.com", wantErr: true},
		{name: "ipv4 with port", raw: "http://192.168.1.10:8080", wantErr: true},
		{name: "ipv6 with port", raw: "http://[240e::1]:5000", wantErr: true},
		{name: "with path", raw: "http://nas.xxxx.com/app", wantErr: true},
		{name: "empty", raw: "", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeRemoteHost(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NormalizeRemoteHost(%q) = %q, nil; want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeRemoteHost(%q) unexpected error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("NormalizeRemoteHost(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestSanitizeDialHost(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{raw: "240e::1", want: "240e::1"},
		{raw: "[240e::1]", want: "240e::1"},
		{raw: "http://[240e::1]", want: "240e::1"},
		{raw: "http://[240e::1]:5000/abc", want: "240e::1"},
		{raw: "https://192.168.1.10:8443/app", want: "192.168.1.10"},
		{raw: "192.168.1.10:8080", want: "192.168.1.10"},
		{raw: "  [::1] ", want: "::1"},
		{raw: "", want: ""},
	}
	for _, tc := range tests {
		if got := SanitizeDialHost(tc.raw); got != tc.want {
			t.Errorf("SanitizeDialHost(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestBuildBackendTargetURL(t *testing.T) {
	tests := []struct {
		name       string
		remoteHost string
		port       int
		fallbackIP string
		wildcard   bool
		want       string
	}{
		{name: "domain", remoteHost: "http://nas.xxxx.com", port: 8080, want: "http://nas.xxxx.com:8080"},
		{name: "bracketed ipv6", remoteHost: "http://[::1]", port: 5000, want: "http://[::1]:5000"},
		{name: "bare ipv6", remoteHost: "http://240e::1", port: 5000, want: "http://[240e::1]:5000"},
		{name: "wildcard with ipv6", remoteHost: "http://*", port: 5000, fallbackIP: "240e::1", wildcard: true, want: "http://[240e::1]:5000"},
		{name: "wildcard with dirty ipv6", remoteHost: "http://*", port: 5000, fallbackIP: "http://[::1]", wildcard: true, want: "http://[::1]:5000"},
		{name: "wildcard with ipv4", remoteHost: "http://*", port: 80, fallbackIP: "127.0.0.1", wildcard: true, want: "http://127.0.0.1:80"},
		{name: "preserve existing port", remoteHost: "http://[::1]:9000", port: 5000, want: "http://[::1]:9000"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := BuildBackendTargetURL(tc.remoteHost, tc.port, tc.fallbackIP, tc.wildcard); got != tc.want {
				t.Fatalf("BuildBackendTargetURL() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFormatHostHeaderFromURL(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{raw: "http://nas.xxxx.com:8080/a", want: "nas.xxxx.com"},
		{raw: "http://192.168.1.10:8080/", want: "192.168.1.10"},
		{raw: "http://[::1]:5000/", want: "[::1]"},
		{raw: "https://[240e:3b0::1]:8443/path", want: "[240e:3b0::1]"},
	}
	for _, tc := range tests {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tc.raw, err)
		}
		if got := FormatHostHeaderFromURL(u); got != tc.want {
			t.Errorf("FormatHostHeaderFromURL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
