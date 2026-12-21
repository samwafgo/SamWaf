package utils

import (
	"strings"
	"testing"
)

func TestIsSensitiveLogField(t *testing.T) {
	sensitive := []string{
		"token", "access_token", "accessToken", "pushKey", "api_key", "apikey",
		"secret", "password", "passwd", "session", "sessionid", "oc_ui_session",
		"authorization", "X-Api-Key",
	}
	for _, name := range sensitive {
		if !IsSensitiveLogField(name) {
			t.Errorf("IsSensitiveLogField(%q) = false, want true", name)
		}
	}
	ordinary := []string{"keyword", "author", "inside", "monkey", "username", "platform", "note", "keyword_text"}
	for _, name := range ordinary {
		if IsSensitiveLogField(name) {
			t.Errorf("IsSensitiveLogField(%q) = true, want false", name)
		}
	}
}

func TestMaskSensitiveQuery(t *testing.T) {
	in := "api_key=9n8kss&page=2&access%5Ftoken=secretval&keyword=monkey&path=%2Fx"
	got := MaskSensitiveQuery(in)
	for _, secret := range []string{"9n8kss", "secretval"} {
		if strings.Contains(got, secret) {
			t.Fatalf("MaskSensitiveQuery leaked %q: %s", secret, got)
		}
	}
	for _, keep := range []string{"page=2", "keyword=monkey", "path=%2Fx"} {
		if !strings.Contains(got, keep) {
			t.Fatalf("MaskSensitiveQuery lost %q: %s", keep, got)
		}
	}
}
