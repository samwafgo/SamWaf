package response

import (
	"SamWaf/customtype"
	"SamWaf/model"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestWafSslConfigRepDaysLeftJSON(t *testing.T) {
	zero := 0
	rep := WafSslConfigRep{
		SslConfig:      model.SslConfig{SerialNo: "serial-1", Domains: "example.com"},
		ExpirationInfo: "Expires in 5 days",
		DaysLeft:       &zero,
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"days_left":0`) {
		t.Fatalf("days_left=0 must be present in JSON: %s", raw)
	}
	var got map[string]interface{}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["days_left"] != float64(0) {
		t.Fatalf("days_left = %#v, want 0", got["days_left"])
	}
	if got["expiration_info"] != "Expires in 5 days" || got["serial_no"] != "serial-1" {
		t.Fatalf("existing fields changed: %s", raw)
	}

	repNoDays := WafSslConfigRep{
		SslConfig:      model.SslConfig{SerialNo: "serial-1"},
		ExpirationInfo: "x",
		DaysLeft:       nil,
	}
	rawNoDays, err := json.Marshal(repNoDays)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawNoDays), `"days_left"`) {
		t.Fatalf("nil days_left must be omitted: %s", rawNoDays)
	}
	if !strings.Contains(string(rawNoDays), `"expiration_info":"x"`) {
		t.Fatalf("expiration_info missing: %s", rawNoDays)
	}
}

func TestWafSslCheckRepDaysLeftJSON(t *testing.T) {
	zero := 0
	rep := WafSslCheckRep{
		SslExpire:      model.SslExpire{Domain: "example.com", Port: 443, Status: "ok"},
		ExpirationInfo: "x",
		ExpirationDay:  3,
		DaysLeft:       &zero,
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"days_left":0`) {
		t.Fatalf("days_left=0 must be present in JSON: %s", raw)
	}
	var got map[string]interface{}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["days_left"] != float64(0) || got["domain"] != "example.com" || got["port"] != float64(443) {
		t.Fatalf("unexpected JSON: %s", raw)
	}
	if got["expiration_info"] != "x" || got["expiration_day"] != float64(3) {
		t.Fatalf("existing fields changed: %s", raw)
	}

	repNoDays := WafSslCheckRep{
		SslExpire:      model.SslExpire{Domain: "example.com"},
		ExpirationInfo: "x",
		DaysLeft:       nil,
	}
	rawNoDays, err := json.Marshal(repNoDays)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawNoDays), `"days_left"`) {
		t.Fatalf("nil days_left must be omitted: %s", rawNoDays)
	}
}

func TestSslExpirationModelsUnchanged(t *testing.T) {
	now := time.Now()
	sslCfg := model.SslConfig{ValidTo: customtype.JsonTime(now.Add(3*24*time.Hour + time.Hour))}
	if msg := sslCfg.ExpirationMessage(); !strings.Contains(msg, "还有 3 天到期") {
		t.Fatalf("SslConfig.ExpirationMessage = %q, want 还有 3 天到期", msg)
	}

	sslExpire := model.SslExpire{ValidTo: customtype.JsonTime(now.Add(3*24*time.Hour + time.Hour))}
	if msg := sslExpire.ExpirationMessage(); !strings.Contains(msg, "还有 3 天到期") {
		t.Fatalf("SslExpire.ExpirationMessage = %q, want 还有 3 天到期", msg)
	}
	if got := sslExpire.ExpirationDay(); got != 3 {
		t.Fatalf("SslExpire.ExpirationDay = %d, want 3", got)
	}
	if msg := (&model.SslExpire{}).ExpirationMessage(); msg != "" {
		t.Fatalf("zero ValidTo ExpirationMessage = %q, want empty", msg)
	}
}
