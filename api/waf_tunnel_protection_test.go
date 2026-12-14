package api

import (
	"SamWaf/model"
	"SamWaf/model/request"
	"strings"
	"testing"
)

func TestTunnelProtectionDDNSDomain(t *testing.T) {
	for _, tt := range []struct {
		input string
		want  string
	}{
		{" Home.Example.NET. ", "home.example.net"},
		{"家用.example.net", "xn--fct050d.example.net"},
		{"https://home.example.net", ""},
		{"home.example.net:53", ""},
		{"*.example.net", ""},
		{"home..example.net", ""},
		{"home.example.net..", ""},
		{"127.0.0.1", ""},
		{"::1", ""},
		{"localhost", ""},
		{"-home.example.net", ""},
		{strings.Repeat("a", 64) + ".example.net", ""},
	} {
		t.Run(tt.input, func(t *testing.T) {
			got, err := normalizeTunnelDDNSDomain(tt.input)
			if got != tt.want || (err == nil) != (tt.want != "") {
				t.Fatalf("got %q, %v, want %q", got, err, tt.want)
			}
		})
	}
	duplicate := request.WafTunnelDDNSProtectionReq{Bindings: []model.TunnelDDNSBinding{{Domain: "HOME.example.net.", Family: "ipv4"}, {Domain: "home.example.net", Family: "ipv6"}}}
	if err := validateTunnelDDNS(&duplicate); err == nil {
		t.Fatal("canonical duplicate should be rejected")
	}
}

func TestTunnelProtectionRegionRule(t *testing.T) {
	base := model.TunnelRegionRule{Name: "  中国来源  ", Operator: "ne", Country: "cn", Action: "deny", Enabled: true}
	req := request.WafTunnelRegionProtectionReq{Rules: []model.TunnelRegionRule{base}}
	if err := validateTunnelRegion(&req); err != nil {
		t.Fatal(err)
	}
	if req.Rules[0].Country != "CN" || req.Rules[0].Name != "中国来源" {
		t.Fatalf("normalization=%+v", req.Rules[0])
	}
	for _, rule := range []model.TunnelRegionRule{
		{Name: "Unknown", Operator: "ne", Country: "ZZ", Action: "deny"},
		{Name: "Invalid action", Operator: "ne", Country: "CN", Action: "pass"},
		{Name: "Invalid operator", Operator: "regexp", Country: "CN", Action: "deny"},
		{Name: strings.Repeat("国", 61), Operator: "eq", Country: "CN", Action: "allow"},
		{Name: "Line\nBreak", Operator: "eq", Country: "CN", Action: "allow"},
		{Name: "Invalid CN province", Operator: "eq", Country: "CN", Province: "不存在省", Action: "deny"},
		{Name: "HK under CN", Operator: "eq", Country: "CN", Province: "香港", Action: "deny"},
		{Name: "Province on HK", Operator: "eq", Country: "HK", Province: "九龙", Action: "deny"},
		{Name: "Province on TW", Operator: "eq", Country: "TW", Province: "台北", Action: "deny"},
		{Name: "Province too long", Operator: "eq", Country: "US", Province: strings.Repeat("a", 61), Action: "deny"},
		{Name: "Province control char", Operator: "eq", Country: "US", Province: "Cal\nifornia", Action: "deny"},
	} {
		req.Rules[0] = rule
		if err := validateTunnelRegion(&req); err == nil {
			t.Fatalf("invalid rule accepted: %+v", rule)
		}
	}

	// Valid CN province normalization & foreign province.
	provReq := request.WafTunnelRegionProtectionReq{Rules: []model.TunnelRegionRule{
		{Name: "非北京禁止", Operator: "ne", Country: "cn", Province: " 北京市 ", Action: "deny", Enabled: true},
		{Name: "允许加州", Operator: "eq", Country: "us", Province: " California ", Action: "allow", Enabled: true},
		{Name: "中国香港", Operator: "eq", Country: "hk", Province: " ", Action: "allow", Enabled: true},
	}}
	if err := validateTunnelRegion(&provReq); err != nil {
		t.Fatalf("valid province rules rejected: %v", err)
	}
	if provReq.Rules[0].Country != "CN" || provReq.Rules[0].Province != "北京" {
		t.Fatalf("CN province normalization = %+v", provReq.Rules[0])
	}
	if provReq.Rules[1].Country != "US" || provReq.Rules[1].Province != "California" {
		t.Fatalf("US province normalization = %+v", provReq.Rules[1])
	}
	if provReq.Rules[2].Country != "HK" || provReq.Rules[2].Province != "" {
		t.Fatalf("HK rule = %+v", provReq.Rules[2])
	}
}
