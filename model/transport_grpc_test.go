package model

import (
	"encoding/json"
	"testing"
)

func TestValidateTransportGRPC_OpenAPICompatAndConflict(t *testing.T) {
	cases := []struct {
		name         string
		jsonStr      string
		disableHTTP2 int
		wantErr      bool
	}{
		{name: "空字符串兼容", jsonStr: "", disableHTTP2: 1, wantErr: false},
		{name: "旧版JSON不含gRPC字段", jsonStr: `{"max_idle_conns":100,"sni_mode":"auto"}`, disableHTTP2: 1, wantErr: false},
		{name: "关闭状态允许与DisableHTTP2共存", jsonStr: `{"enable_grpc":0,"grpc_backend_mode":"h2c"}`, disableHTTP2: 1, wantErr: false},
		{name: "开启且HTTP2启用-auto", jsonStr: `{"enable_grpc":1,"grpc_backend_mode":"auto"}`, disableHTTP2: 0, wantErr: false},
		{name: "开启且HTTP2启用-h2c", jsonStr: `{"enable_grpc":1,"grpc_backend_mode":"h2c"}`, disableHTTP2: 0, wantErr: false},
		{name: "开启且HTTP2启用-tls_h2", jsonStr: `{"enable_grpc":1,"grpc_backend_mode":"tls_h2"}`, disableHTTP2: 0, wantErr: false},
		{name: "开启且模式留空兼容", jsonStr: `{"enable_grpc":1}`, disableHTTP2: 0, wantErr: false},
		{name: "冲突拒绝-开启gRPC但关闭HTTP2", jsonStr: `{"enable_grpc":1,"grpc_backend_mode":"h2c"}`, disableHTTP2: 1, wantErr: true},
		{name: "非法开关值", jsonStr: `{"enable_grpc":2}`, disableHTTP2: 0, wantErr: true},
		{name: "非法回源模式", jsonStr: `{"enable_grpc":1,"grpc_backend_mode":"http3"}`, disableHTTP2: 0, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateTransportGRPC(tc.jsonStr, tc.disableHTTP2)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestTransportConfig_OmitEmptySerialization(t *testing.T) {
	cfg := TransportConfig{MaxIdleConns: 128}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if _, ok := m["enable_grpc"]; ok {
		t.Fatalf("expected enable_grpc omitted when zero, got %s", string(raw))
	}
	if _, ok := m["grpc_backend_mode"]; ok {
		t.Fatalf("expected grpc_backend_mode omitted when empty, got %s", string(raw))
	}
}

func TestNormalizePathRuleRemoteScheme(t *testing.T) {
	valid := map[string]string{
		"":        "",
		"auto":    "auto",
		" HTTP ":  "http",
		"HTTPS":   "https",
		"grpc":    "grpc",
		" GRPCS ": "grpcs",
	}
	for in, want := range valid {
		got, err := NormalizePathRuleRemoteScheme(in)
		if err != nil {
			t.Fatalf("input %q unexpected err: %v", in, err)
		}
		if got != want {
			t.Fatalf("input %q got %q want %q", in, got, want)
		}
	}

	if _, err := NormalizePathRuleRemoteScheme("ws"); err == nil {
		t.Fatalf("expected error for unsupported scheme ws")
	}
	if !IsGRPCPathRuleScheme("grpc") || !IsGRPCPathRuleScheme("GRPCS") || IsGRPCPathRuleScheme("https") {
		t.Fatalf("IsGRPCPathRuleScheme returned unexpected result")
	}
}
