package wafhealth

import (
	"SamWaf/model"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestHealthProbeGRPC_H2C_PureTCP(t *testing.T) {
	// 模拟只接受 TCP/h2c、不回 HTTP/1.1 的纯 gRPC 监听端口
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	host := model.Hosts{
		Host:          "grpc.xxxx.com",
		Remote_host:   "http://127.0.0.1",
		Remote_port:   port,
		Remote_ip:     "127.0.0.1",
		TransportJSON: `{"enable_grpc":1,"grpc_backend_mode":"h2c"}`,
	}

	got := Probe(context.Background(), host, "127.0.0.1", port, probeConfig(), "grpc-1", false)
	if got.Outcome != Passed || got.Method != "GRPC_TCP" || got.StatusCode != http.StatusOK {
		t.Fatalf("expected Passed GRPC_TCP, got %+v", got)
	}

	// 关闭监听后必须判 Failed
	_ = ln.Close()
	gotDown := Probe(context.Background(), host, "127.0.0.1", port, probeConfig(), "grpc-1", false)
	if gotDown.Outcome != Failed {
		t.Fatalf("expected Failed after listener closed, got %+v", gotDown)
	}
}

func TestHealthProbeGRPC_TLSH2_Handshake(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	_, portStr, _ := net.SplitHostPort(ts.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	host := model.Hosts{
		Host:          "grpcs.xxxx.com",
		Remote_host:   "https://127.0.0.1",
		Remote_port:   port,
		Remote_ip:     "127.0.0.1",
		TransportJSON: `{"enable_grpc":1,"grpc_backend_mode":"tls_h2"}`,
	}

	got := Probe(context.Background(), host, "127.0.0.1", port, probeConfig(), "grpcs-1", false)
	if got.Outcome != Passed || got.Method != "GRPCS_TLS_H2" || got.StatusCode != http.StatusOK {
		t.Fatalf("expected Passed GRPCS_TLS_H2, got %+v", got)
	}
}

func TestHealthProbeGRPC_RespectsDialGuard(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	host := model.Hosts{
		Host:          "grpc.xxxx.com",
		Remote_host:   "http://127.0.0.1",
		Remote_port:   port,
		Remote_ip:     "127.0.0.1",
		TransportJSON: `{"enable_grpc":1,"grpc_backend_mode":"h2c"}`,
	}

	guardErr := errors.New("blocked by dial guard")
	got := ProbeWithDialGuard(context.Background(), host, "127.0.0.1", port, probeConfig(), "grpc-guard", func(string) error {
		return guardErr
	})
	if got.Outcome != Failed {
		t.Fatalf("expected dial guard rejection to fail probe, got %+v", got)
	}
}
