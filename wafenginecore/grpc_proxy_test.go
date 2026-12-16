package wafenginecore

import (
	"SamWaf/global"
	"SamWaf/innerbean"
	"SamWaf/model"
	"SamWaf/model/wafenginmodel"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/encoding"
)

// rawBytesCodec 用于测试自定义原始字节消息，免去生成 protobuf 代码。
type rawBytesCodec struct{}

func (rawBytesCodec) Name() string { return "proto" }
func (rawBytesCodec) Marshal(v any) ([]byte, error) {
	if b, ok := v.(*[]byte); ok {
		return *b, nil
	}
	return nil, fmt.Errorf("unexpected type %T", v)
}
func (rawBytesCodec) Unmarshal(data []byte, v any) error {
	if b, ok := v.(*[]byte); ok {
		*b = append((*b)[:0], data...)
		return nil
	}
	return fmt.Errorf("unexpected type %T", v)
}

const testBidiMethod = "/test.BidiService/Chat"

// startTestGRPCServer 启动真实 gRPC 双向流服务端（支持明文 h2c 或 TLS H2）。
// 协议逻辑：收到客户端首帧后不等待 EOF，立刻回推 2 条消息；随后等待客户端续发第 2 帧并回推 1 条后正常结束流。
func startTestGRPCServer(t *testing.T, tlsCert *tls.Certificate) (host string, port int, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen grpc backend: %v", err)
	}

	var opts []grpc.ServerOption
	if tlsCert != nil {
		opts = append(opts, grpc.Creds(credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{*tlsCert},
			NextProtos:   []string{"h2"},
		})))
	}
	opts = append(opts, grpc.ForceServerCodec(rawBytesCodec{}))

	srv := grpc.NewServer(opts...)
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "test.BidiService",
		HandlerType: (*any)(nil),
		Streams: []grpc.StreamDesc{
			{
				StreamName: "Chat",
				Handler: func(_ any, stream grpc.ServerStream) error {
					var first []byte
					if err := stream.RecvMsg(&first); err != nil {
						return err
					}
					r1 := []byte("ack1:" + string(first))
					if err := stream.SendMsg(&r1); err != nil {
						return err
					}
					r2 := []byte("push:" + string(first))
					if err := stream.SendMsg(&r2); err != nil {
						return err
					}
					var second []byte
					if err := stream.RecvMsg(&second); err != nil {
						return err
					}
					r3 := []byte("ack2:" + string(second))
					return stream.SendMsg(&r3)
				},
				ServerStreams: true,
				ClientStreams: true,
			},
		},
	}, struct{}{})

	go func() {
		_ = srv.Serve(ln)
	}()

	h, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return h, p, func() {
		srv.Stop()
		_ = ln.Close()
	}
}

func runBidiStreamRoundTrip(t *testing.T, targetAddr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := grpc.DialContext(
		ctx,
		targetAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2"},
		})),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(rawBytesCodec{})),
		grpc.WithBlock(),
	)
	if err != nil {
		t.Fatalf("grpc dial %s failed: %v", targetAddr, err)
	}
	defer conn.Close()

	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{
		StreamName:    "Chat",
		ServerStreams: true,
		ClientStreams: true,
	}, testBidiMethod)
	if err != nil {
		t.Fatalf("open bidi stream failed: %v", err)
	}

	// 1) 发送首帧但不 CloseSend（无 EOF）：若代理卡在 ReadPrefix 这里会直接超时
	msg1 := []byte("hello-netbird")
	if err := stream.SendMsg(&msg1); err != nil {
		t.Fatalf("send msg1 failed: %v", err)
	}

	var got1, got2 []byte
	if err := stream.RecvMsg(&got1); err != nil {
		t.Fatalf("recv reply1 failed (blocked on request body?): %v", err)
	}
	if string(got1) != "ack1:hello-netbird" {
		t.Fatalf("reply1 got %q want %q", string(got1), "ack1:hello-netbird")
	}
	if err := stream.RecvMsg(&got2); err != nil {
		t.Fatalf("recv reply2 failed: %v", err)
	}
	if string(got2) != "push:hello-netbird" {
		t.Fatalf("reply2 got %q want %q", string(got2), "push:hello-netbird")
	}

	// 2) 客户端续发第 2 帧并关闭写端
	msg2 := []byte("sync-ok")
	if err := stream.SendMsg(&msg2); err != nil {
		t.Fatalf("send msg2 failed: %v", err)
	}
	if err := stream.CloseSend(); err != nil {
		t.Fatalf("close send failed: %v", err)
	}

	var got3 []byte
	if err := stream.RecvMsg(&got3); err != nil {
		t.Fatalf("recv reply3 failed: %v", err)
	}
	if string(got3) != "ack2:sync-ok" {
		t.Fatalf("reply3 got %q want %q", string(got3), "ack2:sync-ok")
	}

	// 3) 校验流正常结束（grpc-status: 0 Trailer 完整透传）
	var tail []byte
	if err := stream.RecvMsg(&tail); err != io.EOF {
		t.Fatalf("expected io.EOF with grpc-status=0, got: %v", err)
	}
}

func startWafHTTP2ProxyServer(t *testing.T, waf *WafEngine) (*httptest.Server, int) {
	t.Helper()
	ts := httptest.NewUnstartedServer(waf)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	u, _ := url.Parse(ts.URL)
	_, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)
	return ts, port
}

func init() {
	encoding.RegisterCodec(rawBytesCodec{})
}

func TestGRPCBidiStream_H2C_SiteSwitch(t *testing.T) {
	newNotifyClassificationQueues(t)
	oldDesensitize := global.GCONFIG_RECORD_LOG_DESENSITIZE
	t.Cleanup(func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = oldDesensitize })
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 0
	backendHost, backendPort, stopBackend := startTestGRPCServer(t, nil)
	defer stopBackend()

	waf := newNotifyClassificationEngine(t, model.HostsDefense{DEFENSE_SQLI: 1})
	ts, wafPort := startWafHTTP2ProxyServer(t, waf)
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	waf.withWriteTable(func(rt *routingTable) {
		rt.HostTarget[u.Host] = &wafenginmodel.HostSafe{
			Host: model.Hosts{
				Code:                      "grpc-h2c-site",
				Host:                      "127.0.0.1",
				Port:                      wafPort,
				Ssl:                       1,
				GUARD_STATUS:              1,
				IPSourceMode:              "nic",
				Remote_host:               fmt.Sprintf("http://%s", backendHost),
				Remote_port:               backendPort,
				Remote_ip:                 backendHost,
				ResponseTimeOut:           2, // 故意给短超时，验证 gRPC 双向流免短超时限制
				IsEnableResponseBuffering: 1, // 故意保持默认开启缓冲，验证 gRPC 自动免缓冲
				TransportJSON:             `{"enable_grpc":1,"grpc_backend_mode":"h2c"}`,
			},
			TargetHost: fmt.Sprintf("http://%s:%d", backendHost, backendPort),
		}
		rt.HostCode["grpc-h2c-site"] = u.Host
	})

	runBidiStreamRoundTrip(t, u.Host)
}

func TestGRPCBidiStream_GRPCS_PathRuleAndHybridIsolation(t *testing.T) {
	queues := newNotifyClassificationQueues(t)
	oldDesensitize := global.GCONFIG_RECORD_LOG_DESENSITIZE
	t.Cleanup(func() { global.GCONFIG_RECORD_LOG_DESENSITIZE = oldDesensitize })
	global.GCONFIG_RECORD_LOG_DESENSITIZE = 0
	// 启动一个 TLS H2 gRPC 后端，复用 httptest 临时证书
	certSrv := httptest.NewTLSServer(http.NewServeMux())
	cert := certSrv.TLS.Certificates[0]
	certSrv.Close()

	grpcHost, grpcPort, stopGRPC := startTestGRPCServer(t, &cert)
	defer stopGRPC()

	// 同时启动一个普通 HTTP 后端模拟混合站点的 /api/
	httpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Http-Backend", "ok")
		w.Header().Set("X-Body-Len", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer httpBackend.Close()
	hbURL, _ := url.Parse(httpBackend.URL)
	hbHost, hbPortStr, _ := net.SplitHostPort(hbURL.Host)
	hbPort, _ := strconv.Atoi(hbPortStr)

	waf := newNotifyClassificationEngine(t, model.HostsDefense{DEFENSE_SQLI: 1})
	ts, wafPort := startWafHTTP2ProxyServer(t, waf)
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	waf.withWriteTable(func(rt *routingTable) {
		rt.HostTarget[u.Host] = &wafenginmodel.HostSafe{
			Host: model.Hosts{
				Code:                      "grpc-hybrid-site",
				Host:                      "127.0.0.1",
				Port:                      wafPort,
				Ssl:                       1,
				GUARD_STATUS:              1,
				DEFENSE_JSON:              `{"sqli":1,"sensitive":0}`,
				IPSourceMode:              "nic",
				InsecureSkipVerify:        1,
				Remote_host:               fmt.Sprintf("http://%s", hbHost),
				Remote_port:               hbPort,
				Remote_ip:                 hbHost,
				ResponseTimeOut:           5,
				IsEnableResponseBuffering: 1,
				TransportJSON:             `{}`, // 站点总开关关闭，仅靠路径规则启用 grpcs
			},
			BlockingPage: map[string]model.BlockingPage{
				"403": {ResponseCode: "403", ResponseContent: "waf-blocked"},
			},
			TargetHost: httpBackend.URL,
			PathRules: []model.HostPathRule{
				{
					RuleName:     "grpc-chat",
					Path:         "/test.BidiService/",
					MatchType:    1,
					Priority:     10,
					TargetType:   1,
					RemoteHost:   grpcHost,
					RemotePort:   grpcPort,
					RemoteIP:     grpcHost,
					RemoteScheme: "grpcs",
				},
				{
					RuleName:     "http-api",
					Path:         "/api/",
					MatchType:    1,
					Priority:     20,
					TargetType:   1,
					RemoteHost:   hbHost,
					RemotePort:   hbPort,
					RemoteIP:     hbHost,
					RemoteScheme: "http",
				},
			},
		}
		rt.HostCode["grpc-hybrid-site"] = u.Host
	})

	// 1) 路径规则 grpcs 双向流正常打通
	runBidiStreamRoundTrip(t, u.Host)

	// 2) 同站点 /api/ 普通 HTTP 请求仍正常转发且不走 gRPC 通道
	client := ts.Client()
	resp, err := client.Post(ts.URL+"/api/ping", "application/json", strings.NewReader(`{"a":1}`))
	if err != nil {
		t.Fatalf("http api request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("X-Http-Backend") != "ok" {
		t.Fatalf("http api status=%d header=%q want 204/ok", resp.StatusCode, resp.Header.Get("X-Http-Backend"))
	}

	// 3) 对抗验证：对 /api/ 伪造 Content-Type: application/grpc 夹带 SQLi，必须进入常规读体并被 WAF 403 拦截
	sqliResp, err := client.Post(ts.URL+"/api/login?id=1%27%20OR%201%3D1--", "application/grpc", strings.NewReader(`forged-body-payload`))
	if err != nil {
		t.Fatalf("sqli bypass probe failed: %v", err)
	}
	defer sqliResp.Body.Close()
	if sqliResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for forged application/grpc SQLi on /api/, got %d", sqliResp.StatusCode)
	}
	// 核验日志：gRPC 流记录占位说明；伪造头的 /api/login 实际读取了完整请求体并拦截
	var sawGRPCLog, sawBlockedSQLi bool
	for !global.GQEQUE_LOG_DB.Empty() {
		item, ok := global.GQEQUE_LOG_DB.Dequeue()
		if !ok {
			break
		}
		wl, ok := item.(*innerbean.WebLog)
		if !ok {
			continue
		}
		if wl.URL == testBidiMethod && wl.BODY == grpcBodyLogPlaceholder {
			sawGRPCLog = true
		}
		if strings.HasPrefix(wl.URL, "/api/login") && wl.STATUS_CODE == http.StatusForbidden && wl.BODY == "forged-body-payload" {
			sawBlockedSQLi = true
		}
	}
	if !sawGRPCLog {
		t.Fatal("expected gRPC access log with placeholder body")
	}
	if !sawBlockedSQLi {
		t.Fatal("expected forged /api/login request body to be inspected and blocked with 403")
	}
	if global.GQEQUE_MESSAGE_DB.Empty() {
		t.Fatal("expected 1 attack notice for blocked SQLi")
	}
	_, _ = global.GQEQUE_MESSAGE_DB.Dequeue()
	_ = queues
}

func TestShouldPassthroughGRPC_SecurityGates(t *testing.T) {
	siteOn := &wafenginmodel.HostSafe{
		Host: model.Hosts{TransportJSON: `{"enable_grpc":1,"grpc_backend_mode":"h2c"}`},
	}
	siteOff := &wafenginmodel.HostSafe{
		Host: model.Hosts{TransportJSON: `{}`},
	}
	ruleGRPC := &model.HostPathRule{TargetType: 1, RemoteScheme: "grpc"}
	ruleHTTP := &model.HostPathRule{TargetType: 1, RemoteScheme: "http"}

	newReq := func(protoMajor int, ct string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "https://site.xxxx.com/test", nil)
		req.ProtoMajor = protoMajor
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		return req
	}

	if shouldPassthroughGRPC(newReq(2, "application/grpc"), siteOff, nil) {
		t.Fatal("站点未开启 gRPC 且无 gRPC 路径规则时不得跳过读体")
	}
	if shouldPassthroughGRPC(newReq(1, "application/grpc"), siteOn, nil) {
		t.Fatal("HTTP/1.1 伪造 application/grpc 请求头不得跳过读体")
	}
	if shouldPassthroughGRPC(newReq(2, "application/json"), siteOn, nil) {
		t.Fatal("普通 application/json 请求不得跳过读体")
	}
	if shouldPassthroughGRPC(newReq(2, "application/grpc"), siteOn, ruleHTTP) {
		t.Fatal("命中显式 http 路径规则时不得跳过读体")
	}
	if !shouldPassthroughGRPC(newReq(2, "application/grpc+proto"), siteOn, nil) {
		t.Fatal("站点开启 + HTTP/2 + application/grpc+proto 应允许流式透传")
	}
	if !shouldPassthroughGRPC(newReq(2, "application/grpc; charset=utf-8"), siteOff, ruleGRPC) {
		t.Fatal("站点关闭但命中 grpc 路径规则 + HTTP/2 应允许流式透传")
	}
}
