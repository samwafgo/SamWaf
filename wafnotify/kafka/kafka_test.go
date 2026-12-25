package kafka

import (
	"SamWaf/innerbean"
	"net"
	"os"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

// enable=0 时不创建客户端、不连接 broker，仅验证构造与 Close 不 panic。
func TestKafka(t *testing.T) {
	n, err := NewKafkaNotifier([]string{"localhost:9092"}, "samwaf_logs_topic", 0)
	if err != nil {
		t.Fatalf("enable=0 初始化失败: %v", err)
	}
	defer n.Close()
	if n.client != nil {
		t.Fatalf("enable=0 不应创建 Kafka 客户端")
	}
}

// kafkaTestAddr 返回集成测试用的 broker 地址；不可达时跳过。
func kafkaTestAddr(tb testing.TB) string {
	tb.Helper()
	addr := os.Getenv("KAFKA_TEST_ADDR")
	if addr == "" {
		addr = "localhost:9092"
	}
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		tb.Skipf("kafka broker not reachable: %v", err)
	}
	conn.Close()
	return addr
}

// 无真实 broker 时仅验证构造函数/Ping 链路（skip）；投递错误由 TestKafkaSendMessagePropagatesProduceError 覆盖。
func TestKafkaNotify(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping kafka broker integration test in short mode")
	}
	addr := kafkaTestAddr(t)
	n, err := NewKafkaNotifier([]string{addr}, "samwaf_logs_topic", 1)
	if err != nil {
		t.Fatalf("初始化 Kafka 失败: %v", err)
	}
	defer n.Close()
	log := innerbean.WebLog{ACTION: "通过", BODY: "测试", SRC_IP: "127.0.0.3"}
	if err := n.NotifySingle(&log); err != nil {
		t.Fatalf("发送单条日志到 Kafka 失败: %v", err)
	}
}

func TestKafkaSendMessagePropagatesProduceError(t *testing.T) {
	client, err := kgo.NewClient(kgo.SeedBrokers("127.0.0.1:1"))
	if err != nil {
		t.Fatalf("kgo.NewClient failed: %v", err)
	}
	defer client.Close()

	kn := &KafkaNotifier{
		client:  client,
		topic:   "samwaf-test-produce-error",
		brokers: []string{"127.0.0.1:1"},
	}
	err = kn.sendMessage(&innerbean.WebLog{REQ_UUID: "kafka-produce-err"})
	if err == nil {
		t.Fatal("expected produce error for unreachable broker, got nil")
	}
}

func BenchmarkKafka(b *testing.B) {
	if testing.Short() {
		b.Skip("skipping kafka broker benchmark in short mode")
	}
	addr := kafkaTestAddr(b)
	b.ReportAllocs()
	n, err := NewKafkaNotifier([]string{addr}, "samwaf_logs_topic", 1)
	if err != nil {
		b.Fatalf("初始化 Kafka 失败: %v", err)
	}
	defer n.Close()
	for i := 0; i < b.N; i++ {
		datetimeNow := time.Now()
		log := innerbean.WebLog{ACTION: "通过", BODY: "测试", SRC_IP: "127.0.0.3"}
		log.CREATE_TIME = datetimeNow.Format("2006-01-02 15:04:05")
		log.UNIX_ADD_TIME = datetimeNow.UnixNano() / 1e6
		if err := n.NotifySingle(&log); err != nil {
			b.Fatalf("发送单条日志到 Kafka 失败: %v", err)
		}
	}
}
