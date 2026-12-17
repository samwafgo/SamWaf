package email

import (
	"io"
	"mime"
	"net/mail"
	"strings"
	"testing"
)

func assertASCIIHeader(t *testing.T, rawMessage string) {
	t.Helper()
	headerPart, _, ok := strings.Cut(rawMessage, "\r\n\r\n")
	if !ok {
		t.Fatalf("邮件报文缺少头部与正文分隔符")
	}
	for i := 0; i < len(headerPart); i++ {
		if headerPart[i] > 127 {
			t.Fatalf("邮件头包含未编码的非 ASCII 字节 0x%02x，位置 %d:\n%s", headerPart[i], i, headerPart)
		}
	}
}

func TestBuildMessage_ChineseSubjectAndFromName(t *testing.T) {
	notifier := &EmailNotifier{
		FromEmail: "alert@example.com",
		FromName:  "SamWAF 告警通知",
		ToEmails:  []string{"ops@example.com"},
	}

	subject := "[apphub] SamWAF 测试邮件"
	body := "<p>正文中文正常</p>"
	raw := notifier.buildMessage(subject, body, "text/html")

	assertASCIIHeader(t, raw)

	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("解析邮件报文失败: %v", err)
	}

	rawSubject := msg.Header.Get("Subject")
	if !strings.Contains(rawSubject, "=?UTF-8?b?") {
		t.Fatalf("中文标题应使用 RFC 2047 Base64 编码，实际: %q", rawSubject)
	}

	dec := new(mime.WordDecoder)
	gotSubject, err := dec.DecodeHeader(rawSubject)
	if err != nil {
		t.Fatalf("解码 Subject 失败: %v", err)
	}
	if gotSubject != subject {
		t.Fatalf("Subject 解码不一致: got %q, want %q", gotSubject, subject)
	}

	fromAddr, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil {
		t.Fatalf("解析 From 失败: %v", err)
	}
	if fromAddr.Name != notifier.FromName || fromAddr.Address != notifier.FromEmail {
		t.Fatalf("From 解析不一致: got (%q, %q), want (%q, %q)", fromAddr.Name, fromAddr.Address, notifier.FromName, notifier.FromEmail)
	}

	gotBody, err := io.ReadAll(msg.Body)
	if err != nil {
		t.Fatalf("读取正文失败: %v", err)
	}
	if string(gotBody) != body {
		t.Fatalf("正文不一致: got %q, want %q", string(gotBody), body)
	}
}

func TestBuildMessage_LongChineseSubjectFolding(t *testing.T) {
	notifier := &EmailNotifier{
		FromEmail: "alert@example.com",
		ToEmails:  []string{"ops@example.com"},
	}

	subject := "[apphub] SamWAF 安全告警通知：检测到高频 SQL 注入与目录穿越攻击，请及时登录管理后台排查处理"
	raw := notifier.buildMessage(subject, "body", "text/plain")

	assertASCIIHeader(t, raw)

	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("解析长标题邮件失败: %v", err)
	}

	dec := new(mime.WordDecoder)
	gotSubject, err := dec.DecodeHeader(msg.Header.Get("Subject"))
	if err != nil {
		t.Fatalf("解码长标题失败: %v", err)
	}
	if gotSubject != subject {
		t.Fatalf("长标题解码不一致: got %q, want %q", gotSubject, subject)
	}
}

func TestBuildMessage_ASCIISubjectUnchanged(t *testing.T) {
	notifier := &EmailNotifier{
		FromEmail: "alert@example.com",
		ToEmails:  []string{"ops@example.com"},
	}

	subject := "[apphub] SamWAF Test Mail"
	raw := notifier.buildMessage(subject, "hello", "text/plain")

	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("解析邮件失败: %v", err)
	}
	if got := msg.Header.Get("Subject"); got != subject {
		t.Fatalf("纯 ASCII 标题不应被改动: got %q, want %q", got, subject)
	}
}

func TestBuildMessage_SanitizesHeaderCRLF(t *testing.T) {
	notifier := &EmailNotifier{
		FromEmail: "alert@example.com",
		FromName:  "SamWAF\r\nX-Injected: 1",
		ToEmails:  []string{"ops@example.com"},
	}

	raw := notifier.buildMessage("告警\r\nBcc: evil@example.com", "body", "text/plain")

	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("解析邮件失败: %v", err)
	}
	if msg.Header.Get("Bcc") != "" {
		t.Fatalf("检测到 Subject 头部注入: Bcc=%q", msg.Header.Get("Bcc"))
	}
	if msg.Header.Get("X-Injected") != "" {
		t.Fatalf("检测到 FromName 头部注入: X-Injected=%q", msg.Header.Get("X-Injected"))
	}
}
