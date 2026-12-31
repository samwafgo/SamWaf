package email

import (
	"io"
	"mime"
	"net/mail"
	"strings"
	"testing"
	"unicode"
)

func hasHanEmailTest(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestEmailBuildMessageI18nSubjectsAndBody(t *testing.T) {
	e := &EmailNotifier{
		FromEmail: "noreply@example.com",
		FromName:  "SamWaf",
		ToEmails:  []string{"admin@example.com"},
	}
	cases := []struct {
		lang      string
		subject   string
		wantLabel string
	}{
		{lang: "zh_CN", subject: "用户登录通知", wantLabel: "用户:"},
		{lang: "en_US", subject: "User login notification", wantLabel: "User:"},
		{lang: "ru_RU", subject: "Уведомление о входе пользователя", wantLabel: "Пользователь:"},
	}
	for _, tc := range cases {
		body := e.markdownToHTML(tc.wantLabel + " admin\n\n2026-08-05 10:00:00")
		msg := e.buildMessage(tc.subject, body, "text/html")
		parsed, err := mail.ReadMessage(strings.NewReader(msg))
		if err != nil {
			t.Fatalf("%s: ReadMessage failed: %v", tc.lang, err)
		}
		dec := new(mime.WordDecoder)
		decoded, err := dec.DecodeHeader(parsed.Header.Get("Subject"))
		if err != nil {
			t.Fatalf("%s: decode subject failed: %v", tc.lang, err)
		}
		if decoded != tc.subject {
			t.Fatalf("%s: decoded subject = %q, want %q", tc.lang, decoded, tc.subject)
		}
		ct := parsed.Header.Get("Content-Type")
		if !strings.Contains(ct, "text/html") || !strings.Contains(strings.ToUpper(ct), "UTF-8") {
			t.Fatalf("%s: Content-Type missing charset UTF-8: %q", tc.lang, ct)
		}
		gotBodyBytes, err := io.ReadAll(parsed.Body)
		if err != nil {
			t.Fatalf("%s: read body failed: %v", tc.lang, err)
		}
		gotBody := string(gotBodyBytes)
		if !strings.Contains(gotBody, tc.wantLabel) || !strings.Contains(gotBody, "admin") || !strings.Contains(gotBody, "2026-08-05 10:00:00") {
			t.Fatalf("%s: body lost text content: %s", tc.lang, gotBody)
		}
		if tc.lang == "zh_CN" && !hasHanEmailTest(gotBody) {
			t.Fatalf("zh body lost Chinese: %s", gotBody)
		}
		if tc.lang != "zh_CN" && hasHanEmailTest(gotBody) {
			t.Fatalf("%s: message contains Han characters: %s", tc.lang, msg)
		}
	}
}
