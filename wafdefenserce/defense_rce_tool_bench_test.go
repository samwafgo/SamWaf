package wafdefenserce

import (
	"fmt"
	"strings"
	"testing"
)

// buildRealisticJSON 构造贴近真实 API 业务的 JSON 负载（含 id/type/format/details/UUID/日期等高频字段）
func buildRealisticJSON(targetBytes int) string {
	var b strings.Builder
	b.Grow(targetBytes + 512)
	b.WriteString(`{"requestId":"550e8400-e29b-41d4-a716-446655440000","tenant":"acme-corp","items":[`)
	idx := 0
	for b.Len() < targetBytes {
		if idx > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"id":%d,"userId":"usr-%06d","type":"order-detail","format":"json","category":"electronics","status":"confirmed","createdAt":"2026-12-31T10:20:30+08:00","region":"cn-east-1","description":"Standard internet order model #%d with \"verified\" sync & delivery details, total 128.50 USD","tags":["normal","retail","priority-2"],"meta":{"source":"web-portal","version":"v2.14.0","notes":"Customer requested morning delivery; no special action needed."}}`, idx+1, idx+1000, idx+1)
		idx++
	}
	b.WriteString(`]}`)
	return b.String()
}

func BenchmarkDetermineRCE_JSON(b *testing.B) {
	sizes := []struct {
		name string
		size int
	}{
		{"1KB", 1 << 10},
		{"10KB", 10 << 10},
		{"100KB", 100 << 10},
		{"600KB", 600 << 10},
	}
	for _, tc := range sizes {
		payload := buildRealisticJSON(tc.size)
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(payload)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if ok, name := DetermineRCE(payload); ok {
					b.Fatalf("正常 JSON 被误判为 RCE: %s", name)
				}
			}
		})
	}
}

func BenchmarkDetermineRCE_100KB_TailAttack(b *testing.B) {
	base := buildRealisticJSON(100 << 10)
	payload := base[:len(base)-2] + `,"extra":"ok; whoami"}]}`
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ok, _ := DetermineRCE(payload); !ok {
			b.Fatal("末尾含 RCE payload 应命中")
		}
	}
}

// legacyCmdLineNormalize 保留优化前的 4 步正则/替换实现作为黄金参照
func legacyCmdLineNormalize(s string) (string, bool) {
	hadObf := strings.ContainsAny(s, "\\\"'^") || reIFS.MatchString(s)
	if !hadObf {
		return s, false
	}
	out := reIFS.ReplaceAllString(s, " ")
	out = cmdObfCharsDelete.Replace(out)
	out = reMultiSpace.ReplaceAllString(out, " ")
	return strings.ToLower(out), true
}

// legacyDetermineRCE 保留优化前的全正则实现作为零漏报等价性参照
func legacyDetermineRCE(args ...string) (bool, string) {
	if isRce, name := phpRCE(args...); isRce {
		return true, name
	}
	for _, arg := range args {
		if strings.TrimSpace(arg) == "" {
			continue
		}
		if matchRceRegexes(arg) {
			return true, "存在OS命令注入"
		}
		if deobf, hadObf := legacyCmdLineNormalize(arg); hadObf {
			if matchRceRegexes(deobf) {
				return true, "存在OS命令注入(反混淆)"
			}
			if reDistinctCmdWord.MatchString(deobf) && !reDistinctCmdWord.MatchString(strings.ToLower(arg)) {
				return true, "存在OS命令注入(反混淆)"
			}
		}
	}
	return false, "未知"
}

func TestCmdLineNormalize_Equivalence(t *testing.T) {
	samples := []string{
		"",
		"plain text without obf",
		`{"id":1,"name":"hello \"world\""}`,
		"who^ami",
		`who""ami`,
		"w'h'o'a'm'i",
		"cat$IFS/etc/passwd",
		"cat${IFS}/etc/passwd",
		"cat$IFS$9/etc/passwd",
		"cat$IFS$123/etc/passwd",
		"cat$ifs$/etc/passwd",
		"cat$\"IFS/etc/passwd",
		"a \" b\t\n\r  c",
		"a  \\  '  ^  b",
		"A\f\n\tB\"C",
	}
	for _, s := range samples {
		gotOut, gotObf := cmdLineNormalize(s)
		wantOut, wantObf := legacyCmdLineNormalize(s)
		if gotObf != wantObf || gotOut != wantOut {
			t.Errorf("cmdLineNormalize(%q) = (%q, %v), want (%q, %v)", s, gotOut, gotObf, wantOut, wantObf)
		}
	}
	// 非法 UTF-8 字节（如 GBK 0xB5）：不破坏原始字节且 $IFS 仍正常归一化
	if gotOut, gotObf := cmdLineNormalize("\xb5|cat$IFS/etc/passwd"); !gotObf || gotOut != "\xb5|cat /etc/passwd" {
		t.Errorf("cmdLineNormalize(GBK) = (%q, %v), want (\"\\xb5|cat /etc/passwd\", true)", gotOut, gotObf)
	}
}

func TestDetermineRCE_Equivalence(t *testing.T) {
	cases := []string{
		"", "   ", "normal json {\"id\":1,\"type\":\"order\",\"format\":\"json\"}",
		buildRealisticJSON(4096),
		// R1 reSubstDollar
		"$(id)", "$(  WHOAMI )", "x=$(cat /etc/passwd)", "$(notcmd)", "$ (id)",
		// R2 reSubstBacktick
		"`whoami`", "`  uname`", "`cat /etc/passwd`", "`id -a`", "`id`",
		// R3 reMetaCmd
		";whoami", "&ipconfig", "|netstat", "\nsysteminfo", "\rtasklist", ";whoami)", ";whoami'", `;whoami"`, ";whoami`", ";whoami_x",
		// R4 reArgCmd
		"cat /etc/passwd", "LS -la", "rm --force /tmp/a", "dir c:\\windows", "grep -r foo /var/log", "cat /nope", "category -a",
		// R5 reBareId
		";id", "||id", "&& id", "|id)", "\nid;", ";id=1", ";id foo",
		// R6 reWinSub
		"net user", "NET LOCALGROUP", "reg query HKLM", "sc create svc", "cmd /c dir", "cmd/c dir", "cmd.exe/c dir", "cmd.exe /k whoami", "shutdown /s", "shutdown -r",
		// R7 reWinDestructive
		"del /f a.txt", "erase c:\\a", "rd /s /q d", "rmdir /s d", "move /y a b", "copy * b", "attrib +h f", "cipher -w:c", "format c:", "format the doc",
		// R8 rePwsh
		"powershell -e AAAA", "powershell.exe -encodedcommand AAAA", "Invoke-Expression x", "iex(1)", "iex (1)", "x.DownloadString(u)", "Net.WebClient", "Invoke-WebRequest u", "iwr https://a", "Remove-Item x", "Clear-Content x",
		// R9 reMetaInterp
		";sh -c id", "|bash -c 'a'", "&python3 -c 'x'", "\nphp -r '1'", ";perl -e 1", ";ruby -e 1", ";sh -x a",
		// R10 reMetaNetCmd
		";curl http://a", "|wget https://b", "&CURL http://c", ";curl ftp://d",
		// R11 reSendmailOpt
		"-OQueueDirectory=/tmp", "a -oQ/tmp", "a -oQ /tmp", "-X/var/www/a.php", "x -X /tmp/a.sh", "x -X POST", "foo-X/a.php",
		// R12 反混淆 + 独特命令现形
		"who^ami", `who""ami`, "w'h'o'a'm'i", "c'a't /etc/passwd", `ca\t /etc/passwd`,
		"cat$IFS/etc/passwd", "cat${IFS}/etc/passwd", "cat$IFS$9/etc/passwd",
		";u'n'a'm'e -a", "un^ame -a", "p'o'w'e'r's'h'e'l'l",
		"use powershell's new api",
		`{"cmd":"w\"h\"o\"a\"m\"i"}`,
		`{"cmd":"c\"a\"t /etc/passwd"}`,
		`{"cmd":"cmd\"/c\" whoami"}`,
		// 多字节 GBK
		"\xb5|whoami", "\xb5|id", "\xb5\x7c\xd5\xc5\xc8\xfd",
		// PHP RCE
		"phpinfo()", "call_user_func_array", "invokefunction",
	}

	for _, c := range cases {
		gotOk, gotName := DetermineRCE(c)
		wantOk, wantName := legacyDetermineRCE(c)
		if gotOk != wantOk || gotName != wantName {
			t.Errorf("DetermineRCE(%q) = (%v, %q), legacy = (%v, %q)", c, gotOk, gotName, wantOk, wantName)
		}
	}
}

func FuzzDetermineRCE_Equivalence(f *testing.F) {
	seeds := []string{
		`{"id":1,"type":"order","cmd":"cat /etc/passwd"}`,
		";who^ami",
		"cat$IFS$9/etc/passwd",
		"cmd/c dir",
		"\xb5|sh -c id",
		"-oQ/tmp -X/a.php",
		"iex(1)",
		"`whoami`",
		"$(id)",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		gotOk, gotName := DetermineRCE(s)
		wantOk, wantName := legacyDetermineRCE(s)
		if gotOk != wantOk || gotName != wantName {
			t.Fatalf("mismatch for %q: got (%v, %q), legacy (%v, %q)", s, gotOk, gotName, wantOk, wantName)
		}
	})
}
