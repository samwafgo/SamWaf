package wafdefenserce

import (
	"regexp"
	"strings"
)

const btick = "\x60" // 反引号 `

// 通用 OS 命令注入检测：仅在"shell 元字符/替换语法 + 已知命令词"组合出现时判定。
// 关键防误报：命令词后紧跟 = 视为参数名(如 ?id=2)不判；反引号仅在独特命令或带参时判(避开 markdown `id`)；
// del/move/copy/format 这类常见词必须带 flag/通配/盘符才判(对齐 Linux 的 rm/mv)。
var (
	cmdAny      = `(?:id|whoami|uname|hostname|ifconfig|ipconfig|systeminfo|powershell|netcat|nc|nslookup|telnet|tftp|bash|sh|ksh|zsh|cat|ls|dir|pwd|env|type|head|tail|more|less|grep|find|curl|wget|ping|chmod|chown|cp|mv|rm|tasklist|netstat|certutil|bitsadmin|wmic)`
	cmdDistinct = `(?:whoami|uname|hostname|ifconfig|ipconfig|systeminfo|powershell|netcat|nslookup|telnet|tftp|bash|tasklist|taskkill|netstat|certutil|bitsadmin|wmic|schtasks|vssadmin|netsh|icacls|takeown|robocopy|xcopy|bcdedit|diskpart|wbadmin|fsutil)`
	cmdArg      = `(?:cat|ls|dir|type|pwd|env|cp|mv|rm|chmod|chown|head|tail|more|less|grep|find|uname|whoami|id|wget|curl|nc|ping|nslookup)`

	reSubstDollar    = regexp.MustCompile(`(?i)\$\(\s*` + cmdAny + `\b`)                                                                                                                                                                                                                        // $(cmd)
	reSubstBacktick  = regexp.MustCompile("(?i)" + btick + `\s*(?:` + cmdDistinct + `\b|` + cmdAny + `\s+\S)`)                                                                                                                                                                                  // `cmd`(独特或带参)
	reMetaCmd        = regexp.MustCompile("(?i)(?:;|&|\\||\\n|\\r)\\s*" + cmdDistinct + "(?:[\\s;|&)'\"" + btick + "]|$)")                                                                                                                                                                      // 元字符(含单 & Win分隔符)+独特命令
	reArgCmd         = regexp.MustCompile(`(?i)\b` + cmdArg + `\b\s+(?:-{1,2}[a-z]|/(?:etc|bin|usr|var|root|proc|sys|tmp|dev|home)\b|[a-z]:\\)`)                                                                                                                                                // 命令+路径/flag/盘符
	reBareId         = regexp.MustCompile(`(?i)(?:;|\|\||&&|\||\n|\r)\s*id(?:[;|&)]|$)`)                                                                                                                                                                                                        // 分隔符+裸 id(排除 =/空格)
	reWinSub         = regexp.MustCompile(`(?i)(?:\bnet\s+(?:user|localgroup|group|share|use|accounts|view|stop|start|pause|continue)\b|\breg\s+(?:add|query|delete|export|import|save)\b|\bsc\s+(?:create|config|query|start|stop|delete)\b|\bcmd(?:\.exe)?\s*/[ckq]|\bshutdown\s+[/-][a-z])`) // Win 常见词+子命令
	reWinDestructive = regexp.MustCompile(`(?i)(?:\b(?:del|erase|rd|rmdir|ren|rename|move|copy|attrib|cipher)\b\s+(?:/[a-z]|[a-z]:\\|\*|[+-][a-z])|\bformat\s+[a-z]:)`)                                                                                                                         // Win 破坏性命令+参数上下文
	rePwsh           = regexp.MustCompile(`(?i)(?:powershell(?:\.exe)?\s+-e(?:nc|ncodedcommand)?\b|\binvoke-expression\b|\biex\b\s*\(|\bdownloadstring\b|\bnet\.webclient\b|\binvoke-webrequest\b|\biwr\b\s+https?|\bremove-item\b|\bclear-content\b)`)                                         // PowerShell 执行/下载/删除
	reMetaInterp     = regexp.MustCompile(`(?i)(?:;|&|\||\n|\r)\s*(?:sh|bash|dash|zsh|ksh|php|python3?|perl|ruby)\s+-[cre]\b`)                                                                                                                                                                  // 分隔符+解释器执行参数
	reMetaNetCmd     = regexp.MustCompile(`(?i)(?:;|&|\||\n|\r)\s*(?:curl|wget)\s+https?://`)                                                                                                                                                                                                   // 分隔符+无flag下载命令
	reSendmailOpt    = regexp.MustCompile(`(?i)(?:^|\s)(?:-OQueueDirectory=|-oQ\s*/|-X\s*/\S+\.(?:php|phtml|phar|sh)\b)`)                                                                                                                                                                       // sendmail 队列/日志写文件参数

	// D1-6 反混淆(对标 OWASP CRS t:cmdLine)：$IFS 空格绕过 + 删 \ " ' ^ 后再判，打掉 who^ami / c'a't / ca\t / cat$IFS/etc 变体
	reIFS             = regexp.MustCompile(`(?i)\$\{?ifs\}?(?:\$\d+)?`)                                                                                                                                                      // $IFS / ${IFS} / $IFS$9
	cmdObfCharsDelete = strings.NewReplacer("\\", "", "\"", "", "'", "", "^", "")                                                                                                                                            // 删混淆插入字符
	reMultiSpace      = regexp.MustCompile(`\s+`)                                                                                                                                                                            // 压缩空白
	reDistinctCmdWord = regexp.MustCompile(`(?i)\b(?:whoami|uname|hostname|ifconfig|ipconfig|systeminfo|netstat|tasklist|taskkill|powershell|netcat|nslookup|certutil|bitsadmin|wmic|schtasks|vssadmin|bcdedit|diskpart)\b`) // 去混淆后现形的独特命令(非日常英文，误报低)
)

func DetermineRCE(args ...string) (bool, string) {
	if isRce, name := phpRCE(args...); isRce {
		return true, name
	}
	if isRce, name := osCmdInjection(args...); isRce {
		return true, name
	}
	return false, "未知"
}

func osCmdInjection(args ...string) (bool, string) {
	for _, arg := range args {
		if strings.TrimSpace(arg) == "" {
			continue
		}
		rawMask, hadObf := scanRawMask(arg)
		if rawMask&^ruleDistinctWord != 0 && matchRceRegexesByMask(arg, rawMask) {
			return true, "存在OS命令注入"
		}
		// D1-6：仅当含混淆字符时才流式反混淆后复判，未命中候选位图时 0 分配跳过
		if hadObf {
			deobfMask := scanDeobfStreamMask(arg)
			if deobfMask == 0 {
				continue
			}
			deobf := buildDeobfString(arg)
			if deobfMask&^ruleDistinctWord != 0 && matchRceRegexesByMask(deobf, deobfMask) {
				return true, "存在OS命令注入(反混淆)"
			}
			// 独特命令“去混淆后有、原串无” → 混淆凑出的命令名(who^ami)，避开 prose 里的裸命令词
			if deobfMask&ruleDistinctWord != 0 && rawMask&ruleDistinctWord == 0 {
				if reDistinctCmdWord.MatchString(deobf) && !reDistinctCmdWord.MatchString(arg) {
					return true, "存在OS命令注入(反混淆)"
				}
			}
		}
	}
	return false, "未知"
}

// matchRceRegexesByMask 仅对预筛命中的候选位执行原生正则确认
func matchRceRegexesByMask(arg string, mask uint32) bool {
	if mask&ruleSubstDollar != 0 && reSubstDollar.MatchString(arg) {
		return true
	}
	if mask&ruleSubstBacktick != 0 && reSubstBacktick.MatchString(arg) {
		return true
	}
	if mask&ruleMetaCmd != 0 && reMetaCmd.MatchString(arg) {
		return true
	}
	if mask&ruleArgCmd != 0 && reArgCmd.MatchString(arg) {
		return true
	}
	if mask&ruleBareId != 0 && reBareId.MatchString(arg) {
		return true
	}
	if mask&ruleWinSub != 0 && reWinSub.MatchString(arg) {
		return true
	}
	if mask&ruleWinDestructive != 0 && reWinDestructive.MatchString(arg) {
		return true
	}
	if mask&rulePwsh != 0 && rePwsh.MatchString(arg) {
		return true
	}
	if mask&ruleMetaInterp != 0 && reMetaInterp.MatchString(arg) {
		return true
	}
	if mask&ruleMetaNetCmd != 0 && reMetaNetCmd.MatchString(arg) {
		return true
	}
	if mask&ruleSendmailOpt != 0 && reSendmailOpt.MatchString(arg) {
		return true
	}
	return false
}

// matchRceRegexes 跑全部 OS 命令注入正则(保留供单测/内部复用)
func matchRceRegexes(arg string) bool {
	return reSubstDollar.MatchString(arg) || reSubstBacktick.MatchString(arg) ||
		reMetaCmd.MatchString(arg) || reArgCmd.MatchString(arg) || reBareId.MatchString(arg) ||
		reWinSub.MatchString(arg) || reWinDestructive.MatchString(arg) || rePwsh.MatchString(arg) ||
		reMetaInterp.MatchString(arg) || reMetaNetCmd.MatchString(arg) || reSendmailOpt.MatchString(arg)
}

// cmdLineNormalize 反混淆：$IFS→空格、删 \ " ' ^、压缩空白、小写。返回(反混淆串, 原串是否含混淆字符)。
// 不动 ; & | 等分隔符，保留操作符上下文供既有正则复判。
func cmdLineNormalize(s string) (string, bool) {
	hadObf := strings.ContainsAny(s, "\\\"'^")
	if !hadObf && strings.IndexByte(s, '$') >= 0 {
		for i := 0; i < len(s); i++ {
			if s[i] == '$' && matchIFSLen(s, i) > 0 {
				hadObf = true
				break
			}
		}
	}
	if !hadObf {
		return s, false
	}
	return buildDeobfString(s), true
}

func phpRCE(args ...string) (bool, string) {
	for _, arg := range args {
		if strings.Contains(arg, "phpinfo()") {
			return true, "存在PHP rce攻击"
		}
		if strings.Contains(arg, "call_user_func_array") {
			return true, "存在PHP rce攻击"
		}
		if strings.Contains(arg, "invokefunction") {
			return true, "存在PHP rce攻击"
		}
	}
	return false, "未知"
}
