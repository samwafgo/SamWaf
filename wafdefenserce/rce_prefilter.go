package wafdefenserce

import "strings"

// 预筛规则位图：每一位严格对应 defense_rce_tool.go 中的一条正则或特征。
const (
	ruleSubstDollar uint32 = 1 << iota
	ruleSubstBacktick
	ruleMetaCmd
	ruleArgCmd
	ruleBareId
	ruleWinSub
	ruleWinDestructive
	rulePwsh
	ruleMetaInterp
	ruleMetaNetCmd
	ruleSendmailOpt
	ruleDistinctWord
)

// 单遍扫描收集的组合特征位（需与其他特征 AND 后才置位最终 ruleMask）。
const (
	featMeta uint32 = 1 << iota
	featBacktick
	featDash
	featArgHint
	featDollarParen
	featHttp
	featCmdAnyWord
	featCmdAnyWS
	featCmdDistinctWord
	featCmdDistinctMeta
	featCmdArgWS
	featBareId
	featInterpWS
	featNetCmdWS
)

// 模式串类别掩码：同一个词可能属于多个词集（如 whoami 同属 cmdAny/cmdDistinct/cmdArg/distinctWord）。
const (
	patDollarParen uint32 = 1 << iota
	patArgPathHint
	patHttp
	patCmdAny
	patCmdDistinct
	patCmdArg
	patBareId
	patWinSubWS
	patWinSubCmd
	patWinDestructive
	patPwshExact
	patPwshIex
	patPwshIwr
	patInterp
	patNetCmd
	patSendmailExact
	patSendmailOpt
	patDistinctWord
)

type acEntry struct {
	length uint8
	kind   uint32
}

// asciiAC 是编译期构建、运行期只读的零分配 ASCII 字节级 Aho-Corasick DFA。
// 所有非 ASCII 字节（>= 128）统一回到根状态 0，ASCII 大写字母通过 lowerASCII 表折叠为小写。
type asciiAC struct {
	next     [][128]int32
	outHead  []int32 // 每个状态在 entries 中的起始索引（-1 表示无输出）
	outCount []uint8
	entries  []acEntry
}

var (
	lowerASCII [256]byte
	wordByte   [256]bool
	spaceByte  [256]bool
	metaEnd    [256]bool // reMetaCmd 词后允许字符：[\s;|&)'"`]
	bareIdEnd  [256]bool // reBareId 词后允许字符：[;|&)]
	rceAC      *asciiAC
)

func init() {
	for i := 0; i < 256; i++ {
		b := byte(i)
		if b >= 'A' && b <= 'Z' {
			lowerASCII[i] = b + ('a' - 'A')
		} else {
			lowerASCII[i] = b
		}
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' {
			wordByte[i] = true
		}
	}
	// Go RE2 \s 严格为 [\t\n\f\r ]
	for _, b := range []byte{' ', '\t', '\n', '\r', '\f'} {
		spaceByte[b] = true
		metaEnd[b] = true
	}
	for _, b := range []byte{';', '|', '&', ')', '\'', '"', '`'} {
		metaEnd[b] = true
	}
	for _, b := range []byte{';', '|', '&', ')'} {
		bareIdEnd[b] = true
	}
	rceAC = buildRceAC()
}

func buildRceAC() *asciiAC {
	patterns := make(map[string]uint32, 96)
	add := func(kind uint32, words ...string) {
		for _, w := range words {
			patterns[w] |= kind
		}
	}

	add(patDollarParen, "$(")
	add(patArgPathHint, `:\`, "/etc", "/bin", "/usr", "/var", "/root", "/proc", "/sys", "/tmp", "/dev", "/home")
	add(patHttp, "http")

	add(patCmdAny,
		"id", "whoami", "uname", "hostname", "ifconfig", "ipconfig", "systeminfo", "powershell",
		"netcat", "nc", "nslookup", "telnet", "tftp", "bash", "sh", "ksh", "zsh", "cat", "ls", "dir",
		"pwd", "env", "type", "head", "tail", "more", "less", "grep", "find", "curl", "wget", "ping",
		"chmod", "chown", "cp", "mv", "rm", "tasklist", "netstat", "certutil", "bitsadmin", "wmic",
	)
	add(patCmdDistinct,
		"whoami", "uname", "hostname", "ifconfig", "ipconfig", "systeminfo", "powershell", "netcat",
		"nslookup", "telnet", "tftp", "bash", "tasklist", "taskkill", "netstat", "certutil",
		"bitsadmin", "wmic", "schtasks", "vssadmin", "netsh", "icacls", "takeown", "robocopy",
		"xcopy", "bcdedit", "diskpart", "wbadmin", "fsutil",
	)
	add(patCmdArg,
		"cat", "ls", "dir", "type", "pwd", "env", "cp", "mv", "rm", "chmod", "chown", "head", "tail",
		"more", "less", "grep", "find", "uname", "whoami", "id", "wget", "curl", "nc", "ping", "nslookup",
	)
	add(patBareId, "id")
	add(patWinSubWS, "net", "reg", "sc", "shutdown")
	add(patWinSubCmd, "cmd")
	add(patWinDestructive,
		"del", "erase", "rd", "rmdir", "ren", "rename", "move", "copy", "attrib", "cipher", "format",
	)
	add(patPwshExact,
		"powershell", "invoke-expression", "downloadstring", "net.webclient",
		"invoke-webrequest", "remove-item", "clear-content",
	)
	add(patPwshIex, "iex")
	add(patPwshIwr, "iwr")
	add(patInterp, "sh", "bash", "dash", "zsh", "ksh", "php", "python", "python3", "perl", "ruby")
	add(patNetCmd, "curl", "wget")
	add(patSendmailExact, "-oqueuedirectory=")
	add(patSendmailOpt, "-oq", "-x")
	add(patDistinctWord,
		"whoami", "uname", "hostname", "ifconfig", "ipconfig", "systeminfo", "netstat", "tasklist",
		"taskkill", "powershell", "netcat", "nslookup", "certutil", "bitsadmin", "wmic", "schtasks",
		"vssadmin", "bcdedit", "diskpart",
	)

	// 1. 构建 Trie
	next := make([][128]int32, 1)
	rawOut := make([][]acEntry, 1)

	for word, kind := range patterns {
		st := int32(0)
		for i := 0; i < len(word); i++ {
			c := lowerASCII[word[i]]
			if next[st][c] == 0 {
				next[st][c] = int32(len(next))
				next = append(next, [128]int32{})
				rawOut = append(rawOut, nil)
			}
			st = next[st][c]
		}
		rawOut[st] = append(rawOut[st], acEntry{length: uint8(len(word)), kind: kind})
	}

	// 2. BFS 构建 failure 指针并补全 DFA 转移表（运行期零 failure 循环）
	fail := make([]int32, len(next))
	queue := make([]int32, 0, len(next))
	for c := 0; c < 128; c++ {
		if nxt := next[0][c]; nxt != 0 {
			queue = append(queue, nxt)
		}
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		f := fail[u]
		if len(rawOut[f]) > 0 {
			rawOut[u] = append(rawOut[u], rawOut[f]...)
		}
		for c := 0; c < 128; c++ {
			if v := next[u][c]; v != 0 {
				fail[v] = next[f][c]
				queue = append(queue, v)
			} else {
				next[u][c] = next[f][c]
			}
		}
	}

	// 3. 拍平输出表，提升缓存局部性
	outHead := make([]int32, len(next))
	outCount := make([]uint8, len(next))
	entries := make([]acEntry, 0, len(patterns)*2)
	for st, list := range rawOut {
		if len(list) == 0 {
			outHead[st] = -1
			continue
		}
		outHead[st] = int32(len(entries))
		outCount[st] = uint8(len(list))
		entries = append(entries, list...)
	}

	return &asciiAC{
		next:     next,
		outHead:  outHead,
		outCount: outCount,
		entries:  entries,
	}
}

// applyMatch 根据当前命中的模式串类别与前后边界字节更新特征/规则位图。
func applyMatch(kind uint32, hasPrev bool, prev byte, hasNext bool, next byte, feat *uint32, rules *uint32) {
	if kind&patDollarParen != 0 {
		*feat |= featDollarParen
	}
	if kind&patArgPathHint != 0 {
		*feat |= featArgHint
	}
	if kind&patHttp != 0 {
		*feat |= featHttp
	}
	if kind&patPwshExact != 0 {
		*rules |= rulePwsh
	}

	prevNotWord := !hasPrev || !wordByte[prev]
	nextNotWord := !hasNext || !wordByte[next]
	nextIsSpace := hasNext && spaceByte[next]

	if kind&patSendmailExact != 0 && (!hasPrev || spaceByte[prev]) {
		*rules |= ruleSendmailOpt
	}
	if kind&patSendmailOpt != 0 && (!hasPrev || spaceByte[prev]) && (nextIsSpace || (hasNext && next == '/')) {
		*rules |= ruleSendmailOpt
	}

	if !prevNotWord {
		return
	}

	if kind&patCmdAny != 0 {
		if nextNotWord {
			*feat |= featCmdAnyWord
		}
		if nextIsSpace {
			*feat |= featCmdAnyWS
		}
	}
	if kind&patCmdDistinct != 0 {
		if nextNotWord {
			*feat |= featCmdDistinctWord
		}
		if !hasNext || metaEnd[next] {
			*feat |= featCmdDistinctMeta
		}
	}
	if kind&patCmdArg != 0 && nextIsSpace {
		*feat |= featCmdArgWS
	}
	if kind&patBareId != 0 && (!hasNext || bareIdEnd[next]) {
		*feat |= featBareId
	}
	if kind&patWinSubWS != 0 && nextIsSpace {
		*rules |= ruleWinSub
	}
	if kind&patWinSubCmd != 0 && (nextIsSpace || (hasNext && (next == '.' || next == '/'))) {
		*rules |= ruleWinSub
	}
	if kind&patWinDestructive != 0 && nextIsSpace {
		*rules |= ruleWinDestructive
	}
	if kind&patPwshIex != 0 && (nextIsSpace || (hasNext && next == '(')) {
		*rules |= rulePwsh
	}
	if kind&patPwshIwr != 0 && nextIsSpace {
		*rules |= rulePwsh
	}
	if kind&patInterp != 0 && nextIsSpace {
		*feat |= featInterpWS
	}
	if kind&patNetCmd != 0 && nextIsSpace {
		*feat |= featNetCmdWS
	}
	if kind&patDistinctWord != 0 && nextNotWord {
		*rules |= ruleDistinctWord
	}
}

func finalizeRuleMask(feat uint32, rules uint32) uint32 {
	if feat&featDollarParen != 0 && feat&featCmdAnyWord != 0 {
		rules |= ruleSubstDollar
	}
	if feat&featBacktick != 0 && (feat&(featCmdDistinctWord|featCmdAnyWS) != 0) {
		rules |= ruleSubstBacktick
	}
	if feat&featMeta != 0 {
		if feat&featCmdDistinctMeta != 0 {
			rules |= ruleMetaCmd
		}
		if feat&featBareId != 0 {
			rules |= ruleBareId
		}
		if feat&featInterpWS != 0 && feat&featDash != 0 {
			rules |= ruleMetaInterp
		}
		if feat&featNetCmdWS != 0 && feat&featHttp != 0 {
			rules |= ruleMetaNetCmd
		}
	}
	if feat&featCmdArgWS != 0 && feat&featArgHint != 0 {
		rules |= ruleArgCmd
	}
	return rules
}

// scanRawMask 对原始字符串做零分配单遍预筛，返回候选规则位图及是否含混淆字符。
func scanRawMask(s string) (ruleMask uint32, hasObf bool) {
	ac := rceAC
	var feat, rules uint32
	var state int32
	n := len(s)

	for i := 0; i < n; i++ {
		b := s[i]
		switch b {
		case ';', '&', '|', '\n', '\r':
			feat |= featMeta
		case '`':
			feat |= featBacktick
		case '-':
			feat |= featDash | featArgHint
		case '\\', '"', '\'', '^':
			hasObf = true
		case '$':
			if !hasObf && matchIFSLen(s, i) > 0 {
				hasObf = true
			}
		}

		if b < 128 {
			state = ac.next[state][lowerASCII[b]]
		} else {
			state = 0
		}
		if cnt := ac.outCount[state]; cnt > 0 {
			head := ac.outHead[state]
			hasNext := i+1 < n
			var nextByte byte
			if hasNext {
				nextByte = s[i+1]
			}
			for k := uint8(0); k < cnt; k++ {
				e := ac.entries[head+int32(k)]
				start := i - int(e.length) + 1
				hasPrev := start > 0
				var prevByte byte
				if hasPrev {
					prevByte = s[start-1]
				}
				applyMatch(e.kind, hasPrev, prevByte, hasNext, nextByte, &feat, &rules)
			}
		}
	}
	return finalizeRuleMask(feat, rules), hasObf
}

// matchIFSLen 在 s[i:] 处精确匹配 (?i)\$\{?ifs\}?(?:\$\d+)?，返回匹配字节长度（不匹配返回 0）。
func matchIFSLen(s string, i int) int {
	n := len(s)
	if i+4 > n || s[i] != '$' {
		return 0
	}
	j := i + 1
	if j < n && s[j] == '{' {
		j++
	}
	if j+3 > n {
		return 0
	}
	if lowerASCII[s[j]] != 'i' || lowerASCII[s[j+1]] != 'f' || lowerASCII[s[j+2]] != 's' {
		return 0
	}
	j += 3
	if j < n && s[j] == '}' {
		j++
	}
	if j+1 < n && s[j] == '$' && s[j+1] >= '0' && s[j+1] <= '9' {
		j += 2
		for j < n && s[j] >= '0' && s[j] <= '9' {
			j++
		}
	}
	return j - i
}

// scanDeobfStreamMask 单遍流式反混淆并直连 AC 预筛（0 堆分配，不物化 deobf 字符串）。
// 归一化语义与原 cmdLineNormalize 逐字节等价：
// $IFS→' '、删除 \ " ' ^、连续 [\t\n\f\r ] 折叠为单个 ' '、ASCII 转小写。
func scanDeobfStreamMask(s string) uint32 {
	ac := rceAC
	var feat, rules uint32
	var state int32
	var ring [32]byte // 栈上环形缓冲，供 O(1) 读取模式串前 1 字节
	outLen := 0
	prevSpace := false

	// 延迟 1 字节结算，以便拿到精确的 nextByte
	hasPending := false
	pendingState := int32(0)

	flushPending := func(hasNext bool, nextByte byte) {
		if !hasPending {
			return
		}
		if cnt := ac.outCount[pendingState]; cnt > 0 {
			head := ac.outHead[pendingState]
			pos := outLen - 1
			for k := uint8(0); k < cnt; k++ {
				e := ac.entries[head+int32(k)]
				start := pos - int(e.length) + 1
				hasPrev := start > 0
				var prevByte byte
				if hasPrev {
					prevByte = ring[(start-1)&31]
				}
				applyMatch(e.kind, hasPrev, prevByte, hasNext, nextByte, &feat, &rules)
			}
		}
	}

	emit := func(b byte) {
		if spaceByte[b] {
			if prevSpace {
				return
			}
			prevSpace = true
			b = ' '
		} else {
			prevSpace = false
			b = lowerASCII[b]
		}

		flushPending(true, b)

		switch b {
		case ';', '&', '|':
			feat |= featMeta
		case '`':
			feat |= featBacktick
		case '-':
			feat |= featDash | featArgHint
		}

		if b < 128 {
			state = ac.next[state][b]
		} else {
			state = 0
		}
		ring[outLen&31] = b
		outLen++
		pendingState = state
		hasPending = true
	}

	n := len(s)
	for i := 0; i < n; i++ {
		b := s[i]
		if b == '$' {
			if m := matchIFSLen(s, i); m > 0 {
				emit(' ')
				i += m - 1
				continue
			}
		}
		if b == '\\' || b == '"' || b == '\'' || b == '^' {
			continue
		}
		emit(b)
	}
	flushPending(false, 0)

	return finalizeRuleMask(feat, rules)
}

// buildDeobfString 单遍物化反混淆字符串（仅在流式预筛命中候选规则时按需调用，单次分配）。
func buildDeobfString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	prevSpace := false
	n := len(s)
	for i := 0; i < n; i++ {
		c := s[i]
		if c == '$' {
			if m := matchIFSLen(s, i); m > 0 {
				if !prevSpace {
					b.WriteByte(' ')
					prevSpace = true
				}
				i += m - 1
				continue
			}
		}
		if c == '\\' || c == '"' || c == '\'' || c == '^' {
			continue
		}
		if spaceByte[c] {
			if prevSpace {
				continue
			}
			b.WriteByte(' ')
			prevSpace = true
			continue
		}
		prevSpace = false
		b.WriteByte(lowerASCII[c])
	}
	return b.String()
}
