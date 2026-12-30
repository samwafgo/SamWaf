package zlog

import (
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// concatPhraseEN holds compact Chinese phrases/fragments extracted from dynamic
// zlog.* concatenations and fmt.Sprintf calls (literal prefix + dynamic suffix).
// Used only as a fallback for Han messages not covered by serverLogEN exact
// templates or regex format templates. Values must stay plain English (no Han).
var concatPhraseEN = []struct {
	zh string
	en string
}{
	{"数据库迁移失败详细信息", "database migration failure details"},
	{"钉钉返回错误", "DingTalk returned error"},
	{"数据库迁移失败", "database migration failed"},
	{"旧二进制已删除", "old binary deleted"},
	{"旧二进制", "old binary"},
	{"授权信息还剩余", "license info remaining"},
	{"授权信息", "license info"},
	{"数据库错误", "database error"},
	{"详细信息", "details"},
	{"连接失败", "connection failed"},
	{"服务端口", "service port"},
	{"客户端端口", "client port"},
	{"客户端", "client"},
	{"服务端", "server"},
	{"服务器", "server"},
	{"服务", "service"},
	{"主机登录防护", "host login protection"},
	{"登录防护", "login protection"},
	{"主机代码", "host code"},
	{"主机", "host"},
	{"域名", "domain"},
	{"端口", "port"},
	{"文件路径", "file path"},
	{"文件名", "file name"},
	{"路径", "path"},
	{"目录路径", "directory path"},
	{"目录", "directory"},
	{"缓存目录", "cache dir"},
	{"缓存键", "cache key"},
	{"内存缓存", "memory cache"},
	{"文件缓存", "file cache"},
	{"缓存文件", "cache file"},
	{"缓存后端", "cache backend"},
	{"缓存规则", "cache rule"},
	{"缓存", "cache"},
	{"内存", "memory"},
	{"文件", "file"},
	{"数据库", "database"},
	{"数据大小", "data size"},
	{"数据集合", "dataset"},
	{"数据集已更新", "dataset updated"},
	{"数据集目录已创建", "dataset directory created"},
	{"数据集", "dataset"},
	{"未找到版本文件", "no version file found"},
	{"使用默认版本", "using default version"},
	{"写入释放记录失败", "write release manifest failed"},
	{"版本号是最新的", "version is up to date"},
	{"不需要释放", "no release needed"},
	{"该文件已被修改", "file was modified by user"},
	{"保留用户版本", "keeping user version"},
	{"新版本另存为", "new version saved as"},
	{"数据", "data"},
	{"大小", "size"},
	{"字节", "bytes"},
	{"错误", "error"},
	{"失败", "failed"},
	{"成功", "succeeded"},
	{"升级包", "upgrade package"},
	{"升级", "upgrade"},
	{"已删除", "deleted"},
	{"删除", "delete"},
	{"剩余时间", "remaining time"},
	{"剩余", "remaining"},
	{"时间", "time"},
	{"天", "days"},
	{"秒", "seconds"},
	{"毫秒", "ms"},
	{"小时", "hours"},
	{"分钟", "minutes"},
	{"个", "items"},
	{"条", "items"},
	{"次失败", "failed attempts"},
	{"次", "times"},
	{"重试次数", "retries"},
	{"重试", "retry"},
	{"尝试", "attempt"},
	{"当前连接数", "current connections"},
	{"当前", "current"},
	{"连接数", "connections"},
	{"最大限制", "max limit"},
	{"上限", "limit"},
	{"限制", "limit"},
	{"超过限制", "exceeds limit"},
	{"最大", "max"},
	{"最小", "min"},
	{"总计", "total"},
	{"总数", "total"},
	{"数量", "count"},
	{"条数", "count"},
	{"信息", "info"},
	{"详细", "detailed"},
	{"内容", "content"},
	{"原因", "reason"},
	{"结果", "result"},
	{"状态码", "status code"},
	{"状态", "status"},
	{"事件", "event"},
	{"消息", "message"},
	{"字段", "field"},
	{"值", "value"},
	{"模式", "mode"},
	{"类型", "type"},
	{"版本号", "version"},
	{"版本", "version"},
	{"平台", "platform"},
	{"二进制", "binary"},
	{"程序", "program"},
	{"进程", "process"},
	{"容器环境", "container environment"},
	{"容器", "container"},
	{"环境", "environment"},
	{"系统层", "system layer"},
	{"系统", "system"},
	{"日志文件", "log file"},
	{"日志", "log"},
	{"审计", "audit"},
	{"安全", "security"},
	{"防护", "protection"},
	{"登录", "login"},
	{"访问", "access"},
	{"请求", "request"},
	{"响应头", "response headers"},
	{"响应", "response"},
	{"方法", "method"},
	{"协议版本", "protocol version"},
	{"协议", "protocol"},
	{"代理", "proxy"},
	{"后端", "backend"},
	{"会话", "session"},
	{"账号", "account"},
	{"用户", "user"},
	{"令牌", "token"},
	{"凭证", "credential"},
	{"证书夹", "certificate folder"},
	{"证书", "certificate"},
	{"私钥", "private key"},
	{"公钥", "public key"},
	{"密钥", "key"},
	{"初始口令", "initial password"},
	{"密码", "password"},
	{"口令", "password"},
	{"认证中心", "auth center"},
	{"认证", "auth"},
	{"授权", "authorization"},
	{"配置项", "config item"},
	{"配置", "config"},
	{"规则码", "rule code"},
	{"规则数", "rules"},
	{"规则", "rule"},
	{"任务", "task"},
	{"批次", "batch"},
	{"批量插入", "batch insert"},
	{"批量更新", "batch update"},
	{"批量处理", "batch processing"},
	{"批量", "batch"},
	{"条目", "entry"},
	{"记录数", "record count"},
	{"记录", "record"},
	{"白名单", "whitelist"},
	{"黑名单", "blacklist"},
	{"敏感词", "sensitive word"},
	{"目标组", "target group"},
	{"名单", "list"},
	{"组", "group"},
	{"表名", "table name"},
	{"建表语句", "create table statement"},
	{"表", "table"},
	{"列", "column"},
	{"目标地址", "target address"},
	{"目标", "target"},
	{"来源", "source"},
	{"地址", "address"},
	{"快照", "snapshot"},
	{"订阅", "subscription"},
	{"威胁情报", "threat intelligence"},
	{"通知", "notification"},
	{"渠道", "channel"},
	{"名称", "name"},
	{"标记", "marker"},
	{"资源", "resource"},
	{"站点编码", "site code"},
	{"站点", "site"},
	{"错误页", "error page"},
	{"页面", "page"},
	{"编码", "encoding"},
	{"模板", "template"},
	{"压缩", "compression"},
	{"解压", "decompression"},
	{"流量", "traffic"},
	{"异常", "exception"},
	{"警告", "warning"},
	{"发生", "occurred"},
	{"发现", "found"},
	{"未找到", "not found"},
	{"找到", "found"},
	{"已存在", "already exists"},
	{"存在", "exists"},
	{"为空", "empty"},
	{"不完整", "incomplete"},
	{"完整", "complete"},
	{"可用", "available"},
	{"不可用", "unavailable"},
	{"无法收编", "cannot adopt"},
	{"无法", "unable to"},
	{"不支持", "unsupported"},
	{"不影响", "does not affect"},
	{"不受影响", "unaffected"},
	{"影响", "affect"},
	{"业务不中断", "service uninterrupted"},
	{"业务", "business"},
	{"中断", "interrupted"},
	{"释放", "release"},
	{"保留", "kept"},
	{"残留", "leftover"},
	{"遗留孤儿", "leftover orphan"},
	{"遗留", "leftover"},
	{"孤儿", "orphan"},
	{"收编", "adopt"},
	{"接管", "takeover"},
	{"交接助手", "handoff helper"},
	{"交接", "handoff"},
	{"助手", "helper"},
	{"优雅排空", "graceful drain"},
	{"排空超时", "drain timeout"},
	{"排空", "drain"},
	{"优雅", "graceful"},
	{"转发开始", "forward start"},
	{"转发结束", "forward end"},
	{"转发", "forward"},
	{"耗时", "elapsed"},
	{"本地", "local"},
	{"远程", "remote"},
	{"在线", "online"},
	{"离线", "offline"},
	{"默认", "default"},
	{"自动续期", "auto renew"},
	{"自动", "automatic"},
	{"续期", "renew"},
	{"申请", "apply"},
	{"签发", "issue"},
	{"首次", "first"},
	{"后续", "follow-up"},
	{"传播校验", "propagation validation"},
	{"传播", "propagation"},
	{"挑战", "challenge"},
	{"文件校验", "file validation"},
	{"校验方式", "validation method"},
	{"校验", "validation"},
	{"巡检", "inspection"},
	{"路径规则", "path rule"},
	{"访问记录", "access log"},
	{"隐私防护", "privacy protection"},
	{"敏感词替换", "sensitive word replacement"},
	{"已完成", "completed"},
	{"已启动", "started"},
	{"已关闭", "closed"},
	{"已开启", "enabled"},
	{"已创建", "created"},
	{"已更新", "updated"},
	{"已注册", "registered"},
	{"已过期", "expired"},
	{"已跳过", "skipped"},
	{"已退出", "exited"},
	{"已停止", "stopped"},
	{"已加载", "loaded"},
	{"已保存", "saved"},
	{"已写入", "written"},
	{"已生成", "generated"},
	{"已备份", "backed up"},
	{"已恢复", "restored"},
	{"已重启", "restarted"},
	{"已就绪", "ready"},
	{"已连接", "connected"},
	{"已断开", "disconnected"},
	{"已绑定", "bound"},
	{"已禁用", "disabled"},
	{"已通过", "passed"},
	{"已失败", "failed"},
	{"已终止", "terminated"},
	{"已清理", "cleaned"},
	{"已收到", "received"},
	{"已添加", "added"},
	{"已移除", "removed"},
	{"已插入", "inserted"},
	{"已导入", "imported"},
	{"已导出", "exported"},
	{"已重置", "reset"},
	{"已修复", "fixed"},
	{"已启用", "enabled"},
	{"已结束", "ended"},
	{"已中断", "interrupted"},
	{"已超时", "timed out"},
	{"已生效", "effective"},
	{"已拉起", "spawned"},
	{"拉起", "spawned"},
	{"已按", "as per"},
	{"已", "already"},
	{"未配置", "not configured"},
	{"未通过", "failed"},
	{"未", "not"},
	{"没有", "no"},
	{"无", "no"},
	{"不匹配", "mismatch"},
	{"不", "not"},
	{"将", "will"},
	{"正在", "currently"},
	{"请", "please"},
	{"需要", "need"},
	{"必须", "must"},
	{"可以", "can"},
	{"可能", "may"},
	{"或", "or"},
	{"和", "and"},
	{"与", "and"},
	{"的", "of"},
	{"中", "in"},
	{"内", "within"},
	{"后", "after"},
	{"下次", "next"},
	{"前", "before"},
	{"里", "in"},
	{"上", "on"},
	{"下", "under"},
	{"到", "to"},
	{"从", "from"},
	{"为", "is"},
	{"是", "is"},
	{"有", "has"},
	{"共", "total"},
	{"每", "per"},
	{"各", "each"},
	{"该", "this"},
	{"此", "this"},
	{"仍", "still"},
	{"还", "still"},
	{"仅", "only"},
	{"只", "only"},
	{"也", "also"},
	{"但", "but"},
	{"且", "and"},
	{"如", "if"},
	{"若", "if"},
	{"则", "then"},
	{"时", "when"},
	{"等", "etc"},
	{"及", "and"},
	{"被", "is"},
	{"对", "for"},
	{"向", "to"},
	{"给", "to"},
	{"让", "let"},
	{"连接", "connection"},
	{"完成", "completed"},
	{"处理完成", "processing completed"},
	{"处理", "process"},
	{"开始", "start"},
	{"启动", "start"},
	{"停止", "stop"},
	{"关闭", "close"},
	{"开启", "enable"},
	{"启用", "enable"},
	{"禁用", "disable"},
	{"结束", "end"},
	{"退出", "exit"},
	{"重启", "restart"},
	{"崩溃", "crash"},
	{"恢复", "recover"},
	{"回滚", "rollback"},
	{"跳过", "skip"},
	{"清理", "clean"},
	{"加载", "load"},
	{"保存", "save"},
	{"写入", "write"},
	{"读取", "read"},
	{"解析", "parse"},
	{"序列化", "serialize"},
	{"生成", "generate"},
	{"创建", "create"},
	{"更新", "update"},
	{"修改", "modify"},
	{"新增", "new"},
	{"移除", "remove"},
	{"插入", "insert"},
	{"导入", "import"},
	{"导出", "export"},
	{"检测到", "detected"},
	{"检测", "detect"},
	{"检查", "check"},
	{"扫描", "scan"},
	{"查询", "query"},
	{"获取", "get"},
	{"设置", "set"},
	{"发送", "send"},
	{"接收", "receive"},
	{"收到", "received"},
	{"拉取", "fetch"},
	{"上报", "report"},
	{"登记", "register"},
	{"确认", "confirm"},
	{"拒绝", "reject"},
	{"允许", "allow"},
	{"匹配", "match"},
	{"通过", "passed"},
	{"验证", "verify"},
	{"刷新", "refresh"},
	{"等待", "wait"},
	{"就绪", "ready"},
	{"重命名", "rename"},
	{"覆盖", "overwrite"},
	{"扩容", "expand"},
	{"容量", "capacity"},
	{"绑定", "bind"},
	{"解绑", "unbind"},
	{"设备", "device"},
	{"指纹", "fingerprint"},
	{"统一访问认证", "unified access auth"},
	{"严格", "strict"},
	{"请求拒绝", "request rejected"},
	{"被拒绝", "rejected"},
	{"原", "original"},
	{"新", "new"},
	{"旧", "old"},
	{"最新", "latest"},
	{"轮转", "rotation"},
	{"过期", "expired"},
	{"有效", "valid"},
	{"有效期", "validity"},
	{"超时", "timeout"},
	{"复用控制端口", "reuse control port"},
	{"复用", "reuse"},
	{"控制通道", "control channel"},
	{"控制", "control"},
	{"通道", "channel"},
	{"非法", "illegal"},
	{"校验失败", "validation failed"},
	{"回退", "fall back"},
	{"随机端口", "random port"},
	{"随机", "random"},
	{"可能无法", "may be unable to"},
	{"初始化失败", "initialization failed"},
	{"初始化", "init"},
	{"超时时间", "timeout"},
	{"过期时间", "expire time"},
	{"更新时间", "update time"},
	{"创建时间", "create time"},
	{"运行失败", "run failed"},
	{"运行", "run"},
	{"运行中", "running"},
	{"管理端", "management"},
	{"管理", "manage"},
	{"写入管理端", "write management"},
	{"业务全程无感", "business unaffected throughout"},
	{"零停机", "zero-downtime"},
	{"受管", "managed"},
	{"开始交接", "starting handoff"},
	{"无需交接", "no handoff needed"},
	{"升级交接", "upgrade handoff"},
	{"自升级交接", "self-upgrade handoff"},
	{"暂未成功", "not succeeded yet"},
	{"稍后重试", "retry later"},
	{"滚动升级", "rolling upgrade"},
	{"同版本", "same version"},
	{"原地认领", "claim in place"},
	{"认领", "claim"},
	{"备份版本", "backup version"},
	{"备份", "backup"},
	{"错误页解码", "error page decode"},
	{"成功插入", "inserted"},
	{"成功更新", "updated"},
	{"成功获取", "fetched"},
	{"成功写入", "written"},
	{"成功读取", "read"},
	{"成功加载", "loaded"},
}

var (
	concatPhrasesOnce sync.Once
	concatPhrases     []struct {
		zh string
		en string
	}
)

func getConcatPhrases() []struct {
	zh string
	en string
} {
	concatPhrasesOnce.Do(func() {
		concatPhrases = make([]struct {
			zh string
			en string
		}, len(concatPhraseEN))
		copy(concatPhrases, concatPhraseEN)
		sort.SliceStable(concatPhrases, func(i, j int) bool {
			return len(concatPhrases[i].zh) > len(concatPhrases[j].zh)
		})
	})
	return concatPhrases
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func appendLocalizedText(b *strings.Builder, lastByte *byte, hasLast bool, text string) {
	if text == "" {
		return
	}
	if hasLast {
		prev := *lastByte
		next := text[0]
		if (isASCIIAlphaNum(prev) && (isASCIIAlphaNum(next) || next == '/')) ||
			(prev == '/' && isASCIIAlphaNum(next)) {
			b.WriteByte(' ')
		}
	}
	b.WriteString(text)
	*lastByte = text[len(text)-1]
}

// skipASCIISpaces returns the first index at or after i that is not an ASCII space/tab.
func skipASCIISpaces(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

// translateHanPunctuation replaces full-width Chinese punctuation with ASCII equivalents.
// Whitespace already following a punctuation mark that emits a trailing space is
// swallowed, so "， 连接" becomes ", connection" rather than ",  connection".
func translateHanPunctuation(s string) string {
	if !strings.ContainsAny(s, "，。：；（）【】、！？、“”‘’《》—…") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch r {
		case '，':
			b.WriteString(", ")
			i = skipASCIISpaces(s, i)
		case '。':
			b.WriteString(". ")
			i = skipASCIISpaces(s, i)
		case '：':
			b.WriteString(": ")
			i = skipASCIISpaces(s, i)
		case '；':
			b.WriteString("; ")
			i = skipASCIISpaces(s, i)
		case '（':
			b.WriteString(" (")
		case '）':
			b.WriteString(")")
		case '【':
			b.WriteString(" [")
		case '】':
			b.WriteString("]")
		case '、':
			b.WriteString(", ")
			i = skipASCIISpaces(s, i)
		case '！':
			b.WriteString("! ")
			i = skipASCIISpaces(s, i)
		case '？':
			b.WriteString("? ")
			i = skipASCIISpaces(s, i)
		case '“', '”':
			b.WriteByte('"')
		case '‘', '’':
			b.WriteByte('\'')
		case '《':
			b.WriteByte('<')
		case '》':
			b.WriteByte('>')
		case '—':
			b.WriteByte('-')
		case '…':
			b.WriteString("...")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// translateHanRun greedily translates one maximal Han run using concatPhraseEN.
// Uncovered Han spans collapse into a single short English placeholder.
func translateHanRun(run string, phrases []struct {
	zh string
	en string
}) string {
	var b strings.Builder
	var lastByte byte
	hasLast := false
	inGap := false
	for i := 0; i < len(run); {
		matched := -1
		for pi := range phrases {
			if strings.HasPrefix(run[i:], phrases[pi].zh) {
				matched = pi
				break
			}
		}
		if matched >= 0 {
			if inGap {
				appendLocalizedText(&b, &lastByte, hasLast, "details")
				hasLast = true
				inGap = false
			}
			appendLocalizedText(&b, &lastByte, hasLast, phrases[matched].en)
			hasLast = true
			i += len(phrases[matched].zh)
			continue
		}
		inGap = true
		_, size := utf8.DecodeRuneInString(run[i:])
		if size <= 0 {
			break
		}
		i += size
	}
	if inGap {
		appendLocalizedText(&b, &lastByte, hasLast, "details")
	}
	return b.String()
}

// translateUnmappedHanMessage converts a Han-containing dynamic log message into
// English while keeping every non-Han fragment (paths, numbers, IPs, err.Error())
// verbatim and in original order.
func translateUnmappedHanMessage(s string) string {
	phrases := getConcatPhrases()
	var b strings.Builder
	b.Grow(len(s) + 32)
	var lastByte byte
	hasLast := false
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if unicode.Is(unicode.Han, r) {
			j := i + size
			for j < len(s) {
				r2, size2 := utf8.DecodeRuneInString(s[j:])
				if !unicode.Is(unicode.Han, r2) {
					break
				}
				j += size2
			}
			translated := translateHanRun(s[i:j], phrases)
			appendLocalizedText(&b, &lastByte, hasLast, translated)
			hasLast = true
			i = j
			continue
		}
		j := i + size
		for j < len(s) {
			r2, size2 := utf8.DecodeRuneInString(s[j:])
			if unicode.Is(unicode.Han, r2) {
				break
			}
			j += size2
		}
		segment := translateHanPunctuation(s[i:j])
		appendLocalizedText(&b, &lastByte, hasLast, segment)
		hasLast = true
		i = j
	}
	return strings.TrimRight(b.String(), " ")
}
