package i18n

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode"
)

func containsHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

type sysConfigTestItem struct {
	Item   string
	Remark string
	HasHan bool
}

var sysConfigTestItems = []sysConfigTestItem{
	{Item: "record_max_req_body_length", Remark: "记录请求最大报文", HasHan: true},
	{Item: "record_max_res_body_length", Remark: "如果可以记录，满足最大响应报文大小才记录", HasHan: true},
	{Item: "record_resp", Remark: "是否记录响应报文", HasHan: true},
	{Item: "delete_history_log_day", Remark: "删除多少天前的日志数据(单位:天)", HasHan: true},
	{Item: "log_db_size", Remark: "日志归档最大记录数量", HasHan: true},
	{Item: "db_file_size", Remark: "日志归档最大文件大小(MB)", HasHan: true},
	{Item: "auto_load_ssl_file", Remark: "是否每天凌晨3点自动加载ssl证书", HasHan: true},
	{Item: "dns_server", Remark: "DNS服务器", HasHan: true},
	{Item: "dns_timeout", Remark: "DNS 查询超时时间 单位毫秒", HasHan: true},
	{Item: "record_log_type", Remark: "日志记录类型", HasHan: true},
	{Item: "access_log_mode", Remark: "访问日志窄行档位：db=全部请求入库(默认,保留期见下项)；sample=安全事件+采样入库；off=只留安全事件(高流量推荐，但会失去CC阈值推荐/AI训练负样本/异常IP的正常行为回溯)。db/sample 档均按站点每天采样 500 条正常请求报文供 AI 训练", HasHan: true},
	{Item: "access_log_retention_days", Remark: "访问日志窄行保留天数（默认30）。安全事件仍按「日志保留天数」走；本项直接决定CC阈值推荐能回看多少天", HasHan: true},
	{Item: "analysis_scan_path_threshold", Remark: "来源分析：一天摸过多少个不同路径模板判为「疑似扫目录」（默认20）。只影响界面提示与筛选，不改拦截行为", HasHan: true},
	{Item: "analysis_ua_threshold", Remark: "来源分析：一天用过多少种UA指纹判为「疑似换UA试探」（默认5）。只影响界面提示与筛选，不改拦截行为", HasHan: true},
	{Item: "gwaf_proxy_header", Remark: "获取访客IP头信息（按照顺序）比如:X-Forwarded-For,X-Real-IP ,留空则提取的是直接访客IP", HasHan: true},
	{Item: "gwaf_manage_proxy_header", Remark: "管理端获取客户端IP头信息（按优先级逗号分隔，如 X-Forwarded-For,X-Real-IP,CF-Connecting-IP），留空则直接取网络IP。安全起见需配合 conf/config.yml 的 security.manage_trusted_proxies：仅当直连来源属可信代理时才采信此头（容器/内网部署可直接填 private）", HasHan: true},
	{Item: "kafka_enable", Remark: "kafka 是否激活", HasHan: true},
	{Item: "kafka_url", Remark: "kafka url地址", HasHan: true},
	{Item: "kafka_topic", Remark: "kafka topic", HasHan: false},
	{Item: "redirect_https_code", Remark: "80重定向https时候跳转代码", HasHan: true},
	{Item: "enable_https_redirect", Remark: "是否启用HTTPS重定向服务器（0关闭 1开启）", HasHan: true},
	{Item: "proxy_loop_max_hop", Remark: "反向代理最大跳数，请求经过SamWaf转发累计超过此值判定为环路并拦截（防后端回指WAF造成死循环），默认10，设为0关闭检测", HasHan: true},
	{Item: "login_max_error_time", Remark: "登录周期里错误最大次数 请大于0 ", HasHan: true},
	{Item: "login_limit_mintutes", Remark: "登录错误记录周期 单位分钟数，默认1分钟", HasHan: true},
	{Item: "enable_owasp", Remark: "启动OWASP数据检测（1启动 0关闭）", HasHan: true},
	{Item: "ipprobe_enable", Remark: "真实IP来源探针（1开启 0关闭，默认关闭）。开启后记录各站点最近到达的请求头(脱敏,仅内存,每站每秒最多1条)，供站点「真实IP来源」处排查CDN送来的是哪个头；排查完建议关闭", HasHan: true},
	{Item: "ai_enable", Remark: "启动AI智能检测总开关（1启动 0关闭，需先在AI模型管理上传模型包并在站点开启）", HasHan: true},
	{Item: "ai_mode", Remark: "AI检测工作模式：observe(仅记录/观察) block(达拦截阈值则拦截)", HasHan: true},
	{Item: "body_detect_mode", Remark: "请求体深度检测模式(formValue/JSON 逐值 XSS/SQLi/RCE)：observe 观察(命中只记录不拦,默认) block 拦截(命中即拦) off 关闭。默认 observe 避免误伤正常 JSON/表单流量，观察日志确认无误后再切 block；查询串检测不受影响始终拦截", HasHan: true},
	{Item: "body_detect_field_exclude", Remark: "请求体深检字段排除清单(逗号分隔字段名,不区分大小写)。这些字段名下的表单值/JSON值(匹配直接父键名)跳过 XSS/SQLi/RCE 深检，用于放行已知携带富文本/HTML/代码的合法字段(如 content,html,markdown)，压 block 模式误报。看观察日志里是哪些字段误报再填", HasHan: true},
	{Item: "sqli_fp_exclude", Remark: "SQL注入指纹豁免清单(逗号分隔,严格区分大小写,默认空)。若个别正常业务参数固定命中某条 libinjection 内置指纹(如 s)o1,son;n)，可在此填入指纹码精准豁免，无需关闭整站SQL注入防护", HasHan: true},
	{Item: "special_rule_global_policy", Remark: "内置专项防护全局默认策略(JSON map[ruleID]action)，建议在【网站防护-内置专项防护】页面可视化管理", HasHan: true},
	{Item: "special_rule_upgrade_policy", Remark: "内置专项防护新版本新增规则接管策略：recommended(按官方推荐) observe(新增统一先观察) off(新增默认关闭)", HasHan: true},
	{Item: "rule_chain_mode", Remark: "自定义规则在检测链中的位置（0默认：排在CC之后；1规则优先：排在黑名单之后、Bot/SQLI/XSS等之前，此时规则的放行动作才能跳过这些检测）", HasHan: true},
	{Item: "access_enable", Remark: "统一访问认证总开关：开启后所有被WAF代理的站点默认都需先登录才能访问（可在站点里单独强制开/关，也可配置免认证路径与IP组）。请先在【统一访问认证-访问账号】里建好账号再开启", HasHan: true},
	{Item: "access_audit_retain_days", Remark: "统一访问认证审计日志保留天数，默认90天", HasHan: true},
	{Item: "enable_http_80", Remark: "启动80端口服务（为自动申请证书使用 HTTP文件验证类型需要，DNS验证不需要）", HasHan: true},
	{Item: "sslorder_expire_day", Remark: "自动续期检测小于多少天开始发起自动申请 默认30天", HasHan: true},
	{Item: "ssl_ip_cert_ip", Remark: "获取IP证书时的IP地址（为IP证书申请使用，留空则不使用）", HasHan: true},
	{Item: "ssl_ip_expire_day", Remark: "IP证书自动续期检测小于多少天开始发起自动申请 默认3天", HasHan: true},
	{Item: "ssl_expire_auto_sync_host", Remark: "SSL证书过期检测前是否自动同步已配置的SSL主机到检测列表（1同步 0不同步，默认1；关闭后过期检测只检测列表里已有的域名，手动点【同步主机】仍可用）", HasHan: true},
	{Item: "sslhttp_check", Remark: "证书文件验证：本地挑战文件始终优先使用；本项仅控制【本地无挑战文件】且后端对 .well-known 返回非404/301/302 时是否写告警日志（1告警 0不告警），不影响能否签发", HasHan: true},
	{Item: "ssl_min_version", Remark: "SSL最低版本(支持TLS 1.0,TLS 1.1,TLS 1.2,TLS 1.3)，修改后重启一下", HasHan: true},
	{Item: "ssl_max_version", Remark: "SSL最大版本(支持TLS 1.0,TLS 1.1,TLS 1.2,TLS 1.3)，修改后重启一下", HasHan: true},
	{Item: "connect_time_out", Remark: "连接超时（默认30s）", HasHan: true},
	{Item: "keepalive_time_out", Remark: "保持活动超时（默认30s）", HasHan: true},
	{Item: "http3", Remark: "是否启用HTTP/3(QUIC)。生效前提：①站点必须开启SSL（HTTP/3 只跑在 TLS 上，非HTTPS端口不会监听UDP）；②必须在防火墙/安全组放行对应的【UDP】端口（如 443/udp）。开启后立即生效、无需重启；浏览器通过响应头 Alt-Svc 升级到 h3", HasHan: true},
	{Item: "http3_bbr", Remark: "HTTP/3 拥塞控制算法：0=NewReno(默认) 1=BBR。仅在已启用 HTTP/3 时有意义，修改后会自动重建 QUIC 监听", HasHan: true},
	{Item: "record_all_src_byte_info", Remark: "启动记录原始请求BODY报文（1启动 0关闭）", HasHan: true},
	{Item: "record_log_desensitize", Remark: "请求记录是否进行脱敏处理（1开启脱敏 0关闭脱敏）", HasHan: true},
	{Item: "token_expire_time", Remark: "管理平台令牌有效期（空闲多久未操作即失效，单位分钟；每次访问会自动续期。默认30分钟；填 0 或负数表示不限制有效期，实际按 1 年封顶。过短会导致频繁重新登录）", HasHan: true},
	{Item: "pwd_min_length", Remark: "密码最小长度（默认8）", HasHan: true},
	{Item: "pwd_require_upper", Remark: "是否要求包含大写字母", HasHan: true},
	{Item: "pwd_require_lower", Remark: "是否要求包含小写字母", HasHan: true},
	{Item: "pwd_require_digit", Remark: "是否要求包含数字", HasHan: true},
	{Item: "pwd_require_special", Remark: "是否要求包含特殊字符", HasHan: true},
	{Item: "pwd_expire_days", Remark: "密码有效期天数（0=不限，到期登录时提示强制更换）", HasHan: true},
	{Item: "pwd_history_count", Remark: "历史密码防重用个数（0=不启用）", HasHan: true},
	{Item: "pwd_force_change_default", Remark: "默认密码/被重置后是否强制改密", HasHan: true},
	{Item: "spider_deny", Remark: "爬虫禁止访问开关 默认 0 只检测不阻止访问 1 检测并阻止访问）", HasHan: true},
	{Item: "enable_debug", Remark: "调试开关 默认关闭", HasHan: true},
	{Item: "debug_pwd", Remark: "调试密码 如果未空则不需要密码", HasHan: true},
	{Item: "gpt_url", Remark: "GPT远程地址 默认：DeepSeek ，符合ChatGpt或者使用one-api封装好的接口都可以", HasHan: true},
	{Item: "gpt_token", Remark: "GPT远程授权密钥", HasHan: true},
	{Item: "gpt_model", Remark: "GPT模型名称", HasHan: true},
	{Item: "hide_server_header", Remark: "是否隐藏Server响应头(1隐藏 0不隐藏)", HasHan: true},
	{Item: "xss_protection_header", Remark: "默认 X-XSS-Protection 响应头策略（1; mode=block 兼容旧版默认，0 关闭浏览器XSS过滤，off 不注入并透传源站；可在站点自定义响应头中覆盖或删除）", HasHan: true},
	{Item: "force_bind_2fa", Remark: "是否强制绑定双因素认证(1强制 0不强制)", HasHan: true},
	{Item: "fake_spider_captcha", Remark: "伪爬虫进行图形挑战开关 0 放过 1 显示图形验证码", HasHan: true},
	{Item: "threat_exclude_verified_bots", Remark: "威胁情报自动排除主流搜索引擎官方IP段开关（1开启 0关闭，默认开启，避免公共黑名单误杀必应/谷歌/百度等正规爬虫）", HasHan: true},
	{Item: "enable_proxy_protocol", Remark: "是否启用Proxy Protocol（1启用 0禁用）", HasHan: true},
	{Item: "enable_system_stats_push", Remark: "是否启用系统统计数据推送（1启用 0禁用）", HasHan: true},
	{Item: "live_incident_dock_enable", Remark: "是否在管理端右侧边缘常驻显示「实时动态」悬浮入口（1显示 0关闭，默认显示；关闭后仍可通过仪表盘左侧菜单访问历史归档与策略）", HasHan: true},
	{Item: "notify_default_lang", Remark: "通知默认语言（留空则按通知渠道语言，渠道未设时为中文）", HasHan: true},
	{Item: "allow_container_selfupdate", Remark: "容器(Docker等)环境是否允许应用内升级（0拦截 1允许，默认拦截）。容器里的程序文件在镜像可写层，应用内升级只在本次容器生命周期有效，容器重建后会回退成镜像自带的旧版本，而数据库已被新版本迁移且无法回退，会造成\\\"旧程序+新库\\\"的不一致。容器环境请改用更新镜像的方式升级；确实把程序文件挂到卷里的用户可置1自行放行", HasHan: true},
	{Item: "enable_device_fingerprint", Remark: "是否启用设备指纹认证（1启用 0禁用，默认禁用）。指纹由浏览器 UA、Accept-Language、Accept-Encoding 计算；若管理端处于反向代理/CDN 之后，这些请求头可能被改写，开启后会被判为设备不匹配而频繁掉线，请确认链路稳定后再启用", HasHan: true},
	{Item: "enable_strict_ip_binding", Remark: "是否启用严格IP绑定（1启用 0禁用；启用后令牌绑定登录时的真实IP，IP变化需重新登录；反向代理后请先配置可信代理网段，否则按代理IP判定）", HasHan: true},
	{Item: "batch_insert", Remark: "数据库批量插入数量", HasHan: true},
	{Item: "log_persist_enable", Remark: "是否开启日志持久化（1开启 0关闭）", HasHan: true},
	{Item: "log_fold_per_minute", Remark: "同类安全事件折叠：同一「站点+IP+规则」每分钟最多落库的完整明细条数，超出的不落库但计数与出口照常（0=不折叠，-1=自动保护，正整数=固定上限）", HasHan: true},
	{Item: "ip_tag_db", Remark: "IP Tag 存放位置 0 是主库  1是读取 stat库", HasHan: true},
	{Item: "attack_tag_exclude", Remark: "风险日志不算风险的标签(逗号分隔,如ACME证书校验)，这些标签不出现在规则筛选里也不计入阻止数量；正常 始终排除", HasHan: true},
	{Item: "exclude_ip_log", Remark: "全局排除记录日志的IP（所有站点生效）：单IP/CIDR/通配符/区间，或 group:组短码 引用IP组；逗号或换行分隔，# 开头为注释。只静音正常请求，安全事件照常记录；站点级清单在网站编辑里", HasHan: true},
	{Item: "ip_failure_status_codes", Remark: "失败状态码配置，支持多个用|分隔，也支持正则表达式，例如：401|403|404|444|429|503 或 ^4[0-9]{2}$", HasHan: true},
	{Item: "ip_failure_ban_enabled", Remark: "是否启用IP失败封禁（1启用 0禁用）", HasHan: true},
	{Item: "ip_failure_ban_lock_time", Remark: "IP失败封禁锁定时间（单位：分钟，默认10分钟）", HasHan: true},
	{Item: "rule_ban_mode", Remark: "规则封禁执行动作（0返回拦截页 1直接断开连接）", HasHan: true},
	{Item: "host_guard_enabled", Remark: "主机远程登录爆破防护总开关（保护SamWaf所在机器自身的SSH/RDP。启用前请先确认白名单已包含你的管理IP，否则可能把自己锁在门外）", HasHan: true},
	{Item: "host_guard_mode", Remark: "工作模式：observe=只记录不封禁（建议先跑一周确认无误封），block=达到阈值即调用系统防火墙封禁", HasHan: true},
	{Item: "host_guard_find_time", Remark: "失败统计窗口（单位：分钟，默认10分钟）", HasHan: true},
	{Item: "host_guard_max_retry", Remark: "统计窗口内失败次数达到该值即触发处置（默认8次）", HasHan: true},
	{Item: "host_guard_offender_reset_day", Remark: "累犯记忆期（单位：天，默认7天）：超过这么久没再犯，下次封禁从第1级重新开始", HasHan: true},
	{Item: "host_guard_count_soft_fail", Remark: "软失败是否计入阈值（preauth断连/用户名枚举/PAM失败行）。前者由端口扫描与健康探针大量产生，后两者会与密码失败行成对出现导致阈值腰斩，默认不计入", HasHan: true},
	{Item: "host_guard_whitelist", Remark: "永不封禁的IP/网段白名单，逗号分隔，支持单IP/CIDR/通配符/区间（如 1.2.3.4,10.0.0.0/8,192.168.1.*）", HasHan: true},
	{Item: "host_guard_auto_lan", Remark: "是否自动豁免本机所有网卡IP、环回地址与常见内网段（10/8、172.16/12、192.168/16、fc00::/7、100.64/10、169.254/16）", HasHan: true},
	{Item: "host_guard_log_paths", Remark: "自定义系统认证日志路径（逗号分隔），留空则自动探测 /var/log/secure、/var/log/auth.log，都没有则用 journalctl。容器部署请把宿主机日志只读挂载进来并在此指定路径", HasHan: true},
	{Item: "host_guard_ssh_ports", Remark: "SSH实际监听端口（逗号分隔），留空自动发现。注意：爆破检测本身不依赖端口，改过默认端口也能正常工作，此项仅用于端口级封禁与连接看板高亮", HasHan: true},
	{Item: "host_guard_rdp_ports", Remark: "RDP实际监听端口（逗号分隔），留空自动发现", HasHan: true},
	{Item: "host_guard_port_scope", Remark: "封禁范围：all=封全端口（更安全），detected=只封SSH/RDP端口（误封时杀伤面更小）", HasHan: true},
	{Item: "host_guard_exec_mode", Remark: "封禁执行方式：auto=平台自适应（推荐），ipset=强制走集合，rule=强制逐条防火墙规则（调试用）", HasHan: true},
	{Item: "host_guard_debounce_sec", Remark: "Windows封禁同步去抖窗口（单位：秒，默认5）。Windows无ipset只能全量重建规则，去抖可避免频繁封禁时反复重建；该值也是封禁生效的最大延迟；Linux/macOS走增量不受此影响", HasHan: true},
	{Item: "host_guard_max_ban_entries", Remark: "封禁集合容量上限（默认10000）。超限时优先淘汰剩余时间最短的临时封禁，永久封禁不淘汰", HasHan: true},
	{Item: "host_guard_ban_rate_limit", Remark: "每分钟最多新增封禁数（默认200），防止分布式爆破把封禁集合瞬间打满", HasHan: true},
	{Item: "host_guard_subnet_aggregate", Remark: "网段聚合封禁：同一/24网段内被封IP数达到阈值时，升级为封禁整个网段。对僵尸网络有效但误伤面大（可能封掉整个机房/运营商段），默认关闭", HasHan: true},
	{Item: "host_guard_subnet_threshold", Remark: "网段聚合触发阈值（同一/24内被封IP数，默认10）", HasHan: true},
	{Item: "host_guard_notify", Remark: "触发封禁时是否发送通知（复用「IP封禁」消息类型，可在通知订阅里配置渠道与频控）", HasHan: true},
	{Item: "host_conn_enabled", Remark: "远程连接看板开关（展示当前连接到本机的所有TCP连接）", HasHan: true},
	{Item: "host_conn_cache_sec", Remark: "连接快照缓存秒数（默认3秒）。Linux下采集需要遍历/proc建立inode到进程的映射，连接数上万时开销明显，建议不低于3秒", HasHan: true},
	{Item: "check_beta_version", Remark: "是否检测beta版本更新（1启用 0禁用）", HasHan: true},
	{Item: "zerossl_access_key", Remark: "zerossl访问key", HasHan: true},
	{Item: "zerossl_eab_kid", Remark: "zerossl eab_kid", HasHan: false},
	{Item: "zerossl_eab_hmac_key", Remark: "zerossl eab_hmac_key", HasHan: false},
	{Item: "ip_v4_source", Remark: "IPv4数据库来源", HasHan: true},
	{Item: "ip_v6_source", Remark: "IPv6数据库来源", HasHan: true},
	{Item: "ip_v4_format", Remark: "IPv4 xdb字段格式", HasHan: true},
	{Item: "ip_v6_format", Remark: "IPv6 xdb字段格式(仅ip2region时有效)", HasHan: true},
	{Item: "log_file_write_enable", Remark: "日志文件写入开关（0关闭 1开启）", HasHan: true},
	{Item: "log_file_write_path", Remark: "日志文件输出路径", HasHan: true},
	{Item: "log_file_write_format", Remark: "日志格式（nginx/apache/custom）", HasHan: true},
	{Item: "log_file_write_custom_tpl", Remark: "自定义日志格式模板", HasHan: true},
	{Item: "log_file_write_max_size", Remark: "单个日志文件最大大小（MB）", HasHan: true},
	{Item: "log_file_write_max_backups", Remark: "保留的历史文件数量", HasHan: true},
	{Item: "log_file_write_max_days", Remark: "保留天数", HasHan: true},
	{Item: "log_file_write_compress", Remark: "是否压缩历史文件（0关闭 1开启）", HasHan: true},
	{Item: "open_platform_enabled", Remark: "开放平台开关（1启用 0禁用）", HasHan: true},
	{Item: "task_log_retain_days", Remark: "任务日志保留天数（默认30天）", HasHan: true},
}

var expectedSystemConfigKeys = []string{
	"access_audit_retain_days", "access_enable", "access_log_mode", "access_log_retention_days",
	"ai_enable", "ai_mode", "allow_container_selfupdate", "analysis_scan_path_threshold",
	"analysis_ua_threshold", "attack_tag_exclude", "auto_load_ssl_file", "batch_insert",
	"body_detect_field_exclude", "body_detect_mode", "check_beta_version", "connect_time_out",
	"db_file_size", "debug_pwd", "delete_history_log_day", "dns_server",
	"dns_timeout", "enable_debug", "enable_device_fingerprint", "enable_http_80",
	"enable_https_redirect", "enable_owasp", "enable_proxy_protocol", "enable_strict_ip_binding",
	"enable_system_stats_push", "exclude_ip_log", "fake_spider_captcha", "force_bind_2fa",
	"gpt_model", "gpt_token", "gpt_url", "gwaf_manage_proxy_header",
	"gwaf_proxy_header", "hide_server_header", "host_conn_cache_sec", "host_conn_enabled",
	"host_guard_auto_lan", "host_guard_ban_rate_limit", "host_guard_count_soft_fail", "host_guard_debounce_sec",
	"host_guard_enabled", "host_guard_exec_mode", "host_guard_find_time", "host_guard_log_paths",
	"host_guard_max_ban_entries", "host_guard_max_retry", "host_guard_mode", "host_guard_notify",
	"host_guard_offender_reset_day", "host_guard_port_scope", "host_guard_rdp_ports", "host_guard_ssh_ports",
	"host_guard_subnet_aggregate", "host_guard_subnet_threshold", "host_guard_whitelist", "http3",
	"http3_bbr", "ip_failure_ban_enabled", "ip_failure_ban_lock_time", "ip_failure_status_codes",
	"ip_tag_db", "ip_v4_format", "ip_v4_source", "ip_v6_format",
	"ip_v6_source", "ipprobe_enable", "kafka_enable", "kafka_topic",
	"kafka_url", "keepalive_time_out", "live_incident_dock_enable", "log_db_size",
	"notify_default_lang",
	"log_file_write_compress", "log_file_write_custom_tpl", "log_file_write_enable", "log_file_write_format",
	"log_file_write_max_backups", "log_file_write_max_days", "log_file_write_max_size", "log_file_write_path",
	"log_fold_per_minute", "log_persist_enable", "login_limit_mintutes", "login_max_error_time",
	"open_platform_enabled", "proxy_loop_max_hop", "pwd_expire_days", "pwd_force_change_default",
	"pwd_history_count", "pwd_min_length", "pwd_require_digit", "pwd_require_lower",
	"pwd_require_special", "pwd_require_upper", "record_all_src_byte_info", "record_log_desensitize",
	"record_log_type", "record_max_req_body_length", "record_max_res_body_length", "record_resp",
	"redirect_https_code", "rule_ban_mode", "rule_chain_mode", "special_rule_global_policy",
	"special_rule_upgrade_policy", "spider_deny", "sqli_fp_exclude", "ssl_expire_auto_sync_host",
	"ssl_ip_cert_ip", "ssl_ip_expire_day", "ssl_max_version", "ssl_min_version",
	"sslhttp_check", "sslorder_expire_day", "task_log_retain_days", "threat_exclude_verified_bots",
	"token_expire_time", "xss_protection_header", "zerossl_access_key", "zerossl_eab_hmac_key",
	"zerossl_eab_kid",
}

func TestSystemConfigRemarkCoverage(t *testing.T) {
	if len(expectedSystemConfigKeys) != 126 {
		t.Fatalf("expected key fixture = %d, want 126", len(expectedSystemConfigKeys))
	}
	if len(systemConfigRemarkEntries) != len(expectedSystemConfigKeys) {
		t.Fatalf("systemConfigRemarkEntries = %d, want %d", len(systemConfigRemarkEntries), len(expectedSystemConfigKeys))
	}
	seen := map[string]sysLabelEntry{}
	for _, e := range systemConfigRemarkEntries {
		if e.Key == "" || e.Zh == "" || e.En == "" || e.Ru == "" {
			t.Errorf("incomplete systemConfigRemarkEntry: %+v", e)
		}
		if containsHan(e.En) || containsHan(e.Ru) {
			t.Errorf("systemConfigRemarkEntry %s: Han in En/Ru: %+v", e.Key, e)
		}
		if _, dup := seen[e.Key]; dup {
			t.Errorf("duplicate systemConfigRemarkEntry key %q", e.Key)
		}
		seen[e.Key] = e
	}
	if len(systemConfigRemarks) != len(expectedSystemConfigKeys) {
		t.Errorf("systemConfigRemarks = %d, want %d", len(systemConfigRemarks), len(expectedSystemConfigKeys))
	}
	for _, key := range expectedSystemConfigKeys {
		e, ok := seen[key]
		if !ok {
			t.Errorf("systemConfigRemarkEntries missing key %q", key)
			continue
		}
		tr, ok := systemConfigRemarks[key]
		if !ok {
			t.Errorf("systemConfigRemarks missing key %q", key)
			continue
		}
		if tr.En == "" || tr.Ru == "" || containsHan(tr.En) || containsHan(tr.Ru) {
			t.Errorf("systemConfigRemarks[%q] invalid: %+v", key, tr)
		}
		if tr.En != e.En || tr.Ru != e.Ru {
			t.Errorf("systemConfigRemarks[%q] differs from entry: %+v vs %+v", key, tr, e)
		}
	}
	for _, it := range sysConfigTestItems {
		if _, ok := seen[it.Item]; !ok {
			t.Errorf("fixture item %q not in systemConfigRemarkEntries", it.Item)
		}
	}
}

func TestSystemConfigRemarkAllItems(t *testing.T) {
	if len(sysConfigTestItems) != 126 {
		t.Fatalf("expected 126 sysconfig items in fixture, got %d", len(sysConfigTestItems))
	}
	if len(systemConfigRemarks) != 126 {
		t.Fatalf("expected 126 translated sysconfig remarks, got %d", len(systemConfigRemarks))
	}
	for _, it := range sysConfigTestItems {
		if got := SystemConfigRemark(langZH, it.Item, it.Remark); got != it.Remark {
			t.Errorf("zh item %s: got %q, want raw %q", it.Item, got, it.Remark)
		}
		_, inCatalog := systemConfigRemarks[it.Item]
		for _, lang := range []string{langEN, langRU} {
			got := SystemConfigRemark(lang, it.Item, it.Remark)
			if !inCatalog && !it.HasHan {
				if got != it.Remark {
					t.Errorf("%s item %s: non-Han raw changed: got %q, want %q", lang, it.Item, got, it.Remark)
				}
				continue
			}
			if got == "" || got == it.Remark {
				t.Errorf("%s item %s: not translated: %q", lang, it.Item, got)
			}
			if containsHan(got) {
				t.Errorf("%s item %s: translation contains Han: %q", lang, it.Item, got)
			}
		}
	}
	// Неизвестный item, но известный raw -> fallback по raw.
	raw := ""
	for _, it := range sysConfigTestItems {
		if it.Item == "record_max_req_body_length" {
			raw = it.Remark
		}
	}
	if raw == "" {
		t.Fatal("fixture item record_max_req_body_length not found")
	}
	if got := SystemConfigRemark(langEN, "unknown_item", raw); got == raw || containsHan(got) {
		t.Errorf("raw fallback en: got %q", got)
	}
	if got := SystemConfigRemark(langRU, "unknown_item", raw); got == raw || containsHan(got) {
		t.Errorf("raw fallback ru: got %q", got)
	}
	if got := SystemConfigRemark(langEN, "unknown_item", "unknown raw"); got != "unknown raw" {
		t.Errorf("unknown should return raw, got %q", got)
	}
}

type labelDictCase struct {
	name string
	dict map[string]msgTranslation
}

func TestSysLabelDictionariesNoHan(t *testing.T) {
	dicts := []labelDictCase{
		{"systemConfigRemarks", systemConfigRemarks},
		{"systemConfigRemarkByRaw", systemConfigRemarkByRaw},
		{"backupGroupTitles", backupGroupTitles},
		{"backupGroupTitleByRaw", backupGroupTitleByRaw},
		{"backupModuleNames", backupModuleNames},
		{"backupModuleNameByRaw", backupModuleNameByRaw},
		{"backupExcludedFields", backupExcludedFields},
		{"ipDatabaseDescs", ipDatabaseDescs},
		{"ipDatabaseDescByRaw", ipDatabaseDescByRaw},
		{"ipDatabaseHints", ipDatabaseHints},
		{"ipDatabaseHintByRaw", ipDatabaseHintByRaw},
		{"runtimeMetricNames", runtimeMetricNames},
		{"taskNames", taskNames},
		{"sslStatusLabels", sslStatusLabels},
	}
	for _, dc := range dicts {
		if len(dc.dict) == 0 {
			t.Errorf("%s: empty dictionary", dc.name)
		}
		for k, tr := range dc.dict {
			if tr.En == "" || tr.Ru == "" {
				t.Errorf("%s[%q]: empty En/Ru: %+v", dc.name, k, tr)
			}
			if containsHan(tr.En) || containsHan(tr.Ru) {
				t.Errorf("%s[%q]: Han in translation: %+v", dc.name, k, tr)
			}
			if k != "" && (tr.En == k || tr.Ru == k) {
				t.Errorf("%s[%q]: translation equals key: %+v", dc.name, k, tr)
			}
		}
	}
}

func TestBackupGroupTitle(t *testing.T) {
	cases := []struct {
		id string
		zh string
	}{
		{"A", "A. 网站与流量入口"},
		{"B", "B. 核心防护策略（规则 / CC / 名单）"},
		{"C", "C. 系统参数与运营策略"},
		{"D", "D. 威胁情报与 CDN 回源"},
		{"E", "E. 隧道防护与远程防爆破"},
		{"F", "F. 通知与告警（含渠道密钥）"},
		{"G", "G. 证书、云商密钥与访问认证（敏感）"},
	}
	if len(backupGroupTitles) != len(cases) {
		t.Fatalf("groups: got %d, want %d", len(backupGroupTitles), len(cases))
	}
	for _, tc := range cases {
		if got := BackupGroupTitle(langZH, tc.id, tc.zh); got != tc.zh {
			t.Errorf("zh %s: got %q, want %q", tc.id, got, tc.zh)
		}
		for _, lang := range []string{langEN, langRU} {
			got := BackupGroupTitle(lang, tc.id, tc.zh)
			if got == tc.zh || got == "" || containsHan(got) {
				t.Errorf("%s group %s: got %q", lang, tc.id, got)
			}
			if got2 := BackupGroupTitle(lang, "", tc.zh); got2 != got {
				t.Errorf("%s group %s raw fallback: got %q, want %q", lang, tc.id, got2, got)
			}
		}
	}
	if got := BackupGroupTitle(langEN, "Z", "Z. unknown"); got != "Z. unknown" {
		t.Errorf("unknown group: got %q", got)
	}
}

func TestBackupModuleName(t *testing.T) {
	wantKeys := []string{
		"host_groups", "hosts", "load_balances", "host_path_rules", "cache_rules",
		"tamper_rules", "blocking_pages", "ip_groups", "rules", "anti_cc",
		"ip_allow_lists", "ip_block_lists", "url_allow_lists", "url_block_lists",
		"ldp_urls", "sensitives", "firewall_ip_blocks", "system_configs",
		"data_retention", "tasks", "security_report_settings", "batch_tasks",
		"threat_ip", "cdn_providers", "tunnels", "host_guard_ladders",
		"notify_channels", "notify_subscriptions", "ssl_configs", "ssl_orders",
		"private_infos", "http_auth_bases", "access_auth",
	}
	if len(backupModuleNames) != len(wantKeys) {
		t.Fatalf("modules: got %d, want %d", len(backupModuleNames), len(wantKeys))
	}
	for _, key := range wantKeys {
		if _, ok := backupModuleNames[key]; !ok {
			t.Errorf("missing module key %q", key)
		}
	}
	for _, e := range backupModuleEntries {
		if e.Key == "" || e.Zh == "" || e.En == "" || e.Ru == "" {
			t.Errorf("incomplete module entry: %+v", e)
			continue
		}
		if containsHan(e.En) || containsHan(e.Ru) {
			t.Errorf("module %s Han in translation: %+v", e.Key, e)
		}
		if got := BackupModuleName(langZH, e.Key, e.Zh); got != e.Zh {
			t.Errorf("zh module %s: got %q, want %q", e.Key, got, e.Zh)
		}
		for _, lang := range []string{langEN, langRU} {
			got := BackupModuleName(lang, e.Key, e.Zh)
			if got == e.Zh || got == "" || containsHan(got) {
				t.Errorf("%s module %s: got %q", lang, e.Key, got)
			}
			if got2 := BackupModuleName(lang, "unknown_key", e.Zh); got2 != got {
				t.Errorf("%s module %s raw fallback: got %q, want %q", lang, e.Key, got2, got)
			}
		}
	}
	if got := BackupModuleName(langRU, "unknown_key", "Пользовательский модуль"); got != "Пользовательский модуль" {
		t.Errorf("unknown module: got %q", got)
	}
}

func TestBackupExcludedField(t *testing.T) {
	if len(backupExcludedCategories) != 5 {
		t.Fatalf("excluded categories: got %d, want 5", len(backupExcludedCategories))
	}
	for _, cat := range backupExcludedCategories {
		fields := []sysLabelEntry{cat.Title, cat.Summary, cat.Reason}
		for _, f := range fields {
			if f.Zh == "" || f.En == "" || f.Ru == "" {
				t.Errorf("incomplete excluded field: %+v", f)
				continue
			}
			if containsHan(f.En) || containsHan(f.Ru) {
				t.Errorf("excluded field Han in translation: %+v", f)
			}
			if got := BackupExcludedField(langZH, cat.Title.Zh, f.Zh); got != f.Zh {
				t.Errorf("zh excluded field: got %q, want %q", got, f.Zh)
			}
			for _, lang := range []string{langEN, langRU} {
				got := BackupExcludedField(lang, cat.Title.Zh, f.Zh)
				if got == f.Zh || got == "" || containsHan(got) {
					t.Errorf("%s excluded field %q: got %q", lang, f.Zh, got)
				}
			}
		}
	}
	if got := BackupExcludedField(langEN, "unknown", "unknown raw"); got != "unknown raw" {
		t.Errorf("unknown excluded field: got %q", got)
	}
}

func TestRuntimeMetricName(t *testing.T) {
	names := []string{
		"最后处理log时间", "Goroutine数量", "系统类型", "系统架构", "操作系统",
		"内核版本", "运行环境", "编译器版本", "Win7内核", "系统已运行时长",
		"程序已运行时长", "软件版本", "软件版本Code", "当前QPS", "当前队列数",
		"当前日志队列处理QPS", "当前web端口使用列表", "当前隧道端口使用列表",
	}
	if len(runtimeMetricNames) != len(names) {
		t.Fatalf("runtime metrics: got %d, want %d", len(runtimeMetricNames), len(names))
	}
	for _, raw := range names {
		if got := RuntimeMetricName(langZH, raw); got != raw {
			t.Errorf("zh metric: got %q, want %q", got, raw)
		}
		for _, lang := range []string{langEN, langRU} {
			got := RuntimeMetricName(lang, raw)
			if got == raw || got == "" || containsHan(got) {
				t.Errorf("%s metric %q: got %q", lang, raw, got)
			}
		}
	}
	if got := RuntimeMetricName(langRU, "custom metric"); got != "custom metric" {
		t.Errorf("unknown metric: got %q", got)
	}
}

func TestTaskName(t *testing.T) {
	names := []string{
		"每1秒执行qps清空", "每1秒重置QPS数据", "每天10s进行一次统计",
		"每10s推送系统统计数据", "每30s进行健康度检测", "每1分钟进行一次延迟信息提取",
		"每1分钟进行一次配置更新", "每5分钟进行CCWindows旧信息清除",
		"每5分钟进行防火墙IP封禁规则清理", "每天30分钟删除历史下载文件",
		"每1小时进行一次微信提取accesstoken", "每天凌晨3点进行数据归档操作",
		"每天早5点删除历史信息", "每天01:00进行GC回收", "每天凌晨01:20进行数据库监控",
		"每天02:13进行SSL证书申请", "每天03:00进行查询SSL绑定路径自动加载最新证书",
		"每天05:00进行批量任务", "每天06:00进行批量SSL过期检测",
		"每天早8晚8进行通知(需要开启通知)", "每周六晚上23:00进行web文件缓存清除",
		"每天凌晨04:30清理统计数据（按保留策略）", "每5分钟按文件大小检测分库",
		"每1小时检查威胁情报IP订阅是否到期",
		"每10分钟清理统一访问认证的过期会话/令牌/票据与审计日志",
		"每10分钟清理网站密码访问的到期会话与历史记录",
		"每30秒把站点流量计量落库", "每1分钟解封主机防爆破中已到期的IP",
		"每天05:30检测管理端证书（本地证书自动续期）",
	}
	if len(taskNames) != len(names) {
		t.Fatalf("task names: got %d, want %d", len(taskNames), len(names))
	}
	for _, raw := range names {
		if got := TaskName(langZH, raw); got != raw {
			t.Errorf("zh task: got %q, want %q", got, raw)
		}
		for _, lang := range []string{langEN, langRU} {
			got := TaskName(lang, raw)
			if got == raw || got == "" || containsHan(got) {
				t.Errorf("%s task %q: got %q", lang, raw, got)
			}
		}
	}
	if got := TaskName(langEN, "我的自定义任务"); got != "我的自定义任务" {
		t.Errorf("custom task should stay raw, got %q", got)
	}
}

func TestIPDatabaseLabels(t *testing.T) {
	descs := map[string]string{
		"ip2region_v6": "ip2region IPv6 地区库",
		"ip2region_v4": "ip2region IPv4 地区库",
		"geolite2":     "GeoLite2 国家库（IPv4+IPv6）",
		"ipdb":         "IPDB 库（IPv4+IPv6）",
	}
	hints := map[string]string{
		"geolite2": "受 MaxMind 再分发授权限制，需自行到 MaxMind 官网下载后上传",
		"ipdb":     "需自行从 ipip.net 获取后上传",
	}
	if len(ipDatabaseDescs) != len(descs) {
		t.Fatalf("ip desc: got %d, want %d", len(ipDatabaseDescs), len(descs))
	}
	if len(ipDatabaseHints) != len(hints) {
		t.Fatalf("ip hint: got %d, want %d", len(ipDatabaseHints), len(hints))
	}
	for key, zh := range descs {
		if got := IPDatabaseDesc(langZH, key, zh); got != zh {
			t.Errorf("zh ip desc %s: got %q", key, got)
		}
		for _, lang := range []string{langEN, langRU} {
			got := IPDatabaseDesc(lang, key, zh)
			if got == zh || got == "" || containsHan(got) {
				t.Errorf("%s ip desc %s: got %q", lang, key, got)
			}
			if got2 := IPDatabaseDesc(lang, "", zh); got2 != got {
				t.Errorf("%s ip desc raw fallback %s: got %q, want %q", lang, key, got2, got)
			}
		}
	}
	for key, zh := range hints {
		if got := IPDatabaseHint(langZH, key, zh); got != zh {
			t.Errorf("zh ip hint %s: got %q", key, got)
		}
		for _, lang := range []string{langEN, langRU} {
			got := IPDatabaseHint(lang, key, zh)
			if got == zh || got == "" || containsHan(got) {
				t.Errorf("%s ip hint %s: got %q", lang, key, got)
			}
			if got2 := IPDatabaseHint(lang, "", zh); got2 != got {
				t.Errorf("%s ip hint raw fallback %s: got %q, want %q", lang, key, got2, got)
			}
		}
	}
	if got := IPDatabaseHint(langEN, "ip2region_v6", ""); got != "" {
		t.Errorf("empty ip hint should stay empty, got %q", got)
	}
	if got := IPDatabaseDesc(langRU, "unknown", "custom desc"); got != "custom desc" {
		t.Errorf("unknown ip desc: got %q", got)
	}
}

func TestSSLStatus(t *testing.T) {
	statuses := []string{"正常", "异常", "已过期", "未检测", "检测失败", "证书已过期"}
	cases := []struct {
		raw string
		en  string
		ru  string
	}{
		{"还有 5 天到期", "Expires in 5 days", "Истекает через 5 дн."},
		{"还有 1 天到期", "Expires in 1 days", "Истекает через 1 дн."},
		{"已过期 10 天", "Expired 10 days ago", "Истёк 10 дн. назад"},
		{"已过期 0 天", "Expired 0 days ago", "Истёк 0 дн. назад"},
		{"无法连接到主机 example.com:443: dial tcp 1.2.3.4:443: i/o timeout", "Cannot connect to host example.com:443: dial tcp 1.2.3.4:443: i/o timeout", "Не удалось подключиться к хосту example.com:443: dial tcp 1.2.3.4:443: i/o timeout"},
	}
	for _, c := range cases {
		if got := SSLStatus(langZH, c.raw); got != c.raw {
			t.Errorf("zh SSLStatus(%q): got %q, want raw", c.raw, got)
		}
		if got := SSLStatus(langEN, c.raw); got != c.en {
			t.Errorf("en SSLStatus(%q): got %q, want %q", c.raw, got, c.en)
		}
		if got := SSLStatus(langRU, c.raw); got != c.ru {
			t.Errorf("ru SSLStatus(%q): got %q, want %q", c.raw, got, c.ru)
		}
		for _, lang := range []string{langEN, langRU} {
			if got := SSLStatus(lang, c.raw); containsHan(got) {
				t.Errorf("%s SSLStatus(%q) still contains Han: %q", lang, c.raw, got)
			}
		}
	}
	for _, raw := range statuses {
		if got := SSLStatus(langZH, raw); got != raw {
			t.Errorf("zh status %q: got %q", raw, got)
		}
		for _, lang := range []string{langEN, langRU} {
			got := SSLStatus(lang, raw)
			if got == raw || got == "" || containsHan(got) {
				t.Errorf("%s status %q: got %q", lang, raw, got)
			}
		}
	}
	for _, raw := range []string{"OK", "unknown status", ""} {
		for _, lang := range []string{langZH, langEN, langRU} {
			if got := SSLStatus(lang, raw); got != raw {
				t.Errorf("%s SSLStatus(%q): got %q, want passthrough", lang, raw, got)
			}
		}
	}
	if got := SSLStatus(langEN, "未知状态"); got != "未知状态" {
		t.Errorf("unknown Han status should pass through, got %q", got)
	}
}

func TestSSLDaysLeft(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := SSLDaysLeft(now, time.Time{}); got != nil {
		t.Fatalf("zero validTo: got %v, want nil", got)
	}
	cases := []struct {
		name    string
		validTo time.Time
		want    int
	}{
		{"plus 5 days", now.Add(5 * 24 * time.Hour), 5},
		{"plus 5d13h floor", now.Add(5*24*time.Hour + 13*time.Hour), 5},
		{"plus 11h", now.Add(11 * time.Hour), 0},
		{"plus 2h", now.Add(2 * time.Hour), 0},
		{"now", now, 0},
		{"minus 1h", now.Add(-time.Hour), -1},
		{"minus 10 days", now.Add(-10 * 24 * time.Hour), -10},
	}
	for _, c := range cases {
		got := SSLDaysLeft(now, c.validTo)
		if got == nil {
			t.Errorf("%s: got nil", c.name)
			continue
		}
		if *got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, *got, c.want)
		}
	}

	type sslDaysPayload struct {
		DaysLeft *int `json:"days_left,omitempty"`
	}
	zero := 0
	b, err := json.Marshal(sslDaysPayload{DaysLeft: &zero})
	if err != nil {
		t.Fatalf("marshal zero days: %v", err)
	}
	if !strings.Contains(string(b), `"days_left":0`) {
		t.Errorf("zero days JSON = %s, want days_left:0 present", b)
	}
	b, err = json.Marshal(sslDaysPayload{DaysLeft: SSLDaysLeft(now, time.Time{})})
	if err != nil {
		t.Fatalf("marshal nil days: %v", err)
	}
	if strings.Contains(string(b), "days_left") {
		t.Errorf("nil days JSON = %s, want days_left omitted", b)
	}
}

func TestRuntimeMetricValue(t *testing.T) {
	uptimeNames := []string{"系统已运行时长", "程序已运行时长"}
	for _, name := range uptimeNames {
		raw := "12 天 3 时 4 分 5 秒"
		if got := RuntimeMetricValue(langZH, name, raw); got != raw {
			t.Errorf("zh %s: got %q, want raw", name, got)
		}
		for _, lang := range []string{langEN, langRU} {
			got := RuntimeMetricValue(lang, name, raw)
			if hasHan(got) {
				t.Errorf("%s %s: Han in %q", lang, name, got)
			}
			if lang == langEN && got != "12 d 3 h 4 min 5 s" {
				t.Errorf("%s %s: got %q", lang, name, got)
			}
			if lang == langRU && got != "12 дн. 3 ч 4 мин 5 с" {
				t.Errorf("%s %s: got %q", lang, name, got)
			}
			gotHours := RuntimeMetricValue(lang, name, "0 天 0 小时 0 分 7 秒")
			wantHours := "0 d 0 h 0 min 7 s"
			if lang == langRU {
				wantHours = "0 дн. 0 ч 0 мин 7 с"
			}
			if gotHours != wantHours {
				t.Errorf("%s %s hours form: got %q, want %q", lang, name, gotHours, wantHours)
			}
			if gotLoc := RuntimeMetricValue(lang, RuntimeMetricName(lang, name), raw); gotLoc != got {
				t.Errorf("%s localized name %s: got %q, want %q", lang, name, gotLoc, got)
			}
			for _, bad := range []string{"abc", "12 天 3 时", "12 时 3 分", "12 天 3 时 4 分"} {
				if gotBad := RuntimeMetricValue(lang, name, bad); gotBad != bad {
					t.Errorf("%s %s invalid %q: got %q, want raw", lang, name, bad, gotBad)
				}
			}
		}
	}

	for _, lang := range []string{langEN, langRU} {
		if got := RuntimeMetricValue(lang, "Win7内核", "是"); got != map[string]string{langEN: "Yes", langRU: "Да"}[lang] {
			t.Errorf("%s Win7 yes: got %q", lang, got)
		}
		if got := RuntimeMetricValue(lang, "Win7内核", "否"); got != map[string]string{langEN: "No", langRU: "Нет"}[lang] {
			t.Errorf("%s Win7 no: got %q", lang, got)
		}
		if got := RuntimeMetricValue(lang, "Win7内核", "unknown"); got != "unknown" {
			t.Errorf("%s Win7 unknown: got %q, want raw", lang, got)
		}
		if got := RuntimeMetricValue(lang, RuntimeMetricName(lang, "Win7内核"), "是"); got != map[string]string{langEN: "Yes", langRU: "Да"}[lang] {
			t.Errorf("%s Win7 localized name: got %q", lang, got)
		}

		queueRaw := "主数据：12 日志数据：34  统计数据：56  消息队列：78"
		queue := RuntimeMetricValue(lang, "当前队列数", queueRaw)
		if hasHan(queue) {
			t.Errorf("%s queue: Han in %q", lang, queue)
		}
		for _, v := range []string{"12", "34", "56", "78"} {
			if !strings.Contains(queue, v) {
				t.Errorf("%s queue %q: missing %q", lang, queue, v)
			}
		}
		if lang == langEN && !strings.Contains(queue, "Main data: 12") {
			t.Errorf("en queue format: %q", queue)
		}
		if lang == langRU && !strings.Contains(queue, "Основные данные: 12") {
			t.Errorf("ru queue format: %q", queue)
		}
		for _, bad := range []string{"主数据：12 日志数据：34", "主数据：12", "12 34 56 78", "主数据：12 日志数据：34  统计数据：56  消息队列：78 extra"} {
			if got := RuntimeMetricValue(lang, "当前队列数", bad); got != bad {
				t.Errorf("%s queue invalid %q: got %q, want raw", lang, bad, got)
			}
		}

		envRaw := "容器(docker) / Kubernetes / WSL / 虚拟化(KVM)"
		env := RuntimeMetricValue(lang, "运行环境", envRaw)
		if hasHan(env) {
			t.Errorf("%s env: Han in %q", lang, env)
		}
		if lang == langEN && env != "Container(docker) / Kubernetes / WSL / Virtualization(KVM)" {
			t.Errorf("en env: got %q", env)
		}
		if lang == langRU && env != "Контейнер(docker) / Kubernetes / WSL / Виртуализация(KVM)" {
			t.Errorf("ru env: got %q", env)
		}
		if got := RuntimeMetricValue(lang, "运行环境", "容器(docker)"); hasHan(got) || got == envRaw {
			t.Errorf("%s single container env: got %q", lang, got)
		}
		if got := RuntimeMetricValue(lang, "运行环境", "容器(docker) / 自定义中文"); got != "容器(docker) / 自定义中文" {
			t.Errorf("%s env mixed Han: got %q, want raw", lang, got)
		}
		if got := RuntimeMetricValue(lang, "运行环境", "Kubernetes / WSL"); got != "Kubernetes / WSL" {
			t.Errorf("%s env no Han: got %q, want raw", lang, got)
		}

		if got := RuntimeMetricValue(lang, "当前QPS", "123"); got != "123" {
			t.Errorf("%s other metric changed: got %q", lang, got)
		}
		if got := RuntimeMetricValue(lang, "最后处理log时间", "2026-01-01 00:00:00"); got != "2026-01-01 00:00:00" {
			t.Errorf("%s other metric changed: got %q", lang, got)
		}
	}
}
