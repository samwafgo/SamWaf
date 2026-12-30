package api

import (
	"SamWaf/common/i18n"
	"SamWaf/service/waf_service"
	"SamWaf/wafhostguard"
	"strings"
)

const (
	containerLogHintZH = "。当前运行在容器中：容器内的 /var/log 是容器自己的视图，看不到宿主机的 SSH 登录日志。" +
		"请以 `-v /var/log:/host/var/log:ro` 把宿主机日志只读挂载进来，并在【自定义日志路径】里填 /host/var/log/secure（Debian/Ubuntu 填 auth.log）；" +
		"若还要真正封禁，容器另需 `--cap-add=NET_ADMIN --network host`"
	containerFirewallHintZH = "当前运行在容器内：镜像中需安装 iptables（alpine: apk add iptables），" +
		"并以 --cap-add=NET_ADMIN --network host 启动容器，否则规则只写入容器自身的网络命名空间，对宿主机流量无效。"
)

func containerLogHintLocalized(lang string) string {
	if i18n.NormalizeLang(lang) == "ru_RU" {
		return " Сейчас приложение работает в контейнере: /var/log внутри контейнера — это его собственное представление, журналы SSH-входов хоста там не видны. " +
			"Смонтируйте журналы хоста только для чтения через `-v /var/log:/host/var/log:ro` и укажите /host/var/log/secure (в Debian/Ubuntu — auth.log) в поле «Пользовательские пути журналов»; " +
			"для реальной блокировки контейнеру также нужны `--cap-add=NET_ADMIN --network host`"
	}
	return " Currently running in a container: /var/log inside the container is the container's own view, so host SSH login logs are not visible. " +
		"Mount the host logs read-only with `-v /var/log:/host/var/log:ro` and set /host/var/log/secure (auth.log on Debian/Ubuntu) in Custom log paths; " +
		"to actually ban traffic, the container also needs `--cap-add=NET_ADMIN --network host`"
}

func containerFirewallHintLocalized(lang string) string {
	if i18n.NormalizeLang(lang) == "ru_RU" {
		return "Сейчас приложение работает в контейнере: образ должен содержать iptables (alpine: apk add iptables), а контейнер нужно запускать с --cap-add=NET_ADMIN --network host, " +
			"иначе правила записываются только в сетевое пространство имён контейнера и не действуют на трафик хоста."
	}
	return "Currently running in a container: the image must include iptables (alpine: apk add iptables) and the container must be started with --cap-add=NET_ADMIN --network host; " +
		"otherwise rules are written only to the container's own network namespace and do not affect host traffic."
}

func hostGuardPair(lang, en, ru string) string {
	if i18n.NormalizeLang(lang) == "ru_RU" {
		return ru
	}
	return en
}

// localizeHostGuardReason переводит известные системные подсказки о правах/iptables/контейнере,
// сохраняя пути, имена команд и технические детали в хвосте. Неизвестные строки возвращаются как есть.
func localizeHostGuardReason(lang, raw string) string {
	lang = i18n.NormalizeLang(lang)
	if lang == "zh_CN" || raw == "" {
		return raw
	}
	msg := raw
	withLogHint := strings.Contains(msg, containerLogHintZH)
	withFwHint := strings.Contains(msg, containerFirewallHintZH)
	msg = strings.ReplaceAll(msg, containerLogHintZH, "")
	msg = strings.ReplaceAll(msg, containerFirewallHintZH, "")
	out := msg

	switch {
	case strings.HasPrefix(msg, "已配置的自定义日志路径都不可读：") &&
		strings.HasSuffix(msg, "，请检查路径是否正确、当前进程是否有读权限（通常需要 root）"):
		paths := strings.TrimSuffix(strings.TrimPrefix(msg, "已配置的自定义日志路径都不可读："), "，请检查路径是否正确、当前进程是否有读权限（通常需要 root）")
		out = hostGuardPair(lang,
			"Configured custom log paths are unreadable: "+paths+". Check that the paths are correct and the current process has read permission (usually root is required).",
			"Настроенные пользовательские пути журналов недоступны для чтения: "+paths+". Проверьте правильность путей и права текущего процесса на чтение (обычно требуются права root).")
	case msg == "未找到可读的系统认证日志：/var/log/secure、/var/log/auth.log 均不存在或无权读取，且系统里没有 journalctl。"+
		"若 SamWaf 不是以 root 运行，请改为 root 后重试；若日志在非标准路径，请在【自定义日志路径】里指定":
		out = hostGuardPair(lang,
			"No readable system authentication log found: /var/log/secure and /var/log/auth.log do not exist or cannot be read, and journalctl is not available. "+
				"If SamWaf is not running as root, restart it as root; if the logs are in a non-standard path, specify them in Custom log paths.",
			"Не найдено доступного для чтения системного журнала аутентификации: /var/log/secure и /var/log/auth.log отсутствуют или недоступны для чтения, а journalctl в системе нет. "+
				"Если SamWaf запущен не от root, перезапустите его от root; если журналы находятся по нестандартному пути, укажите их в поле «Пользовательские пути журналов».")
	case msg == "当前系统不支持自动检测远程登录爆破：macOS 的 sshd 认证日志在统一日志系统(os_log)中，"+
		"格式与 Linux 的 syslog 完全不同，暂未支持采集（自动检测目前支持 Linux 的 SSH 与 Windows 的 RDP）。"+
		"本页的【连接监控】、【手工封禁】、封禁列表与到期自动解封仍可正常使用。":
		out = hostGuardPair(lang,
			"Automatic detection of remote login brute force is not supported on this system: macOS sshd authentication logs live in the unified logging system (os_log), "+
				"whose format differs completely from Linux syslog, so collection is not supported yet (automatic detection currently supports SSH on Linux and RDP on Windows). "+
				"Connection monitoring, manual bans, the ban list and automatic unban on expiry remain fully available on this page.",
			"Автоматическое обнаружение брутфорса удалённого входа не поддерживается в этой системе: журналы аутентификации sshd в macOS находятся в унифицированной системе журналирования (os_log), "+
				"её формат полностью отличается от Linux syslog, поэтому сбор пока не поддерживается (сейчас автоматическое обнаружение поддерживает SSH в Linux и RDP в Windows). "+
				"Мониторинг соединений, ручные блокировки, список блокировок и автоматическая разблокировка по истечении срока на этой странице по-прежнему доступны.")
	case msg == "journalctl 反复异常退出，已停止重启":
		out = hostGuardPair(lang, "journalctl exited abnormally repeatedly; restarting has been stopped", "journalctl многократно завершался аварийно; перезапуск остановлен")
	case strings.HasPrefix(msg, "订阅 Windows 安全日志(Security 频道)失败："):
		rest := strings.TrimPrefix(msg, "订阅 Windows 安全日志(Security 频道)失败：")
		rest = strings.TrimSuffix(rest, "。请确认 SamWaf 以管理员身份运行，或已安装为系统服务(服务默认以 LocalSystem 运行)")
		out = hostGuardPair(lang,
			"Failed to subscribe to the Windows Security log (Security channel): "+rest+
				". Make sure SamWaf runs as administrator or is installed as a system service (the service runs as LocalSystem by default).",
			"Не удалось подписаться на журнал безопасности Windows (канал Security): "+rest+
				". Убедитесь, что SamWaf запущен от имени администратора или установлен как системная служба (по умолчанию служба работает от LocalSystem).")
	case strings.HasPrefix(msg, "无法读取 Windows 安全事件日志（4625 登录失败事件所在的 Security 频道）"):
		prefix := "无法读取 Windows 安全事件日志（4625 登录失败事件所在的 Security 频道）"
		suffix := strings.TrimPrefix(msg, prefix)
		switch suffix {
		case "：探测超时，可能是 Windows Event Log 服务异常，请检查该服务是否正在运行":
			out = hostGuardPair(lang,
				"Unable to read the Windows Security event log (the Security channel containing 4625 logon failure events): probe timed out; the Windows Event Log service may be unhealthy — check that the service is running",
				"Не удалось прочитать журнал безопасности Windows (канал Security с событиями неудачного входа 4625): превышено время ожидания проверки; возможно, служба Windows Event Log работает некорректно — проверьте, запущена ли она")
		case "：权限不足。请以管理员身份运行，或把 SamWaf 安装为系统服务（服务默认以 LocalSystem 运行，有读取权限）":
			out = hostGuardPair(lang,
				"Unable to read the Windows Security event log (the Security channel containing 4625 logon failure events): insufficient permissions. Run as administrator, or install SamWaf as a system service (the service runs as LocalSystem by default and has read access)",
				"Не удалось прочитать журнал безопасности Windows (канал Security с событиями неудачного входа 4625): недостаточно прав. Запустите от имени администратора или установите SamWaf как системную службу (по умолчанию служба работает от LocalSystem и имеет права на чтение)")
		default:
			if strings.HasPrefix(suffix, "：") {
				out = hostGuardPair(lang,
					"Unable to read the Windows Security event log (the Security channel containing 4625 logon failure events): "+strings.TrimPrefix(suffix, "："),
					"Не удалось прочитать журнал безопасности Windows (канал Security с событиями неудачного входа 4625): "+strings.TrimPrefix(suffix, "："))
			}
		}
	case strings.HasPrefix(msg, "未找到 ") && strings.HasSuffix(msg, " 命令，无法使用系统防火墙封禁，可改用 WAF 应用层 IP 黑名单"):
		cmd := strings.TrimSuffix(strings.TrimPrefix(msg, "未找到 "), " 命令，无法使用系统防火墙封禁，可改用 WAF 应用层 IP 黑名单")
		out = hostGuardPair(lang,
			"Command "+cmd+" was not found, so system firewall banning cannot be used; use the WAF application-level IP blocklist instead",
			"Команда "+cmd+" не найдена, поэтому блокировка системным брандмауэром недоступна; используйте чёрный список IP на уровне приложения WAF")
	case strings.HasPrefix(msg, "当前环境未安装 ") && strings.HasSuffix(msg, "，无法使用系统防火墙封禁，可改用 WAF 应用层 IP 黑名单。"):
		bin := strings.TrimSuffix(strings.TrimPrefix(msg, "当前环境未安装 "), "，无法使用系统防火墙封禁，可改用 WAF 应用层 IP 黑名单。")
		out = hostGuardPair(lang,
			"The current environment does not have "+bin+" installed, so system firewall banning cannot be used; use the WAF application-level IP blocklist instead.",
			"В текущем окружении не установлен "+bin+", поэтому блокировка системным брандмауэром недоступна; используйте чёрный список IP на уровне приложения WAF.")
	case msg == "macOS pf 防火墙未启用或当前进程无权限，请以 root 身份运行并执行 sudo pfctl -e 启用防火墙":
		out = hostGuardPair(lang,
			"The macOS pf firewall is not enabled or the current process lacks permission; run as root and enable the firewall with sudo pfctl -e",
			"Системный брандмауэр macOS pf не включён или у текущего процесса нет прав; запустите от root и включите брандмауэр командой sudo pfctl -e")
	case msg == "Windows 防火墙未启用，封禁规则不会生效，请先在系统中开启 Windows 防火墙":
		out = hostGuardPair(lang,
			"Windows Firewall is not enabled; ban rules will not take effect — enable Windows Firewall in the system first",
			"Системный брандмауэр Windows не включён; правила блокировки не будут действовать — сначала включите его в системе")
	case strings.HasPrefix(msg, "当前进程没有操作 iptables 的权限，请以 root 身份运行。"):
		rest := strings.TrimPrefix(msg, "当前进程没有操作 iptables 的权限，请以 root 身份运行。")
		base := hostGuardPair(lang,
			"The current process does not have permission to manage iptables; run as root.",
			"У текущего процесса нет прав на управление iptables; запустите от root.")
		if idx := strings.Index(rest, "原始信息: "); idx >= 0 {
			out = base + hostGuardPair(lang, " Raw output: ", " Исходные данные: ") + rest[idx+len("原始信息: "):]
		} else if strings.TrimSpace(rest) == "" {
			out = base
		} else {
			out = base + " " + rest
		}
	case strings.HasPrefix(msg, "iptables 不可用: "):
		rest := strings.TrimPrefix(msg, "iptables 不可用: ")
		errText, outputText := rest, ""
		if idx := strings.Index(rest, ", 输出: "); idx >= 0 {
			errText = rest[:idx]
			outputText = rest[idx+len(", 输出: "):]
		}
		if outputText != "" {
			out = hostGuardPair(lang, "iptables unavailable: "+errText+", output: "+outputText, "iptables недоступен: "+errText+", вывод: "+outputText)
		} else {
			out = hostGuardPair(lang, "iptables unavailable: "+errText, "iptables недоступен: "+errText)
		}
	case strings.HasPrefix(msg, "需要管理员权限，请以管理员身份运行: "):
		detail := strings.TrimPrefix(msg, "需要管理员权限，请以管理员身份运行: ")
		out = hostGuardPair(lang,
			"Administrator privileges required; run as administrator: "+detail,
			"Требуются права администратора; запустите от имени администратора: "+detail)
	}
	if withLogHint {
		out += containerLogHintLocalized(lang)
	}
	if withFwHint {
		out += " " + containerFirewallHintLocalized(lang)
	}
	return out
}

func localizeHostGuardCapability(lang string, cap wafhostguard.Capability) wafhostguard.Capability {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return cap
	}
	cap.LogReason = localizeHostGuardReason(lang, cap.LogReason)
	cap.FirewallReason = localizeHostGuardReason(lang, cap.FirewallReason)
	return cap
}

func localizeHostGuardStatus(lang string, st wafhostguard.Status) wafhostguard.Status {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return st
	}
	st.Unavailable = localizeHostGuardReason(lang, st.Unavailable)
	st.Capability = localizeHostGuardCapability(lang, st.Capability)
	return st
}

func localizeHostGuardStatistics(lang string, st waf_service.HostGuardStatistics) waf_service.HostGuardStatistics {
	if i18n.NormalizeLang(lang) == "zh_CN" {
		return st
	}
	st.Status = localizeHostGuardStatus(lang, st.Status)
	if len(st.TopSources) > 0 {
		items := make([]waf_service.HostGuardTopItem, len(st.TopSources))
		for idx, it := range st.TopSources {
			it.Location = localizeLoginArea(lang, it.Location)
			items[idx] = it
		}
		st.TopSources = items
	}
	return st
}
