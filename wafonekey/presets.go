package wafonekey

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// NginxDirPreset 常见运维面板或标准 Nginx 的虚拟主机配置目录预设
type NginxDirPreset struct {
	Key          string `json:"key"`
	Name         string `json:"name"`
	Path         string `json:"path"`
	Exists       bool   `json:"exists"`
	RemoteSystem string `json:"remote_system"`
}

type nginxPresetRule struct {
	Key          string
	Name         string
	DefaultPath  string
	AllowedSegs  []string
	OpSystemName string
	RemoteSystem string
}

var builtinNginxPresets = []nginxPresetRule{
	{
		Key:          "nginx_confd",
		Name:         "Nginx (conf.d)",
		DefaultPath:  "/etc/nginx/conf.d",
		AllowedSegs:  []string{"nginx", "conf.d"},
		OpSystemName: "Nginx",
		RemoteSystem: "默认",
	},
	{
		Key:          "nginx_vhost",
		Name:         "Nginx (vhost)",
		DefaultPath:  "/etc/nginx/vhost",
		AllowedSegs:  []string{"nginx", "vhost"},
		OpSystemName: "Nginx",
		RemoteSystem: "默认",
	},
	{
		Key:          "nginx_sites",
		Name:         "Nginx (sites-enabled)",
		DefaultPath:  "/etc/nginx/sites-enabled",
		AllowedSegs:  []string{"nginx", "sites-enabled"},
		OpSystemName: "Nginx",
		RemoteSystem: "默认",
	},
	{
		Key:          "baota",
		Name:         "宝塔面板",
		DefaultPath:  "/www/server/panel/vhost/nginx",
		AllowedSegs:  []string{"server", "panel", "vhost"},
		OpSystemName: "宝塔面板",
		RemoteSystem: "宝塔面板",
	},
	{
		Key:          "xppanel",
		Name:         "小皮面板",
		DefaultPath:  "/xp/panel/vhost/nginx",
		AllowedSegs:  []string{"xp", "panel", "vhost"},
		OpSystemName: "小皮面板",
		RemoteSystem: "小皮面板",
	},
}

// DetectNginxDirPresets 只读探测本机常见的面板与标准 Nginx 虚拟主机目录
func DetectNginxDirPresets() []NginxDirPreset {
	result := make([]NginxDirPreset, 0, len(builtinNginxPresets))
	for _, p := range builtinNginxPresets {
		info, err := os.Stat(p.DefaultPath)
		exists := err == nil && info.IsDir()
		result = append(result, NginxDirPreset{
			Key:          p.Key,
			Name:         p.Name,
			Path:         p.DefaultPath,
			Exists:       exists,
			RemoteSystem: p.RemoteSystem,
		})
	}
	return result
}

// DetectPanelNameByPath 根据目录路径识别对应的面板/系统名称，用于审计记录
func DetectPanelNameByPath(dirPath string) string {
	segs, ok := normalizePathSegments(dirPath)
	if !ok {
		return "Nginx"
	}
	for _, p := range builtinNginxPresets {
		if containsContiguous(segs, p.AllowedSegs) {
			return p.OpSystemName
		}
	}
	return "Nginx"
}

// resolveSafeNginxDir 校验用户提供的目录必须是受支持的面板或标准 Nginx 虚拟主机目录，防止路径穿越/任意目录读写。
// 采用「绝对化 + Clean + 连续路径分段匹配」，避免 .../vhostEVIL 之类的子串旁路。
func resolveSafeNginxDir(dirPath string) (string, error) {
	trimmed := strings.TrimSpace(dirPath)
	if trimmed == "" {
		for _, p := range DetectNginxDirPresets() {
			if p.Exists {
				trimmed = p.Path
				break
			}
		}
		if trimmed == "" {
			return "", errors.New("请填写有效的 Nginx 虚拟主机配置目录（如 /etc/nginx/conf.d、/www/server/panel/vhost/nginx 或 /xp/panel/vhost/nginx）")
		}
	}

	absPath, err := filepath.Abs(filepath.Clean(trimmed))
	if err != nil {
		return "", errors.New("无法解析目录路径")
	}
	cleaned, ok := normalizePathSegments(absPath)
	if !ok {
		return "", errors.New("目录不在允许范围内")
	}

	for _, p := range builtinNginxPresets {
		if containsContiguous(cleaned, p.AllowedSegs) {
			return absPath, nil
		}
	}
	return "", errors.New("目录不在允许范围内（仅支持标准 Nginx、宝塔面板或小皮面板的虚拟主机配置目录）")
}

func normalizePathSegments(absPath string) ([]string, bool) {
	normalized := filepath.ToSlash(absPath)
	segs := strings.Split(normalized, "/")
	cleaned := make([]string, 0, len(segs))
	for _, s := range segs {
		if s == "" || s == "." {
			continue
		}
		if s == ".." {
			return nil, false
		}
		cleaned = append(cleaned, s)
	}
	return cleaned, true
}

// containsContiguous 判断 required 是否作为连续子序列出现在 segs 中
func containsContiguous(segs, required []string) bool {
	if len(required) == 0 || len(segs) < len(required) {
		return false
	}
	for i := 0; i+len(required) <= len(segs); i++ {
		match := true
		for j := range required {
			if segs[i+j] != required[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
