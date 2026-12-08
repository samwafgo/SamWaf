package wafssl

import (
	"SamWaf/common/zlog"
	"SamWaf/service/waf_service"
	"fmt"
	"os"
)

// dnsProviderAllowedKeys 定义各云服务商允许配置的 DNS 校验环境变量白名单。
var dnsProviderAllowedKeys = map[string]map[string]struct{}{
	"alidns": {
		"ALICLOUD_ACCESS_KEY":     {},
		"ALICLOUD_SECRET_KEY":     {},
		"ALICLOUD_SECURITY_TOKEN": {},
		"ALICLOUD_REGION_ID":      {},
		"ALICLOUD_RAM_ROLE":       {},
	},
	"huaweicloud": {
		"HUAWEICLOUD_ACCESS_KEY_ID":     {},
		"HUAWEICLOUD_SECRET_ACCESS_KEY": {},
		"HUAWEICLOUD_REGION":            {},
	},
	"tencentcloud": {
		"TENCENTCLOUD_SECRET_ID":     {},
		"TENCENTCLOUD_SECRET_KEY":    {},
		"TENCENTCLOUD_REGION":        {},
		"TENCENTCLOUD_SESSION_TOKEN": {},
	},
	"cloudflare": {
		"CF_DNS_API_TOKEN":          {},
		"CF_ZONE_API_TOKEN":         {},
		"CF_API_EMAIL":              {},
		"CF_API_KEY":                {},
		"CLOUDFLARE_DNS_API_TOKEN":  {},
		"CLOUDFLARE_ZONE_API_TOKEN": {},
		"CLOUDFLARE_EMAIL":          {},
		"CLOUDFLARE_API_KEY":        {},
		"CLOUDFLARE_ACCOUNT_ID":     {},
	},
	"baiducloud": {
		"BAIDUCLOUD_ACCESS_KEY_ID":     {},
		"BAIDUCLOUD_SECRET_ACCESS_KEY": {},
		"BAIDUCLOUD_REGION":            {},
	},
}

// legacyCleanupDNSKeys 仅用于清理历史版本或兼容键名，不作为输入白名单。
var legacyCleanupDNSKeys = []string{
	"HUAWEICLOUD_DOMAIN_NAME",
	"HUAWEICLOUD_ACCESS_KEY_SECRET",
	"CLOUDFLARE_API_TOKEN",
	"BAIDUCLOUD_ACCESS_KEY",
}

// IsSupportedDNSCloud 检查云服务商标识是否在支持列表中。
func IsSupportedDNSCloud(belongCloud string) bool {
	_, ok := dnsProviderAllowedKeys[belongCloud]
	return ok
}

// IsAllowedDNSProviderKey 检查环境变量名是否属于指定云服务商的白名单。
func IsAllowedDNSProviderKey(belongCloud, key string) bool {
	keys, ok := dnsProviderAllowedKeys[belongCloud]
	if !ok {
		return false
	}
	_, allowed := keys[key]
	return allowed
}

func collectDNSEnvKeysToClear() []string {
	seen := make(map[string]struct{})
	var keys []string
	addKey := func(k string) {
		if k == "" {
			return
		}
		if _, exists := seen[k]; exists {
			return
		}
		seen[k] = struct{}{}
		keys = append(keys, k)
	}

	for _, providerKeys := range dnsProviderAllowedKeys {
		for k := range providerKeys {
			addKey(k)
			addKey(k + "_FILE")
		}
	}
	for _, k := range legacyCleanupDNSKeys {
		addKey(k)
		addKey(k + "_FILE")
	}

	dbKeys, err := waf_service.WafPrivateInfoServiceApp.GetDistinctPrivateKeysPureApi()
	if err != nil {
		zlog.Warn(fmt.Sprintf("Failed to list distinct private keys for env cleanup: %v", err))
	} else {
		for _, k := range dbKeys {
			addKey(k)
		}
	}
	return keys
}

// LoadDnsProviderEnvInfo 初始化dns所需要的参数信息
func LoadDnsProviderEnvInfo(groupName string, belongCloud string) {
	// 清除旧的 DNS provider 相关环境变量，防止多分组切换时残留
	for _, key := range collectDNSEnvKeysToClear() {
		os.Unsetenv(key)
	}

	privateInfos, _, err := waf_service.WafPrivateInfoServiceApp.GetListByGroupAndBelongCloudPureApi(groupName, belongCloud)
	if err != nil {
		zlog.Error(fmt.Sprintf("Failed to load DNS provider env info for cloud `%s` group `%s`: %v", belongCloud, groupName, err))
		return
	}
	if len(privateInfos) == 0 {
		zlog.Warn(fmt.Sprintf("No DNS credentials found in DB for cloud `%s` group `%s` - DNS provider will have no auth", belongCloud, groupName))
		return
	}

	for _, info := range privateInfos {
		if !IsAllowedDNSProviderKey(belongCloud, info.PrivateKey) {
			zlog.Warn(fmt.Sprintf("Skip unsupported DNS env key `%s` for cloud `%s` group `%s`", info.PrivateKey, belongCloud, groupName))
			continue
		}
		err := os.Setenv(info.PrivateKey, info.PrivateValue)
		if err != nil {
			zlog.Error(fmt.Sprintf("Failed to set env var `%s`: %v", info.PrivateKey, err))
			return
		}
		zlog.Info(fmt.Sprintf("Cloud `%s` Group `%s` ENV `%s` LOADED", belongCloud, groupName, info.PrivateKey))
	}

	zlog.Info(fmt.Sprintf("Successfully loaded %d credentials for cloud `%s` group `%s`", len(privateInfos), belongCloud, groupName))

}
