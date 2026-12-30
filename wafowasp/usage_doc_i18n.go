package wafowasp

// UsageDocForLang 按语言返回 OWASP 规则管理使用说明。
// zh / zh_CN / 空 / 未知语言返回原始中文文档（与 UsageDocMarkdown 字节一致）；en 返回英文；ru 返回俄文。
// 不修改任何全局变量，无语言状态。
func UsageDocForLang(lang string) string {
	switch uiLangBase(lang) {
	case "en":
		return usageDocMDEn
	case "ru":
		return usageDocMDRu
	default:
		return usageDocMD
	}
}
