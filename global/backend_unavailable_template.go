package global

const GLOBAL_DEFAULT_BACKEND_UNAVAILABLE = `<html><head><title>服务不可用</title></head><body><center><h1>服务不可用</h1> <br><h3></h3></center></body> </html>`

const backendUnavailableTemplateEN = `<html><head><title>Service Unavailable</title></head><body><center><h1>Service Unavailable</h1> <br><h3></h3></center></body> </html>`

const backendUnavailableTemplateRU = `<html><head><title>Сервис недоступен</title></head><body><center><h1>Сервис недоступен</h1> <br><h3></h3></center></body> </html>`

// GLOBAL_DEFAULT_CLOSED_WEBSITE is the built-in closed website page (zh, byte-identical to upstream).
const GLOBAL_DEFAULT_CLOSED_WEBSITE = `<html><head><title>网站已关闭</title></head><body><center><h1>当前访问网站已关闭</h1> <br><h3></h3></center></body> </html>`

const closedWebsiteTemplateEN = `<html><head><title>Website closed</title></head><body><center><h1>The website you are accessing is closed</h1> <br><h3></h3></center></body> </html>`

const closedWebsiteTemplateRU = `<html><head><title>Сайт закрыт</title></head><body><center><h1>Доступ к сайту закрыт</h1> <br><h3></h3></center></body> </html>`

// BackendUnavailableTemplateForLang returns the built-in backend unavailable
// page for zh, en or ru; zh returns GLOBAL_DEFAULT_BACKEND_UNAVAILABLE unchanged.
func BackendUnavailableTemplateForLang(lang string) string {
	switch NormalizePublicPageLangTag(lang) {
	case "en":
		return backendUnavailableTemplateEN
	case "ru":
		return backendUnavailableTemplateRU
	default:
		return GLOBAL_DEFAULT_BACKEND_UNAVAILABLE
	}
}

// ClosedWebsiteTemplateForLang returns the built-in closed website page for
// zh, en or ru; zh returns the upstream HTML byte-for-byte.
func ClosedWebsiteTemplateForLang(lang string) string {
	switch NormalizePublicPageLangTag(lang) {
	case "en":
		return closedWebsiteTemplateEN
	case "ru":
		return closedWebsiteTemplateRU
	default:
		return GLOBAL_DEFAULT_CLOSED_WEBSITE
	}
}
