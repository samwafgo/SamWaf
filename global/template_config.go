package global

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// GLOBAL_DEFAULT_BLOCK_INFO 默认被拦截的HTML的内容
var GLOBAL_DEFAULT_BLOCK_INFO string = "<!DOCTYPE html>\n <html lang=\"zh-CN\">\n <head>\n     <meta charset=\"UTF-8\">\n     <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n     <title>您的访问被阻止</title>\n     <style>\n         /* 基本样式 */\n         body {\n             font-family: 'Arial', sans-serif;\n             background-color: #f4f7fa;\n             margin: 0;\n             padding: 0;\n             display: flex;\n             justify-content: center;\n             align-items: center;\n             height: 100vh;\n             color: #333;\n         }\n \n         /* 页面内容的容器 */\n         .container {\n             background-color: #ffffff;\n             border-radius: 8px;\n             padding: 40px;\n             box-shadow: 0 4px 8px rgba(0, 0, 0, 0.1);\n             text-align: center;\n             max-width: 600px;\n             width: calc(100% - 32px);\n             box-sizing: border-box;\n         }\n \n         /* 标题样式 */\n         h1 {\n             font-size: 2.5em;\n             color: #d9534f;\n             margin: 0;\n         }\n \n         /* 访问识别码样式 */\n         h3 {\n             font-size: 1.5em;\n             color: #5bc0de;\n             margin: 20px 0;\n             overflow-wrap: anywhere;\n         }\n\n         .source-ip {\n             overflow-wrap: anywhere;\n         }\n \n         /* 提示文字 */\n         .message {\n             font-size: 1.1em;\n             color: #999;\n             margin-bottom: 30px;\n         }\n \n         /* 返回首页按钮样式 */\n         .back-btn {\n             background-color: #5cb85c;\n             color: white;\n             border: none;\n             padding: 10px 20px;\n             border-radius: 5px;\n             text-decoration: none;\n             font-size: 1.1em;\n         }\n \n         .back-btn:hover {\n             background-color: #4cae4c;\n         }\n \n         .back-btn:active {\n             background-color: #398439;\n         }\n \n         /* 响应式设计 */\n         @media (max-width: 768px) {\n             .container {\n                 padding: 30px;\n             }\n \n             h1 {\n                 font-size: 2em;\n             }\n \n             h3 {\n                 font-size: 1.3em;\n             }\n \n             .message {\n                 font-size: 1em;\n             }\n         }\n\t\t  /* 版权信息 */\n        .footer {\n            margin-top: 30px;\n            font-size: 0.9em;\n            color: #777;\n        }\n     </style>\n </head>\n <body>\n     <div class=\"container\">\n         <h1>您的访问被阻止</h1>\n         <p class=\"message\">由于安全策略，您的请求被阻止。<br>如果有疑问，请将下面的访问识别码和您的 IP 发给管理员，以便进一步排查。</p>\n         <h3>访问识别码：[[.SAMWAF_REQ_UUID]]</h3>\n         <p class=\"source-ip\">您的 IP：[[.SAMWAF_IP]]</p>\n\t\t  <div class=\"footer\">\n            安全防护由SamWAF提供。\n        </div>\n     </div> \n </body>\n </html>"

// defaultBlockInfoEN is the built-in block page in English. It mirrors the
// structure, styles and placeholders of GLOBAL_DEFAULT_BLOCK_INFO.
const defaultBlockInfoEN = `<!DOCTYPE html>
 <html lang="en">
 <head>
     <meta charset="UTF-8">
     <meta name="viewport" content="width=device-width, initial-scale=1.0">
     <title>Your access has been blocked</title>
     <style>
         /* Base styles */
         body {
             font-family: 'Arial', sans-serif;
             background-color: #f4f7fa;
             margin: 0;
             padding: 0;
             display: flex;
             justify-content: center;
             align-items: center;
             height: 100vh;
             color: #333;
         }

         /* Page content container */
         .container {
             background-color: #ffffff;
             border-radius: 8px;
             padding: 40px;
             box-shadow: 0 4px 8px rgba(0, 0, 0, 0.1);
             text-align: center;
             max-width: 600px;
             width: calc(100% - 32px);
             box-sizing: border-box;
         }

         /* Title styles */
         h1 {
             font-size: 2.5em;
             color: #d9534f;
             margin: 0;
         }

         /* Access ID styles */
         h3 {
             font-size: 1.5em;
             color: #5bc0de;
             margin: 20px 0;
             overflow-wrap: anywhere;
         }

         .source-ip {
             overflow-wrap: anywhere;
         }

         /* Message text */
         .message {
             font-size: 1.1em;
             color: #999;
             margin-bottom: 30px;
         }

         /* Back button styles */
         .back-btn {
             background-color: #5cb85c;
             color: white;
             border: none;
             padding: 10px 20px;
             border-radius: 5px;
             text-decoration: none;
             font-size: 1.1em;
         }

         .back-btn:hover {
             background-color: #4cae4c;
         }

         .back-btn:active {
             background-color: #398439;
         }

         /* Responsive design */
         @media (max-width: 768px) {
             .container {
                 padding: 30px;
             }

             h1 {
                 font-size: 2em;
             }

             h3 {
                 font-size: 1.3em;
             }

             .message {
                 font-size: 1em;
             }
         }
         /* Footer */
         .footer {
             margin-top: 30px;
             font-size: 0.9em;
             color: #777;
         }
     </style>
 </head>
 <body>
     <div class="container">
         <h1>Your access has been blocked</h1>
         <p class="message">Your request has been blocked due to security policies.<br>If you have any questions, please send the access ID below and your IP address to the administrator for further investigation.</p>
         <h3>Access ID: [[.SAMWAF_REQ_UUID]]</h3>
         <p class="source-ip">Your IP: [[.SAMWAF_IP]]</p>
         <div class="footer">
             Security protection provided by SamWAF.
         </div>
     </div>
 </body>
 </html>`

// defaultBlockInfoRU is the built-in block page in Russian.
const defaultBlockInfoRU = `<!DOCTYPE html>
 <html lang="ru">
 <head>
     <meta charset="UTF-8">
     <meta name="viewport" content="width=device-width, initial-scale=1.0">
     <title>Ваш доступ заблокирован</title>
     <style>
         /* Базовые стили */
         body {
             font-family: 'Arial', sans-serif;
             background-color: #f4f7fa;
             margin: 0;
             padding: 0;
             display: flex;
             justify-content: center;
             align-items: center;
             height: 100vh;
             color: #333;
         }

         /* Контейнер содержимого страницы */
         .container {
             background-color: #ffffff;
             border-radius: 8px;
             padding: 40px;
             box-shadow: 0 4px 8px rgba(0, 0, 0, 0.1);
             text-align: center;
             max-width: 600px;
             width: calc(100% - 32px);
             box-sizing: border-box;
         }

         /* Стили заголовка */
         h1 {
             font-size: 2.5em;
             color: #d9534f;
             margin: 0;
         }

         /* Стили идентификатора запроса */
         h3 {
             font-size: 1.5em;
             color: #5bc0de;
             margin: 20px 0;
             overflow-wrap: anywhere;
         }

         .source-ip {
             overflow-wrap: anywhere;
         }

         /* Текст сообщения */
         .message {
             font-size: 1.1em;
             color: #999;
             margin-bottom: 30px;
         }

         /* Стили кнопки возврата */
         .back-btn {
             background-color: #5cb85c;
             color: white;
             border: none;
             padding: 10px 20px;
             border-radius: 5px;
             text-decoration: none;
             font-size: 1.1em;
         }

         .back-btn:hover {
             background-color: #4cae4c;
         }

         .back-btn:active {
             background-color: #398439;
         }

         /* Адаптивная вёрстка */
         @media (max-width: 768px) {
             .container {
                 padding: 30px;
             }

             h1 {
                 font-size: 2em;
             }

             h3 {
                 font-size: 1.3em;
             }

             .message {
                 font-size: 1em;
             }
         }
         /* Нижний колонтитул */
         .footer {
             margin-top: 30px;
             font-size: 0.9em;
             color: #777;
         }
     </style>
 </head>
 <body>
     <div class="container">
         <h1>Ваш доступ заблокирован</h1>
         <p class="message">Ваш запрос заблокирован в соответствии с политикой безопасности.<br>Если у вас есть вопросы, передайте администратору указанный ниже идентификатор запроса и ваш IP-адрес для дальнейшей проверки.</p>
         <h3>Идентификатор запроса: [[.SAMWAF_REQ_UUID]]</h3>
         <p class="source-ip">Ваш IP: [[.SAMWAF_IP]]</p>
         <div class="footer">
             Защита обеспечена SamWAF.
         </div>
     </div>
 </body>
 </html>`

// DefaultBlockInfoForLang returns the built-in block page for zh, en or ru.
// zh returns GLOBAL_DEFAULT_BLOCK_INFO unchanged; unknown values fall back to zh.
func DefaultBlockInfoForLang(lang string) string {
	switch NormalizePublicPageLangTag(lang) {
	case "en":
		return defaultBlockInfoEN
	case "ru":
		return defaultBlockInfoRU
	default:
		return GLOBAL_DEFAULT_BLOCK_INFO
	}
}

// NormalizePublicPageLangTag normalizes zh/en/ru with region/case variants
// ("zh_CN", "en-US", "ru_RU") to "zh" | "en" | "ru"; returns "" if unknown.
func NormalizePublicPageLangTag(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "_", "-")
	if i := strings.IndexByte(s, '-'); i >= 0 {
		s = s[:i]
	}
	switch s {
	case "zh", "en", "ru":
		return s
	}
	return ""
}

// PreferredAcceptLanguage returns the zh/en/ru base language of the highest
// priority supported Accept-Language tag (highest q, header order on ties).
// Unsupported tags are skipped so lower-priority supported fallbacks still
// win; returns "" when empty, "*" or no supported tag is present.
func PreferredAcceptLanguage(header string) string {
	type pref struct {
		tag string
		q   float64
	}
	prefs := make([]pref, 0, 4)
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		tag := part
		q := 1.0
		if semi := strings.IndexByte(part, ';'); semi >= 0 {
			tag = strings.TrimSpace(part[:semi])
			for _, param := range strings.Split(part[semi+1:], ";") {
				param = strings.TrimSpace(param)
				if len(param) >= 2 && (param[0] == 'q' || param[0] == 'Q') && param[1] == '=' {
					if v, err := strconv.ParseFloat(strings.TrimSpace(param[2:]), 64); err == nil {
						q = v
					}
				}
			}
		}
		if q <= 0 {
			continue
		}
		prefs = append(prefs, pref{tag: tag, q: q})
	}
	sort.SliceStable(prefs, func(i, j int) bool { return prefs[i].q > prefs[j].q })
	for _, pr := range prefs {
		if lang := NormalizePublicPageLangTag(pr.tag); lang != "" {
			return lang
		}
	}
	return ""
}

// PublicPageLangFromAcceptLanguage maps Accept-Language to zh/en/ru and
// defaults to zh for empty, "*" or unrecognized headers.
func PublicPageLangFromAcceptLanguage(header string) string {
	if lang := PreferredAcceptLanguage(header); lang != "" {
		return lang
	}
	return "zh"
}

// ResolvePublicPageLang picks the public page language ("zh" | "en" | "ru"):
// an explicit public_page_lang setting (zh/en/ru, including region variants)
// wins; otherwise Accept-Language is used and unknown/empty falls back to zh.
func ResolvePublicPageLang(r *http.Request) string {
	if explicit := NormalizePublicPageLangTag(GWAF_PUBLIC_PAGE_LANG); explicit != "" {
		return explicit
	}
	if r != nil {
		return PublicPageLangFromAcceptLanguage(r.Header.Get("Accept-Language"))
	}
	return "zh"
}
