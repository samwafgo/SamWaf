# 日期化 API 版本（X-SamWaf-Api-Version）

SamWaf 的管理端 API 一直只有一种形状：升级服务端，所有调用方一起看到新响应。
这对管理界面没问题——前端与服务端同版本发布；但对脚本、CI、开放平台调用方有问题：
它们需要一个字段，升级后那个字段没了或换了名，只能靠读 release notes 提前发现。

本能力给调用方一个可选项：在请求头里声明「我希望拿到哪一天的行为」，
服务端按那天的契约返回；不声明则永远拿到最新行为，与升级前完全一致。

## 用法

```http
POST /api/v1/wafhost/anticcrule/threshold/recommend
X-API-Key: sk-xxxxxxxx
X-SamWaf-Api-Version: 2026-11-01
```

- 格式固定为 `YYYY-MM-DD`。
- 未携带：按最新行为返回，响应与引入本能力之前逐字节一致。
- 携带合法值：响应头 `X-SamWaf-Api-Version` 回显生效日期。
- 携带非法值 / 早于 `2022-09-22`（SamWaf 首个提交日）/ 晚于服务端最新版本：请求以
  `code != 0` 明确失败，而不是静默按最新行为返回——后者会让调用方以为自己拿到了旧形状。

最新可声明版本随 `GET /api/v1/oplatform/doc/api` 的 `version_info.latest_version` 返回。

## 语义

与 Stripe 的日期化版本一致：声明日期 D 的客户端会依次执行所有**晚于 D** 的响应改写，
让响应回到 D 那天的形状。改写按日期升序串联，与 map 迭代顺序无关。

需要登记的变更有两类：

1. **破坏性变更**：删字段、改字段名、改类型或含义。不登记就等于对所有钉版客户端食言。
2. **服务端实现细节字段**：内部诊断量、耗时统计等。它们不该进入对外契约，
   钉版客户端的响应里就不该出现。

纯新增的对外字段不登记——那属于向后兼容变更，所有版本都可见。

## 当前登记项

| 日期 | 路由 | 行为 |
| --- | --- | --- |
| 2026-11-28 | `POST /api/v1/wafhost/anticcrule/threshold/recommend` | 早于该日期响应的调用方看不到 `sample_hours` / `truncated_by`（#1091 引入的分片扫描内部诊断量） |

## 实现位置

| 文件 | 职责 |
| --- | --- |
| `model/common/response/api_version.go` | 版本头解析、登记表、改写链、路由索引 |
| `model/common/response/api_version_rewrite.go` | 通用 JSON 改写工具 |
| `model/common/response/response.go` | `Result` / `OkWithPlainData` 入口，覆盖加密与明文/OpenAPI 两条通道 |
| `middleware/api_version.go` | 请求头早期校验，非法值明确失败 |
| `wafmangeweb/localserver.go` | 各路由组挂载校验中间件 |
| `api/waf_oplatform_doc.go` | 文档中公布头名与最新版本 |

## 新增一条登记项

1. 在 `apiVersionChanges` 追加 `{Date, Route, Rewrite}`；`Route` 用 `"METHOD /path"`，
   与 `middleware/route_policy.go` 同一口径；`Rewrite` 用 `deleteKeys` /
   `deleteKeysFromItems` 把响应改回旧形状。
2. `Date` 不得晚于 `latestAPIVersion`，否则整条改写链会被判定为登记错误并退回最新行为（失败关闭）。
3. 同时提交单测：旧日期看到旧形状、新日期看到新形状、其它路由不受影响。

## 设计取舍

- **为什么改写放在 `response.Result`**：那里是加密通道、OpenAPI 明文通道、
  握手明文的唯一汇聚点；放在中间件里只能看到还没序列化的 Go 值，字段增删会失配。
- **为什么按路由登记**：全局改写链会让同名字段在无关接口上被误删。路由索引把作用域钉死。
- **为什么未声明时零开销**：热路径上只多一次头读取与空串比较，不做任何序列化。
- **为什么失败关闭**：登记表写错意味着服务端无法保证钉版客户端拿到正确形状，
  此时返回最新形状比套用一份顺序错乱的改写链更安全。
