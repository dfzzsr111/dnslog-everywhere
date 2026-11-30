# Changelog

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [1.6] - 2025-11

### Added
- 子域后缀输入框加了「（可留空）」标注和说明：**不用手填**，点「测试连接」会用 token 从服务器取回并自动回填
- 报错改为**归因 + 报错源码**四段式：状态栏只显示一句归因，弹窗和 `Extensions → Output` 里给出
  `归因 / 报错源码 / 请求 / 原始报错 / 处理建议`，每个问题都能直接对到代码位置
- 新增 `DnslogFault`：把 `ConnectException`、`UnknownHostException`、`SocketTimeoutException`、
  `SSLException`、HTTP 状态码、HTML 返回、空响应、JSON 解析失败等分别翻译成可读原因与建议
  （例如域名解析到 `127.0.0.1` 时提示泛解析域不能当 API 地址）
- `DnslogClient` 自动跟随 `301/302/303/307/308`（最多 5 跳），`POST /api/verifyToken` 不再因为
  服务端把 http 跳 https 而把 HTML 当 JSON 解析

### Changed
- 服务器地址允许省略协议：`log.example.com` 会自动按 `http://` 补全
- 轮询失败日志去重：同一个错误只在首次出现和恢复后再次出现时打印，不会每 8 秒刷屏

### Fixed
- 非法服务器地址（含空格等）不再被二次包装成「网络请求失败（DnslogFault）」，而是准确报
  「服务器地址格式不对，无法解析成本机可用的 URL」

## [1.5.2] - 2025-11

### Fixed
- 「清除已保存配置」清不干净的另一半原因：批量回填输入框时，每个 `setText` 都会触发 live-sync，
  把**其余字段的旧值**写回 `Config`，导致子域后缀、账号、注入头等字段点多少次都清不掉。
  现在回填期间挂起 live-sync（`loadingFields` 标志），清除后界面完整回到出厂状态。
- 「清空记录」会在状态栏和 `Extensions → Output` 打印实际清掉的条数
  （`clearHits: removed=N pending=0`），方便确认按钮是否真的生效。
- 无图形环境（headless）下不再因提示弹窗抛 `HeadlessException`。
- 清除配置后注入头恢复默认 7 项，其余字段全部为空。

## [1.5.1] - 2025-11

### Fixed
- 「清除已保存配置」**一次点不干净**的问题：实测某些 Burp 版本/存储实现里，单轮删除只有部分操作
  真正落盘，表现成「点一次只清掉一条」。现在改为**多轮清扫**——每轮删完都重新枚举确认，
  还有残留就继续删，直到枚举为空或某一轮完全没有进展为止（安全上限 64 轮，不会死循环）
- 删除每个键时单独 try/catch：一个键删失败不会中断其余键的删除
- 同一个键若被存成 string / integer / boolean 多种形态，一并删掉

### Changed
- 清除后会弹出结果：清干净时提示删了多少项；没清干净时列出**具体残留键名**，并把
  `clearSaved: before=… leftover=…` 写进 Extensions → Output 日志，方便排查

## [1.5] - 2025-11

### Added
- 「清除已保存配置」按钮：一键删除本插件在 Burp 偏好存储里的全部键（含 token / 密码），并恢复默认值
- 「记住 token/密码（本机加密）」开关：默认加密存储；关掉后凭据只留在内存，退出即失
- 「显示凭据」开关：临时查看 token / 密码明文（仅影响界面显示）

### Changed
- **token 与 Basic Auth 密码不再明文落盘**：改用 AES-GCM 加密后再写入偏好存储，密文带
  `enc:v1:` 前缀，密钥由当前 Windows 用户 + 计算机名派生（PBKDF2-HMAC-SHA256）
- Token 输入框改为密码框，默认遮蔽显示
- 加密失败时**放弃保存**该凭据（宁可不存，也不退回明文）
- 加载日志不再输出 token 内容，只标记 `token=(set)` 与 `secrets=encrypted-at-rest|memory-only`

### Fixed
- 旧版本明文写入的 `dnslog.token` / `dnslog.password` 在加载时自动删除并迁移为密文，
  升级后不会再以明文留在注册表里
- `clearSaved()` 对 `Preferences.keys()` 返回 null 的实现在做空指针防护

## [1.4] - 2025-11

### Added
- 状态栏诊断信息：`收到请求 / 注入 / 待回连 / 命中 / 最后轮询 / 当前跳过原因`
- 配置**即时生效**：编辑输入框或切换选项立即写入运行时配置，不再必须先点「保存配置」
- 版本号标记：加载日志与状态栏显示 `v1.4`，便于确认 Burp 里跑的是哪一份 jar
- `tools/loopback-test.ps1` 回环自测服务器

### Fixed
- `JsonUtils` 少字段导致 `NullPointerException` 使轮询整轮失败（改为自带容错 JSON 解析器）
- 暂停注入时停止轮询，导致之前已注入的命中永远不显示

## [1.3] - 2025-11

### Fixed
- 服务端返回结构差异（字段名大小写、`data` 为数组或 `{list:[...]}`、数字时间戳）导致解析失败
- 认不出字段时给出原始返回片段，便于排查

### Changed
- 移除对 Burp `JsonNode` 的依赖，改用自带的极小 JSON 解析器

## [1.2] - 2025-10

### Added
- Basic Auth 支持（账号 / 密码，或直接写在地址里）
- 401 提示区分「token 无效」与「需要 Basic Auth」

## [1.1] - 2025-10

### Added
- 可选参数注入（URL / BODY / JSON 等，每请求最多 5 个）
- 右键菜单：复制回连域名 / 复制请求 URL / 删除该行

## [1.0] - 2025-10

### Added
- 首个可用版本：7 个默认注入头、独立 Tab、DNSlog-GO 轮询与 ID 关联
- 仅 Scope、跳过静态资源、暂停注入、清空记录
