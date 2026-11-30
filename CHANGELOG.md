# Changelog

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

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
