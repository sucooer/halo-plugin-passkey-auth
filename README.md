# 通行密钥登录（halo-plugin-passkey-auth）

[![CI](https://github.com/sucooer/halo-plugin-passkey-auth/actions/workflows/ci.yaml/badge.svg)](https://github.com/sucooer/halo-plugin-passkey-auth/actions/workflows/ci.yaml)

为 Halo 2.28+ 提供 Passkey（WebAuthn）无密码登录能力的插件。用户可以使用指纹、面容、Windows Hello、手机或安全密钥完成登录，无需输入密码。

## 功能特性

- **通行密钥登录**：在登录页选择「通行密钥」，点击「使用通行密钥登录」后直接唤起系统通行密钥选择器（支持跨设备扫码）。
- **无需用户名**：使用可发现凭据（Discoverable Credential / Resident Key），登录时无需先输入用户名。
- **个人中心管理**：在用户中心「个人中心 → 通行密钥」中添加、重命名、删除自己的通行密钥，查看创建时间、最近使用时间和同步状态。
- **原生安全集成**：
  - 调用 `LoginHandlerEnhancer`，自动接入 Halo 的「记住我」、设备管理、登录日志等安全能力；
  - 支持登录页的「保持登录会话」复选框；
  - 登录成功后按 Halo 的请求缓存回跳原页面（含 OIDC / OAuth2 授权流程）；
  - 对启用了 TOTP 两步验证的账号，通行密钥通过后仍会进入 Halo 内置的二次验证流程，且为 **fail-closed**：若无法发起二次验证则拒绝登录，绝不跳过；
  - 校验账号禁用 / 锁定状态，校验签名计数器以发现克隆的认证器。
- **强制用户验证（UV）**：注册与登录均要求 `userVerification=required` 并校验 `isUserVerified()`，确保每次操作都经过指纹、面容、Windows Hello、设备 PIN 或安全密钥 PIN 验证，而不是仅"触碰"密钥。
- **敏感操作 sudo 安全确认**：添加与删除通行密钥要求处于 Halo sudo 确认窗口内（调用 Halo 自带的 sudo 弹窗，支持 TOTP 或邮箱验证码，有效期 30 分钟）；用户没有任何可用 sudo 方式时按 Halo 约定自动跳过。sudo 校验在消费注册 challenge 之前执行，因此 sudo 弹窗完成后 Halo 自动重试原请求不会丢失 challenge。
- **可配置的依赖方**：默认按用户当前访问来源自动推导 RP ID 与允许来源（优先读取浏览器 `Origin` 头，其次回退请求地址），也可在插件设置中显式固定 RP ID、依赖方名称与额外来源。
- **遵循 Halo 2.28 扩展机制**：以 `AuthProvider` 形式接入「身份认证」管理，使用插件 Thymeleaf 片段渲染登录表单，使用自定义模型保存公钥凭据，使用自定义 API + RBAC 角色模板提供前后端接口，Console UI 以 ESM 格式打包。

## 环境要求

| 项目 | 要求 |
| --- | --- |
| Halo | 2.28.0 及以上 |
| Java（构建） | 21 |
| 浏览器 | 支持 WebAuthn 的现代浏览器（Chrome 67+、Edge 79+、Firefox 60+、Safari 13+，以及移动端浏览器） |
| 部署 | 生产环境必须使用 **HTTPS**（`http://localhost` 可用于本地调试） |
| 认证器 | 必须支持用户验证（UV）：平台通行密钥，或已设置 PIN/生物识别的硬件安全密钥；不支持 UV 的安全密钥无法注册或登录 |

## 构建

```bash
# 完整构建（包含前端类型检查、前端构建、后端测试与插件 JAR）
./gradlew build

# 仅后端测试
./gradlew test -x :ui:pnpmBuild -x :ui:pnpmInstall -x :ui:assemble -x processUiResources
```

产物位于 `build/libs/halo-plugin-passkey-auth-1.1.0.jar`。

## 安装与启用

1. 进入 Halo 后台 → **插件** → 安装插件，上传 `halo-plugin-passkey-auth-1.1.0.jar` 并启用（也可从 GitHub Releases 下载已构建好的 JAR）。
2. 进入 **用户** → 右上角 **身份认证**，找到「通行密钥」，按需调整顺序并 **启用**。
3. （可选）在插件详情 → **设置** 中调整 RP ID、依赖方名称或额外允许来源。
4. 登录任意账号，进入 **个人中心** → **通行密钥** 选项卡，点击「添加通行密钥」完成绑定。

完成绑定后，退出登录，在登录页选择「通行密钥」，点击「使用通行密钥登录」即可使用指纹、面容或设备 PIN 登录。

## 插件设置

| 设置项 | 说明 |
| --- | --- |
| `rpId` | WebAuthn 依赖方标识，通常是站点域名（如 `example.com`）。**建议留空**：留空时自动使用用户当前访问来源（浏览器地址栏的域名，即请求的 `Origin`）作为 RP ID；只有需要在多个子域名之间共享通行密钥时才手动填写（如 `example.com`，此时 `https://www.example.com` 与 `https://example.com` 都可使用）。 |
| `rpName` | 展示在通行密钥选择器中的名称，留空时使用站点标题。 |
| `origins` | 额外的允许来源（Origin），每行一个，例如 `https://www.example.com`。仅在与当前 RP ID 匹配（同域或子域）时生效；通常无需填写。 |

> 浏览器强制要求 `rp.id` 必须等于当前页面来源的域名或是其可注册后缀，因此 RP ID 默认跟随当前访问来源解析，而不再强制依赖「外部访问地址」。如果手动填写了 `rpId`，但当前访问来源或外部访问地址不匹配，接口会直接返回 503 配置错误并说明原因。
>
> 同一站点通过不同域名访问（例如 `localhost` 与正式域名）时，通行密钥按域名隔离，需要在各自域名下分别绑定。修改 RP ID 后，已绑定的通行密钥可能无法继续使用，需要重新绑定。

## 常见问题

### 提示 `'rp.id' cannot be used with the current origin`

该提示来自浏览器：服务器返回的 RP ID 与当前页面来源不匹配。请依次检查：

1. 插件设置中是否手动填写了 `rpId`。如填写了与当前访问域名不一致的 RP ID，请清空该设置（推荐），或改为当前域名/其主域名。
2. 是否通过 `http://` 访问非 `localhost` 的地址。浏览器只允许 `https://` 或 `http://localhost` / `http://127.0.0.1` 使用通行密钥。
3. 反向代理是否改写了 `Host` 且未正确传递 `X-Forwarded-Proto` / `Forwarded` 头，导致请求地址与浏览器实际访问地址不一致（现代浏览器会在 POST 请求中携带 `Origin` 头，插件会优先使用它来解析 RP ID，通常可避免此问题）。
4. 站点是否配置了错误的「外部访问地址」，且手动设置了不匹配的 `rpId`。

## 接口说明

插件自定义 API 的基础路径为 `/apis/api.passkey.halo.run/v1alpha1`：

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `POST /login-options` | 匿名 | 生成登录断言选项（challenge）并缓存到当前会话 |
| `POST /login?remember-me=true` | 匿名 | 校验断言并完成登录，返回 `{success, redirect}` |
| `POST /registration-options` | 已登录 | 为当前用户生成注册选项 |
| `POST /passkeys?label=名称` | 已登录 + sudo | 校验注册响应并保存通行密钥（请求体为注册凭据 JSON） |
| `GET /passkeys` | 已登录 | 列出当前用户的通行密钥 |
| `PATCH /passkeys/{name}?label=新名称` | 已登录 | 重命名自己的通行密钥 |
| `DELETE /passkeys/{name}` | 已登录 + sudo | 删除自己的通行密钥 |

权限通过角色模板（`extensions/roles.yaml`）聚合到 `anonymous` 与 `authenticated` 角色；所有管理类接口都会校验凭据归属，用户只能操作自己的通行密钥。

添加/删除通行密钥需要 sudo 时，接口返回与 Halo 一致的 `403 application/problem+json`（`type: https://halo.run/probs/sudo-required`、`methods`），Halo 前端 axios 拦截器会自动弹出内置安全确认弹窗并在验证成功后重试原请求。sudo 依据当前用户是否配置 TOTP 密钥或已验证邮箱计算可用方式（与 Halo 2.28 内置 provider 一致）；第三方/专业版扩展的 sudo provider 不会计入。

## 数据模型

插件注册自定义模型 `PasskeyCredential`（`passkey.halo.run/v1alpha1`），只保存公开信息：

- `username`：所属用户
- `credentialId`：凭据 ID（Base64URL）
- `userHandle`：用户名 SHA-256 摘要（Base64URL），用于无用户名登录
- `publicKeyCose`：COSE 公钥（Base64URL），私钥永远不会离开认证器
- `signatureCount`、`label`、`aaguid`、`transports`、`backupEligible`、`backedUp`、`rpId`、`createdAt`、`lastUsedAt`

## 安全说明

- 登录与注册的 challenge 均与当前 WebSession 绑定且一次性使用，校验后立即失效；sudo 校验在消费 challenge 之前执行，被 sudo 拦截的请求不会消耗 challenge。
- 登录成功保存安全上下文前（含进入 TOTP 二次验证的待验证状态）都会轮换 Session ID，降低会话固定风险。
- 强制用户验证（UV）：注册与登录请求均要求 `userVerification=required`，并再次校验认证器返回的 UV 标志。
- 账号启用 TOTP 两步验证时，二次验证采用 fail-closed 策略：无法创建 Halo 的 `TwoFactorAuthentication` 挑战时直接返回 503 拒绝登录，不会跳过二次验证。
- 添加与删除通行密钥要求激活 Halo sudo 窗口（`halo.sudo.username` 与 `halo.sudo.expiresAt` 会话属性，30 分钟有效），防止已登录会话被直接用于植入或删除凭据。
- `halo.security.sudo.disabled` 仅在通过系统属性或环境变量设置时可被插件感知；仅写在 Halo 主 `application.yaml` 中的该配置不会关闭插件的 sudo 校验。
- 依赖方允许的 Origin 由当前浏览器来源（`Origin` 头 / 请求地址）、与当前 RP ID 匹配的外部访问地址以及额外来源组成；未手动指定 `rpId` 时 RP ID 跟随当前访问来源的域名推导。除 `localhost` 外，请确保站点通过 HTTPS 访问。
- 每个账号最多绑定 10 个通行密钥。
- 对于启用了两步验证（TOTP）的账号，插件会以反射方式复用 Halo 内置的 `TwoFactorAuthentication` 流程，不会绕过二次验证。

## 测试
- 后端单元测试（`./gradlew test`，共 34 个）使用内置的软件认证器（ES256 / none 证明）模拟真实浏览器的注册与断言流程，覆盖：注册与登录成功路径、强制 UV 选项及无 UV 响应被拒绝、重复注册、非法来源、签名计数器回退（克隆检测）、畸形响应、数量上限与名称清洗；以及 sudo 方法推导/sudo 窗口判定/无可用方式时跳过/禁用开关、TOTP 启用状态识别与挑战无法创建时的 fail-closed 行为。
- 构建完成后已在 **Halo 2.28.0** 实际实例上验证：
  - 1.0.x：插件安装与启动、索引初始化、登录页 `?method=passkey` 的 Thymeleaf 片段渲染、登录页内联脚本语法、匿名 `login-options`、完整注册 → 列表 → 重命名 → 登录（含记住我 Cookie 与设备记录）→ 会话访问受保护接口 → 删除通行密钥 → 重放/越权被拒绝；以及站点外部访问地址与当前访问域名不一致时按当前来源解析 RP ID。
  - 1.1.0：`registration-options` 返回 `userVerification=required`；无 sudo 方式时添加成功、设置已验证邮箱后 `POST /passkeys` 返回 `403 application/problem+json`（`type=https://halo.run/probs/sudo-required`、`methods=["email"]`），恢复无 sudo 方式后**重试同一请求成功（challenge 未被 sudo 拦截消耗）**，旧 challenge 重放返回 400；启用两步验证（`twoFactorAuthEnabled=true`）的账号登录后返回 `/challenges/two-factor/totp` 且会话未完成认证；无 UV 断言返回 401；正常登录成功；删除通行密钥同样先 403 sudo-required、重试后 204；全程日志 0 ERROR。
  - 说明：Halo 内置 sudo 确认弹窗的浏览器点击交互未做自动化测试，但后端返回的 problem+json 契约与会话属性（`halo.sudo.username` / `halo.sudo.expiresAt`）已按 Halo 2.28 源码对齐并通过接口级验证。

## 开发

```bash
# 启动 UI 开发构建（监听模式）
cd ui && pnpm install && pnpm dev

# 运行 Halo DevTools（需要可用的 Docker 环境）
./gradlew haloServer

# 运行后端测试（包含软件认证器模拟完整的注册 / 登录流程）
./gradlew test
```

## 目录结构

```
halo-plugin-passkey-auth/
├── build.gradle / settings.gradle / gradle.properties
├── src/main/java/run/halo/passkey/
│   ├── PasskeyAuthPlugin.java              # 插件入口，注册自定义模型与索引
│   ├── config/                             # 插件设置、RP 配置解析
│   ├── endpoint/PasskeyEndpoint.java       # 自定义 API（CustomEndpoint）
│   ├── model/PasskeyCredential.java        # 自定义模型
│   └── service/                            # WebAuthn 流程、凭据存储、Yubico 仓储适配、
│                                           # SudoGuard（sudo 校验）、TwoFactorSupport（TOTP 对接）
├── src/main/resources/
│   ├── plugin.yaml
│   ├── templates/login_passkey.html        # 登录页表单片段（由 Halo 插件模板解析器加载）
│   ├── static/passkey.svg
│   └── extensions/                         # AuthProvider、Setting、Role 角色模板、ReverseProxy（暴露静态资源）
├── src/test/java/...                       # 配置解析测试 + 完整 WebAuthn 流程测试
└── ui/                                     # Console / 用户中心 UI 插件（Vue 3 + Vite）
```

## 贡献与问题反馈

欢迎提交 Issue 或 Pull Request。提交前请先运行 `./gradlew build`，确保后端测试、前端类型检查与构建全部通过。

## 许可证

本项目采用 [GPL-3.0](LICENSE) 许可证，与 `plugin.yaml` 中声明的许可证一致。
