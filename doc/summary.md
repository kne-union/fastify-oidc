### 项目概述

`@kne/fastify-oidc` 基于 [oidc-provider](https://github.com/panva/node-oidc-provider) 为 kne 体系的 Fastify 项目提供 OIDC / OAuth 2.0 认证能力，解决多个业务项目之间的统一登录、租户上下文传递与跨项目调用问题。

同一个插件按 `mode` 扮演两种角色：

| 模式 | 角色 | 说明 |
|------|------|------|
| `standalone` | IdP + 资源服务 | 内嵌 OIDC Provider，账号来自 `@kne/fastify-account`，租户 / 角色 / 权限来自 `@kne/fastify-tenant`；单独部署的项目和"主项目"都用此模式 |
| `central` | 资源服务 + Client | 不启动 IdP、不建 OIDC 表，用主项目的 JWKS 验签，用户在本地 fastify-account 中按 `sub` 建镜像 |

> **关键设计**：业务代码只依赖 `fastify.oidc.authenticate.*` 填充的 `request.user`（以及兼容字段 `request.userInfo` / `request.authenticatePayload` / `request.tenantUserInfo`），从 standalone 切换到 central 只需改环境变量。

> **MCP**：本包 HTTP 接口与 `/oidc` 协议挂载 schema 均带 `'x-mcp-deny': true`，配合 `@kne/fastify-mcp` 后不会进入 MCP catalog / allowlist。

### 核心架构与流程

```
                         ┌──────────────────────── 主项目（standalone） ────────────────────────┐
 浏览器 SPA               │                                                                      │
 (components-admin Oidc)  │  /oidc/*  oidc-provider（授权、token、jwks、end_session）              │
   │ 1.授权请求(PKCE)  ──→ │     ↓ 需要交互                                                        │
   │ 2.前端交互页 /oidc-interaction?uid=  ←── /api/oidc/interaction/{uid}（303）                  │
   │ 3.登录/选租户/确认 ──→ │  /api/oidc/interaction/{uid}/login|tenant|confirm|abort             │
   │                       │     ↓ identity.js（fastify-account.verifyCredentials / fastify-tenant）│
   │ 4.code → token    ──→ │  JWT access_token（aud=资源、带租户 claims、sid）                      │
   │ 5.Bearer/DPoP 调 API → │  authenticate.user → request.user                                    │
   │                       └──────────────────────────────────────────────────────────────────────┘
   │                                          ↑ JWKS / client_credentials / back-channel logout
   │                       ┌──────────── 子项目（central） ────────────┐
   └── 同一 IdP 会话 SSO ─→ │  authenticate.user（远程 JWKS 验签）       │
                           │  user-mirror（按 sub 建本地用户镜像）       │
                           │  /api/oidc/backchannel-logout（登出通知）  │
                           └───────────────────────────────────────────┘
```

| 环节 | 实现 | 说明 |
|------|------|------|
| 协议端点 | `libs/idp/mount.js` | 把 `mountPath`（默认 `/oidc`）下的请求原样交给 oidc-provider |
| 交互 | `libs/services/interaction.js` | 登录、选择租户、短信 MFA、授权确认、取消，返回 `{ redirectTo }` 由前端跳转 |
| 账号 / 租户桥接 | `libs/idp/identity.js` | 唯一依赖 fastify-account / fastify-tenant 的地方 |
| 资源侧鉴权 | `libs/resource/*` | JWT 验签、DPoP、撤销列表、`request.user` 归一化、legacy token 回退 |
| 管理 | `libs/controllers/admin.js` | client、资源服务、签名密钥、会话 |

### 核心概念详解

#### 资源服务（Resource Server）与 audience

每个需要 access_token 的 API 是一个资源服务，`identifier` 即 token 的 `aud`。默认自动注册：

| 资源 | identifier | scope | 用途 |
|------|------------|-------|------|
| 本项目 API（名称为 `name`） | `${ORIGIN}/api` | `api` | SPA 调用本项目接口 |
| 服务接口 | `${issuer origin}${prefix}` | `user:read tenant:read app:register tenant:sync` | 子项目以 client_credentials 读取用户 / 租户、注册应用、回拉租户快照 |

client 只能申请 `allowedResources` 中的资源；子项目 token 的 `aud` 是子项目 API，拿到主项目会被拒绝。

#### 租户上下文

登录后增加一个自定义交互步骤 `tenant`（位于 login 与 consent 之间），选定的租户按 IdP 会话保存：

| 情况 | 行为 |
|------|------|
| 用户不属于任何租户 | 跳过，token 不带租户 claims |
| 只属于一个租户 | 自动选中 |
| 多个租户 | 前端展示租户列表 |
| 授权请求带 `tenant_id` 且用户是成员 | 静默切换（可配合 `prompt=none`） |
| 授权请求带的 `tenant_id` 无效，用户只有一个可用租户 | 自动选中该租户，不展示列表 |
| 授权请求带的 `tenant_id` 无效，用户有多个可用租户 | 前端展示租户列表（`prompt=none` 时返回 `interaction_required`） |
| 会话中的租户已不再有效（被移出、关闭） | 重新判断上面几种情况 |

token 中的租户相关 claim 以命名空间为前缀（默认 `${ORIGIN}/`，central 模式为 issuer 的 origin）：`tenant_id`、`tenant_user_id`、`roles`、`permissions`（按资源服务 `includePermissions` 决定是否携带）。

#### 应用级 MFA

与租户 MFA 分开。`all` 在登录后、选租户前出现 `app_mfa`。`admin` 不在登录或进入租户时出现，而是在用户会话调用超级管理员接口（`authenticate.admin`）时检查；未在有效期内完成则返回 `appMfaRequired`，前端用 `acr_values=app_mfa` 重新授权。没有用户会话的请求只校验超管身份。验证器密钥、恢复码和本机凭证按账号存在 OIDC，租户 MFA 再开启时直接复用，不用登记第二次。

| 环境变量 | 默认 | 说明 |
|----------|------|------|
| `OIDC_APP_MFA` | `off` | `off` 关闭，`admin` 调用超级管理员接口时检查，`all` 登录后全部账号检查 |
| `OIDC_APP_MFA_METHODS` | `sms,email,totp,webauthn` | 允许的方式。`webauthn` 对应浏览器 `navigator.credentials`（本机密码 / Touch ID / Windows Hello） |
| `OIDC_APP_MFA_MAX_AGE` | `86400` | 距上次应用级验证的秒数，超过后必须重新验证，与是否退出登录无关。未设置或 `0` 使用 `86400` |
| `OIDC_APP_MFA_ISSUER` | `OIDC_APP_NAME` 或 `OIDC` | 验证器二维码上的名称 |

`admin` 只认 `identity.isSuperAdmin`，并且只拦超级管理员接口，进入租户不要求。检查函数不存在或抛错时不要求应用级 MFA。通过后 id_token 的 `amr` 追加具体方式（验证器记为 `otp`）以及 `app_mfa`，不会写成 `mfa`，因此不会让租户 MFA 被跳过。

首次绑定验证器，或第一次登记本机验证且账号还没有恢复码时，接口只返回 8 组明文恢复码，登录先不结束。这 8 组同时给验证器和本机验证当备用：其中一组可以代替动态码或本机验证（`method=recovery`）。恢复码校验通过后登录先不结束，由用户选择直接进入（`recovery/enter`）或先重新绑定；重新绑定验证器确认后仍要保存新的恢复码。前端应让用户下载 `recovery-codes.txt`，并可以重新生成。重新生成会立刻作废上一批，已经下载的文件也失效。用户确认保存后调用 `recovery/continue`（`method` 为 `totp` 或 `webauthn`）才完成本次 MFA。再登记第二台设备、或账号已经有恢复码时，不再返回明文。

#### 资源侧三路闸门（与交互提示并列）

账号密码登录拿到令牌后，三路权限**并列**校验（哪路未完成只卡对应那类接口）：

```mermaid
flowchart TD
  pwd[账号密码登录成功] --> token[拿到基础登录态令牌]

  token --> p1[获取 userInfo]
  token --> p2[获取超级管理员信息]
  token --> p3[获取租户用户信息]

  p1 --> appMfaUser{"需要应用级 MFA 且未完成?"}
  p2 --> appMfaAdmin{"需要应用级 MFA 且未完成?"}
  p3 --> tenantBound{"已绑定所属租户?"}

  appMfaUser -->|是| denyUser[拒绝: 用户类接口无权]
  appMfaUser -->|否| allowUser[用户类接口授权通过]
  appMfaAdmin -->|是| denyAdmin[拒绝: 超管类接口无权]
  appMfaAdmin -->|否| allowAdmin[超管类接口授权通过]

  tenantBound -->|否| denyNoTenant[无租户上下文: 租户类接口不通过]
  tenantBound -->|是| tenantMfa{"所属租户需要租户级 MFA 且未完成?"}
  tenantMfa -->|是| denyTenant[拒绝: 租户类接口无权]
  tenantMfa -->|否| allowTenant[租户类接口授权通过]
```

并行关系：

- **获取 userInfo** 与 **获取超级管理员信息**：并列，各自判 **应用级 MFA**（`OIDC_APP_MFA` 为 `off` / `admin` / `all`）
- **获取租户用户信息**：另判 **所属租户是否要租户级 MFA**
- 未完成时接口返回 403（`appMfaRequired` / `mfaRequired`），由前端 step-up 完成对应 MFA，互不串台

| 权限路 | 触发点 | MFA |
|--------|--------|-----|
| 用户类（含 userInfo） | `authenticate.user` | `OIDC_APP_MFA=all` 时要求应用级通过态，否则 `appMfaRequired` |
| 超管类 | `authenticate.admin` / `checkIsSuperAdmin` | 仅用户会话在 `admin` 或 `all` 时要求应用级通过态，否则 `appMfaRequired`；无 `sessionUid` 的内部查询与签名请求只判断超管身份 |
| 租户类 | `authenticate.tenantUser` | 所属租户开启 MFA 且未在 maxAge 内通过则 `mfaRequired` |

平台超管授权未带 `tenant_id`、本轮未选租户时：不自动绑定单租户，交互层也不因残留租户弹出租户 MFA（硬闸门仍在 `authenticate.tenantUser`）。

应用级与租户级的验证器、本机凭证、恢复码各自一套（按 `scope` 区分），在一级绑定的验证器不能用于另一级验证。

管理端：`POST /api/oidc/admin/app-mfa/reset` **解绑**应用级凭证与通过态；`POST /api/oidc/admin/tenant-mfa/reset`、`POST /api/oidc/tenant/mfa/reset` **解绑**租户级凭证与通过态。两级重置互不影响。公开 `GET /api/oidc/config` 含 `appMfaAudience`。

#### 租户 MFA

租户在 fastify-tenant 的 MFA 设置（`/api/tenant/mfa-setting`）中开启后，明确进入该租户时 `tenant` 之后可出现 `mfa` 步骤；资源侧 `authenticate.tenantUser` 同样校验。`methods` 可以是 `sms`、`email`、`totp`、`webauthn`，默认仍是 `['sms']`。只允许短信时，前端调用 `mfa/send` 发码、`mfa/verify` 校验：

| 情况 | 行为 |
|------|------|
| 租户未开启 MFA，或宿主 fastify-tenant 版本没有 MFA 设置 | 跳过 |
| 本 OIDC 会话距上次 MFA 验证未超过该租户的 `maxAge`（秒） | 跳过。通过态按 `Session.uid`，不跨设备/会话；退出后新会话须重验。同会话切到另一个开启 MFA 的租户时，按该租户的 `maxAge` 判断。`0` 按默认 `86400` |
| 超过 `maxAge`、从未验证、或新会话 | 要求完成本次验证后才能进入（`prompt=none` 时返回 `interaction_required`）。只允许短信时自动发短信 |
| 只允许短信且账号没有手机号 | `mfa/send` 以 `access_denied` 结束授权 |

- 验证码通过 fastify-account 的 `sendVerificationCode` 发送（`type` 默认 `6`），宿主的 `sendMessage` 必须处理该类型的短信，否则验证码发不出去
- 验证码绑定交互、只能使用一次，错误 5 次锁定，60 秒内不能重发（可通过 `mfa` 选项调整）
- 只允许短信并通过后，id_token 的 `amr` 为 `['pwd', 'sms', 'mfa']`。邮箱记 `email`，验证器记 `otp`，本机验证记 `webauthn`，最后都带 `mfa`

#### 令牌撤销

JWT access_token 无法真正撤销，插件在资源侧维护一个撤销列表：

| 触发 | 撤销方式 |
|------|----------|
| RP-Initiated Logout（standalone） | 会话中各 client 的 `sid` 加入撤销列表 |
| Back-Channel Logout（central） | 子项目收到 logout_token 后撤销 `sid`（无 sid 时按 `sub`） |
| 权限变化 `onPermissionChange` | 撤销该用户所有 grant / refresh token，并拒绝撤销时间之前签发的 token；IdP 会话保留，前端静默重新获取带新权限的 token |
| 管理接口强制下线 | 同上，并结束 IdP 会话、发送 back-channel logout |

> **注意**：撤销列表默认存内存，多实例部署时需通过 `revocationStore` 传入共享存储（见 API 文档）。central 子项目的撤销列表与主项目相互独立，权限变化只在主项目生效，子项目依赖较短的 access_token 有效期（默认 10 分钟）。

### 主要特性

| 特性 | 说明 |
|------|------|
| 授权码 + PKCE | SPA 公共 client，`token_endpoint_auth_method: none` |
| JWT access_token | RS256 签名，`typ: at+jwt`，按资源服务区分 `aud` |
| Refresh Token 轮转 | 每次刷新签发新 refresh token，旧的立即失效 |
| 多租户 | 交互式 / 自动 / 静默切换租户，租户信息写入 token |
| 应用中心 | 子应用把权限树注册到宿主「应用中心」节点，宿主按租户开关子应用及其功能；client / independent 两种租户模式 |
| SSO | 多个项目共用主项目 IdP 会话 |
| RP-Initiated Logout / Back-Channel Logout | 登出时通知所有子项目 |
| DPoP | 前端可选启用，token 与浏览器密钥绑定，资源侧校验 proof 与重放 |
| Client Credentials | 服务间调用，token 带 `client_token` 标记，只能访问 `authenticate.client` 保护的接口 |
| Token Exchange（RFC 8693） | 服务端代用户换取访问其它资源服务的 token，token 带 `act` |
| 签名密钥轮换 | active / next / retired 三态，多实例定期检测并热加载 |
| 兼容旧 token | `legacyToken` 开启时，无 `Authorization` 头回退到 fastify-account 的 `x-user-token` |
| 国际化 | 注册 @kne/fastify-intl 后错误信息、协议错误描述、登出页按请求语言返回（内置 `zh-CN` / `en-US`） |

### 使用方法

#### 主项目 / 独立项目（standalone）

注册顺序：`fastify-sequelize` → `fastify-account` → `fastify-tenant` → `fastify-oidc`。

```js
// server 插件注册
// 可选：注册后错误信息按请求语言（x-user-locale / accept-language）返回，否则固定返回中文
fastify.register(require('@kne/fastify-intl'), { defaultLocale: 'zh-CN' });

fastify.register(require('@kne/fastify-account'), {
  // 让 fastify-account 自身的接口（如 getUserInfo）也接受 OIDC access_token
  getUserAuthenticate: () => fastify.oidc.authenticate.user
});

fastify.register(require('@kne/fastify-tenant'), {
  getUserAuthenticate: () => fastify.oidc.authenticate.user,
  // 角色 / 成员 / 租户变化后撤销已签发的 token
  onPermissionChange: payload => fastify.oidc.onPermissionChange(payload)
});

fastify.register(require('@kne/fastify-oidc'), {
  // mode / origin / keyEncryptionSecret 默认读取环境变量，见下表
});

// 其它 kne 插件的 getAuthenticate 改用 fastify.oidc.authenticate
fastify.register(require('@kne/fastify-file-manager'), {
  getAuthenticate: () => [fastify.oidc.authenticate.user]
});
```

| 环境变量 | 必填 | 说明 |
|----------|------|------|
| `ORIGIN` | 是 | 本项目对外访问的 origin，如 `https://a.example.com` |
| `AUTH_MODE` | 否 | `standalone`（默认）/ `central` |
| `OIDC_IS_MAIN` | 否 | `true` 表示主系统（子项目以本项目为 IdP），前端登录页据此不显示 SSO 入口 |
| `OIDC_KEY_SECRET` | 是（standalone） | 加密签名私钥与 client_secret 的密钥，未配置时使用不安全的默认值并告警 |
| `OIDC_COOKIE_SECRET` | 否 | 交互 cookie 签名密钥，默认由 `OIDC_KEY_SECRET` 派生 |
| `OIDC_APP_MFA` | 否 | 应用级 MFA：`off`（默认）/ `admin` / `all` |
| `OIDC_APP_MFA_METHODS` | 否 | 应用级 MFA 方式，默认 `sms,email,totp,webauthn` |
| `OIDC_APP_MFA_MAX_AGE` | 否 | 应用级 MFA 有效期（秒），默认 `86400`。超过后必须重新验证，与登录状态无关；`0` 仍用 `86400` |
| `OIDC_APP_MFA_ISSUER` | 否 | 验证器发行方名称，默认应用名 |

`fastify.sequelize.sync()` 完成后 IdP 才会初始化（生成密钥、写入默认 client / 资源服务），此前访问 `/oidc/*` 返回 503；需要等待时可 `await fastify.oidc.whenReady()`。

#### 子项目（central）

```js
fastify.register(require('@kne/fastify-account'), {
  getUserAuthenticate: () => fastify.oidc.authenticate.user
});
fastify.register(require('@kne/fastify-oidc'), {
  mode: 'central'
});
```

| 环境变量 | 必填 | 说明 |
|----------|------|------|
| `AUTH_MODE` | 是 | `central` |
| `ORIGIN` | 是 | 子项目 origin |
| `OIDC_ISSUER` | 是 | 主项目 issuer，如 `https://a.example.com/oidc` |
| `OIDC_CLIENT_ID` | 否 | 子项目 SPA 在主项目注册的 client_id，默认 `oidc-spa` |
| `OIDC_SERVICE_CLIENT_ID` / `OIDC_SERVICE_CLIENT_SECRET` | 建议 | 子项目服务端 client，用于拉取用户资料（镜像）与远程租户信息 |

在主项目管理后台（或 `clients` / `resourceServers` 选项）登记子项目：

```js
// 主项目 fastify-oidc 选项
{
  resourceServers: [{ identifier: 'https://b.example.com/api', name: 'B 项目 API' }],
  clients: [
    {
      clientId: 'b-spa',
      redirect_uris: ['https://b.example.com/oidc-callback'],
      post_logout_redirect_uris: ['https://b.example.com/'],
      backchannel_logout_uri: 'https://b.example.com/api/oidc/backchannel-logout',
      backchannel_logout_session_required: true,
      allowedResources: ['https://b.example.com/api']
    },
    {
      clientId: 'b-service',
      grant_types: ['client_credentials'],
      response_types: [],
      token_endpoint_auth_method: 'client_secret_basic',
      allowedResources: ['https://a.example.com/api/oidc']
    }
  ]
}
```

> **建议**：子项目 client 配置 `backchannel_logout_session_required: true`，登出通知会携带 `sid`，子项目只撤销该会话的 token；否则按用户撤销。

#### 子应用与应用中心

宿主显式传入 fastify-tenant 开启应用中心：

```js
// 宿主（standalone）
fastify.register(require('@kne/fastify-oidc'), {
  tenant: () => fastify.tenant
});
```

子应用以 central 模式接入，并声明 `app`。宿主登记的服务 client 需要 `allowedResources` 包含服务接口资源；client 模式开启 `tenantProxy` 时还需 token exchange 与宿主 API 资源：

```js
// client 模式：租户相关接口与数据全部由宿主提供
fastify.register(require('@kne/fastify-oidc'), {
  mode: 'central',
  tenantProxy: true, // 可选：/api/tenant/* 由宿主提供
  app: {
    code: 'crm',
    name: 'CRM',
    tenantMode: 'client',
    permissions: { modules: [{ code: 'order', name: '订单', permissions: [{ code: 'view', name: '查看' }] }] }
  }
});

// independent 模式：本地 fastify-tenant，宿主同步过来的租户由宿主接管
fastify.register(require('@kne/fastify-tenant'), { getUserAuthenticate: () => fastify.oidc.authenticate.user });
fastify.register(require('@kne/fastify-oidc'), {
  mode: 'central',
  tenant: () => fastify.tenant,
  app: { code: 'erp', name: 'ERP', tenantMode: 'independent' } // 权限树默认取 fastify.tenant.permissions
});
```

| 模式 | 租户来源 | 权限 | 说明 |
|------|----------|------|------|
| client | 宿主（`tenantSource = remote`） | 宿主下发，已去 `apps:<code>:` 前缀 | 只能选择已开通本应用的租户 |
| independent | 本地 fastify-tenant | 本地计算 | 宿主同步的租户（托管租户）只读；本地自建租户不受影响 |

> **注意**：托管租户名与本地租户重名时追加 `（宿主）` 后缀（仍冲突依次为 `（宿主2）`……）；组织架构完全以宿主为准，子应用不能在托管租户下补充部门。independent 模式依赖 fastify-tenant 的托管租户能力（`services.managed`），需同时升级 fastify-tenant。

> **注意**：应用中心停用或删除某应用后，该应用的 client 登录不带任何租户与权限；independent 应用的托管租户会收到推送并关闭，宿主删除租户时同样关闭。删除的应用在子应用重启重新注册后恢复。宿主拒绝注册（如编码已被占用）时子应用停止重试，需修正配置后重启。

#### 前端

前端使用 components-admin 的 `Oidc` 模块（授权码 + PKCE，可选 DPoP），管理后台使用 `OidcAdmin` 模块。默认路径：

| 路径 | 组件 | 说明 |
|------|------|------|
| `/oidc-interaction` | `components-admin:Oidc@Interaction` | 登录交互页（`interactionPage`），参数 `uid`；仅 IdP 项目需要 |
| `/oidc-callback` | `components-admin:Oidc@Callback` | 授权回调页（`callbackPath`） |

在 `preset.js` 中创建 client，并接入 ajax 拦截器与 preset：

```js
import { loadModule } from '@kne/remote-loader';
import createAjax from '@kne/axios-fetch';

export const globalInit = async () => {
  const { default: createOidcClient } = await loadModule('components-admin:Oidc@createOidcClient');
  const oidc = createOidcClient({
    issuer: window.runtimeOidcIssuer || `${window.location.origin}/oidc`,
    clientId: window.runtimeOidcClientId,
    resource: `${window.location.origin}/api`
  });
  const ajax = createAjax({
    baseURL: baseApiUrl,
    errorHandler: error => message.error(error),
    registerInterceptors: interceptors => oidc.registerInterceptors(interceptors)
  });
  // ...fetchPreset / remoteLoaderPreset 同原有配置
  return { ajax, oidc, apis: getApis() };
};
```

需要登录的路由用 `components-admin:Oidc@OidcAuthenticate` 包裹（替代原 `X-User-Token` 登录跳转），原有的 `UserInfo` / `AfterUserLoginLayout` 可继续使用：请求已自动携带 `Authorization`，fastify-account 的 `authenticate.user` 通过 `getUserAuthenticate` 委托给 fastify-oidc 校验。租户切换使用 `components-admin:Oidc@TenantSwitch`，退出使用 `components-admin:Oidc@OidcLogout`。

> **注意**：前端路由不能放在 issuer 路径（默认 `/oidc`）下，否则会被 oidc-provider 接管。`clientId`、`resource` 需与 `OIDC_CLIENT_ID`、`OIDC_AUDIENCE` 一致，`redirectUri` 需在 client 的 `redirect_uris` 中登记。

#### 运行环境

oidc-provider 9.x 为 ESM 包，本插件通过动态 `import()` 加载，要求 Node.js `>= 22.12`；在 oidc-provider 未列入支持范围的 Node 版本上启动时会输出 `Unsupported runtime` 警告，不影响运行。
