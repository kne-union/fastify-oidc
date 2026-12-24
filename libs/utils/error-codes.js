/**
 * 前端按 body.code 决定跳转动作，不比对文案（文案会随语言和措辞变化）。
 * HTTP 状态不变：交互失效 400、需要提升验证或选租户 403。
 * code 经 @kne/fastify-response-data-format 原样作为 body.code 输出。
 */
const AUTH_ACTION_CODES = {
  // 登录交互 cookie 失效或与 uid 不匹配：重新发起授权
  interactionLost: 40001,
  // 需要应用级验证：带 acr_values=app_mfa 重新授权
  appMfaRequired: 40301,
  // 需要租户级验证：带 tenant_id（令牌没有租户时带 acr_values=tenant_mfa）重新授权
  tenantMfaRequired: 40302,
  // 令牌没有租户或令牌里的租户已不能用：带 acr_values=tenant_select 重新授权选租户
  tenantSelectRequired: 40303,
  // 当前是第三方登录的租户用户身份，该接口只接受平台账号：提示用平台账号登录，不要自动重新登录
  accountLoginRequired: 40304
};

const MESSAGE_CODES = {
  interactionExpired: AUTH_ACTION_CODES.interactionLost,
  interactionMismatch: AUTH_ACTION_CODES.interactionLost,
  interactionPromptMismatch: AUTH_ACTION_CODES.interactionLost,
  appMfaRequired: AUTH_ACTION_CODES.appMfaRequired,
  mfaRequired: AUTH_ACTION_CODES.tenantMfaRequired,
  tenantNotSelected: AUTH_ACTION_CODES.tenantSelectRequired,
  tenantUnavailable: AUTH_ACTION_CODES.tenantSelectRequired,
  accountLoginRequired: AUTH_ACTION_CODES.accountLoginRequired
};

// @kne/fastify-tenant 抛出的租户不可用错误（租户关闭 / 成员停用 / 没有默认租户），换个租户即可解决
const TENANT_SELECT_MESSAGE_IDS = ['tenantUnavailable', 'tenantUserUnavailable', 'defaultTenantNotSet'];

module.exports = { AUTH_ACTION_CODES, MESSAGE_CODES, TENANT_SELECT_MESSAGE_IDS };
