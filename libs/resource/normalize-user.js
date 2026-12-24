const { isMemberSubject } = require('../utils/member-subject');

const toArray = value => (Array.isArray(value) ? value.map(String) : []);

/**
 * 把 access_token claims 归一成业务代码使用的 request.user
 * permissions 为 null 表示 token 中未携带（需要实时查询 fastify-tenant）
 */
const normalizeClaims = (payload, claims) => {
  const isClient = !!payload[claims.clientToken];
  const isMember = !isClient && isMemberSubject(payload.sub);
  return {
    // 第三方登录的租户用户没有平台账号，userId 为 null；subject 为会话主体，用于 MFA 判定
    userId: isClient || isMember ? null : String(payload.sub),
    subject: isClient ? null : String(payload.sub),
    tenantId: payload[claims.tenantId] ? String(payload[claims.tenantId]) : null,
    tenantUserId: payload[claims.tenantUserId] ? String(payload[claims.tenantUserId]) : null,
    roles: toArray(payload[claims.roles]),
    permissions: Array.isArray(payload[claims.permissions]) ? toArray(payload[claims.permissions]) : null,
    clientId: payload.client_id || null,
    scope: payload.scope ? String(payload.scope).split(' ') : [],
    sid: payload.sid || null,
    sessionUid: payload[claims.sessionUid] ? String(payload[claims.sessionUid]) : null,
    actor: payload.act?.sub || null,
    isClient,
    isMember,
    legacy: false,
    expiresAt: payload.exp || null,
    payload
  };
};

const normalizeLegacy = request => ({
  userId: request.userInfo?.id ? String(request.userInfo.id) : null,
  subject: request.userInfo?.id ? String(request.userInfo.id) : null,
  tenantId: request.authenticatePayload?.tenantId ? String(request.authenticatePayload.tenantId) : null,
  tenantUserId: null,
  roles: [],
  permissions: null,
  clientId: null,
  scope: [],
  sid: null,
  sessionUid: null,
  actor: null,
  isClient: false,
  isMember: false,
  legacy: true,
  expiresAt: null,
  payload: request.authenticatePayload || null
});

module.exports = { normalizeClaims, normalizeLegacy };
