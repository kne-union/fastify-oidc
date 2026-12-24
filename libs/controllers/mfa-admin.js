const fp = require('fastify-plugin');
const httpErrors = require('http-errors');
const { createError } = require('../utils/intl');
const { empty, success } = require('../schema/response');
const { createMemberSubject } = require('../utils/member-subject');

/**
 * 租户管理员重置成员：清租户级凭证与通过态，应用级凭证不受影响
 */
module.exports = fp(async (fastify, options) => {
  if (!options.runtime.idpEnabled) {
    return;
  }
  const { authenticate, services, translator } = fastify[options.name];
  const { wrap } = translator;
  const tenant = () => options.getTenant?.();

  fastify.post(
    `${options.prefix}/tenant/mfa/reset`,
    {
      onRequest: [authenticate.member, authenticate.tenantUser],
      schema: {
        'x-mcp-deny': true,
        tags: ['OIDC-租户MFA'],
        summary: '重置租户用户二次验证（解绑）',
        description: '清除该账号租户级的验证器 / 本机凭证 / 恢复码以及租户级 MFA 通过记录，下次须重新绑定；仅当前租户已开启 MFA 时可用。不影响应用级凭证',
        body: {
          type: 'object',
          anyOf: [{ required: ['userId'] }, { required: ['tenantUserId'] }],
          properties: {
            userId: { type: 'string', description: '账号用户 ID（tenant user 的 userId）' },
            tenantUserId: { type: 'string', description: '租户用户 ID，重置该成员第三方登录的验证；成员没有平台账号时只传它' }
          }
        },
        response: empty('已重置')
      }
    },
    wrap(async request => {
      const info = request[options.tenantUserContextName];
      const tenantId = info?.tenantId || request.user?.tenantId;
      if (!tenantId) {
        throw createError(httpErrors.Forbidden, 'tenantNotSelected');
      }
      const getMfa = tenant()?.services?.setting?.getMfa;
      if (typeof getMfa === 'function') {
        const mfa = (await getMfa({ tenantId })) || {};
        if (!mfa.enabled) {
          throw createError(httpErrors.BadRequest, 'mfaNotEnabled');
        }
      }
      const { userId, tenantUserId } = request.body;
      await services.mfa.resetAccount({ accountId: userId });
      if (tenantUserId) {
        await services.mfa.resetAccount({ accountId: createMemberSubject({ tenantId, tenantUserId }) });
      }
      return {};
    })
  );

  fastify.get(
    `${options.prefix}/tenant/mfa/config`,
    {
      onRequest: [authenticate.member, authenticate.tenantUser],
      schema: {
        'x-mcp-deny': true,
        tags: ['OIDC-租户MFA'],
        summary: '当前租户 MFA 是否开启',
        response: success('租户 MFA 配置', {
          type: 'object',
          properties: { enabled: { type: 'boolean', description: '是否开启租户 MFA' }, methods: { type: 'array', items: { type: 'string' } } }
        })
      }
    },
    wrap(async request => {
      const info = request[options.tenantUserContextName];
      const tenantId = info?.tenantId || request.user?.tenantId;
      const getMfa = tenant()?.services?.setting?.getMfa;
      if (typeof getMfa !== 'function' || !tenantId) {
        return { enabled: false, methods: [] };
      }
      const mfa = (await getMfa({ tenantId })) || {};
      return { enabled: !!mfa.enabled, methods: mfa.methods || [] };
    })
  );
});
