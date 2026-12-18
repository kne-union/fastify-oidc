const fp = require('fastify-plugin');
const { any, str, success } = require('../schema/response');

module.exports = fp(async (fastify, options) => {
  const { services, translator, authenticate } = fastify[options.name];
  if (!options.runtime.idpEnabled) {
    return;
  }
  const { wrap } = translator;
  const base = `${options.prefix}/interaction/:uid`;
  const accountBase = `${options.prefix}/app-mfa`;
  const params = { type: 'object', required: ['uid'], properties: { uid: { type: 'string', description: '交互 uid' } } };
  const tags = ['OIDC-登录交互'];
  const codeBody = { type: 'object', required: ['code'], properties: { code: { type: 'string', description: '验证器上的 6 位动态码' } } };
  const enrollBody = { type: 'object', properties: { enroll: { type: 'boolean', description: 'true 登记新设备，false 使用已登记设备；不传时没有凭证就登记' } } };
  const recoveryContinueBody = {
    type: 'object',
    required: ['method'],
    properties: { method: { type: 'string', enum: ['totp', 'webauthn'], description: '刚完成登记的方式：totp 验证器，webauthn 本机验证' } }
  };
  const webauthnBody = {
    type: 'object',
    required: ['response'],
    properties: {
      enroll: { type: 'boolean', description: 'true 表示登记新设备，false 表示用已登记的设备验证' },
      response: { type: 'object', additionalProperties: true, description: 'navigator.credentials.create 或 get 的结果' }
    }
  };
  const sendBody = { type: 'object', properties: { method: { type: 'string', enum: ['sms', 'email'], description: 'sms 短信，email 邮箱验证码' } } };
  const verifyBody = {
    type: 'object',
    required: ['code'],
    properties: {
      code: { type: 'string', description: '验证码、动态码或恢复码' },
      method: { type: 'string', enum: ['sms', 'email', 'totp', 'recovery'], description: '不传时按短信校验' }
    }
  };
  const documented = summary => success(summary, { type: 'object', additionalProperties: true });

  const interaction = (url, summary, body, handler) => {
    fastify.post(url, { schema: { 'x-mcp-deny': true, tags, summary, params, response: documented(summary), ...(body ? { body } : {}) } }, wrap(handler));
  };

  interaction(`${base}/mfa/totp/begin`, '开始绑定验证器（租户 MFA）', null, (request, reply) => services.interaction.mfaTotpBegin({ request, reply, uid: request.params.uid }));
  interaction(`${base}/mfa/totp/confirm`, '确认验证器；返回恢复码时登录先不结束（租户 MFA）', codeBody, (request, reply) => services.interaction.mfaTotpConfirm({ request, reply, uid: request.params.uid, code: request.body.code }));
  interaction(`${base}/mfa/webauthn/options`, '获取本机验证参数（租户 MFA）', enrollBody, (request, reply) => services.interaction.mfaWebauthnOptions({ request, reply, uid: request.params.uid, enroll: request.body?.enroll }));
  interaction(`${base}/mfa/webauthn/verify`, '完成本机验证（租户 MFA）', webauthnBody, (request, reply) =>
    services.interaction.mfaWebauthnVerify({ request, reply, uid: request.params.uid, enroll: request.body.enroll, response: request.body.response })
  );
  interaction(`${base}/mfa/recovery/reset`, '作废并重新生成恢复码（租户 MFA）', null, (request, reply) => services.interaction.mfaRecoveryReset({ request, reply, uid: request.params.uid }));
  interaction(`${base}/mfa/recovery/enter`, '使用恢复码后直接进入（租户 MFA）', null, (request, reply) => services.interaction.mfaRecoveryEnter({ request, reply, uid: request.params.uid }));
  interaction(`${base}/mfa/recovery/continue`, '确认已保存恢复码并完成本次租户 MFA', recoveryContinueBody, (request, reply) =>
    services.interaction.mfaRecoveryContinue({ request, reply, uid: request.params.uid, method: request.body.method })
  );

  interaction(`${base}/app-mfa/send`, '发送应用级 MFA 验证码', sendBody, (request, reply) => services.interaction.appMfaSend({ request, reply, uid: request.params.uid, method: request.body?.method }));
  interaction(`${base}/app-mfa/verify`, '校验应用级 MFA', verifyBody, (request, reply) => services.interaction.appMfaVerify({ request, reply, uid: request.params.uid, code: request.body.code, method: request.body.method }));
  interaction(`${base}/app-mfa/totp/begin`, '开始绑定验证器（应用级 MFA）', null, (request, reply) => services.interaction.appMfaTotpBegin({ request, reply, uid: request.params.uid }));
  interaction(`${base}/app-mfa/totp/confirm`, '确认验证器；返回恢复码时登录先不结束（应用级 MFA）', codeBody, (request, reply) => services.interaction.appMfaTotpConfirm({ request, reply, uid: request.params.uid, code: request.body.code }));
  interaction(`${base}/app-mfa/webauthn/options`, '获取本机验证参数（应用级 MFA）', enrollBody, (request, reply) => services.interaction.appMfaWebauthnOptions({ request, reply, uid: request.params.uid, enroll: request.body?.enroll }));
  interaction(`${base}/app-mfa/webauthn/verify`, '完成本机验证（应用级 MFA）', webauthnBody, (request, reply) =>
    services.interaction.appMfaWebauthnVerify({ request, reply, uid: request.params.uid, enroll: request.body.enroll, response: request.body.response })
  );
  interaction(`${base}/app-mfa/recovery/reset`, '作废并重新生成恢复码（应用级 MFA）', null, (request, reply) => services.interaction.appMfaRecoveryReset({ request, reply, uid: request.params.uid }));
  interaction(`${base}/app-mfa/recovery/enter`, '使用恢复码后直接进入（应用级 MFA）', null, (request, reply) => services.interaction.appMfaRecoveryEnter({ request, reply, uid: request.params.uid }));
  interaction(`${base}/app-mfa/recovery/continue`, '确认已保存恢复码并完成本次应用级 MFA', recoveryContinueBody, (request, reply) =>
    services.interaction.appMfaRecoveryContinue({ request, reply, uid: request.params.uid, method: request.body.method })
  );

  const accountId = request => request.user.userId;
  const userOf = async request => fastify[options.name].idp.identity.getUser(accountId(request));

  fastify.get(
    `${accountBase}/status`,
    {
      onRequest: [authenticate.user],
      schema: {
        'x-mcp-deny': true,
        tags: ['OIDC-应用级MFA'],
        summary: '当前账号的验证器与本机凭证',
        response: success('状态', { type: 'object', additionalProperties: true, properties: { totpEnabled: any('是否已确认验证器'), webauthn: any('已登记的本机凭证'), recoveryRemaining: any('剩余恢复码数量') } })
      }
    },
    wrap(async request => {
      const current = await services.accountFactors.status({ accountId: accountId(request), scope: 'app' });
      return { totpEnabled: current.totpEnabled, recoveryRemaining: current.recoveryRemaining, webauthn: await services.accountFactors.listWebauthn({ accountId: accountId(request), scope: 'app' }) };
    })
  );

  fastify.post(
    `${accountBase}/totp/begin`,
    { onRequest: [authenticate.user], schema: { 'x-mcp-deny': true, tags: ['OIDC-应用级MFA'], summary: '开始绑定验证器，返回 otpauth 地址和明文密钥', response: documented('绑定参数') } },
    wrap(async request => services.accountFactors.beginTotp({ scope: 'app', accountId: accountId(request), user: await userOf(request) }))
  );

  fastify.post(
    `${accountBase}/totp/confirm`,
    { onRequest: [authenticate.user], schema: { 'x-mcp-deny': true, tags: ['OIDC-应用级MFA'], summary: '用动态码确认验证器，恢复码只返回这一次', body: codeBody, response: documented('确认结果') } },
    wrap(async request => services.accountFactors.confirmTotp({ scope: 'app', accountId: accountId(request), code: request.body.code }))
  );

  fastify.post(
    `${accountBase}/totp/disable`,
    { onRequest: [authenticate.user], schema: { 'x-mcp-deny': true, tags: ['OIDC-应用级MFA'], summary: '关闭验证器并作废恢复码', response: documented('已关闭') } },
    wrap(async request => {
      await services.accountFactors.disableTotp({ scope: 'app', accountId: accountId(request) });
      return {};
    })
  );

  fastify.post(
    `${accountBase}/recovery`,
    {
      onRequest: [authenticate.user],
      schema: { 'x-mcp-deny': true, tags: ['OIDC-应用级MFA'], summary: '用当前动态码换一批新的恢复码', body: codeBody, response: success('新恢复码', { type: 'object', properties: { recoveryCodes: any('明文恢复码，只返回这一次') } }) }
    },
    wrap(async request => services.accountFactors.regenerateRecovery({ scope: 'app', accountId: accountId(request), code: request.body.code }))
  );

  fastify.post(
    `${accountBase}/webauthn/options`,
    { onRequest: [authenticate.user], schema: { 'x-mcp-deny': true, tags: ['OIDC-应用级MFA'], summary: '获取登记或验证本机凭证的参数', body: enrollBody, response: documented('本机验证参数') } },
    wrap(async request => {
      const id = accountId(request);
      const register = request.body?.enroll !== false;
      const publicKey = register ? await services.accountFactors.registrationOptions({ scope: 'app', accountId: id, user: await userOf(request) }) : await services.accountFactors.authenticationOptions({ scope: 'app', accountId: id });
      return { enroll: register, publicKey };
    })
  );

  fastify.post(
    `${accountBase}/webauthn/verify`,
    { onRequest: [authenticate.user], schema: { 'x-mcp-deny': true, tags: ['OIDC-应用级MFA'], summary: '提交本机验证结果', body: webauthnBody, response: documented('验证结果') } },
    wrap(async request => {
      const id = accountId(request);
      if (request.body.enroll === false) {
        return services.accountFactors.verifyAuthentication({ scope: 'app', accountId: id, response: request.body.response });
      }
      return services.accountFactors.verifyRegistration({ scope: 'app', accountId: id, response: request.body.response });
    })
  );

  fastify.delete(
    `${accountBase}/webauthn/:id`,
    {
      onRequest: [authenticate.user],
      schema: {
        'x-mcp-deny': true,
        tags: ['OIDC-应用级MFA'],
        summary: '移除一台已登记的设备',
        params: { type: 'object', required: ['id'], properties: { id: { type: 'string', description: '凭证记录 id' } } },
        response: success('已移除', { type: 'object', properties: { removed: str('固定为 ok') } })
      }
    },
    wrap(async request => {
      await services.accountFactors.removeWebauthn({ scope: 'app', accountId: accountId(request), id: request.params.id });
      return { removed: 'ok' };
    })
  );
});
