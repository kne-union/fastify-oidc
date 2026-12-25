const fp = require('fastify-plugin');
const { str, any, obj, success } = require('../schema/response');
const { MESSAGE_SCOPE } = require('../utils/intl');

module.exports = fp(async (fastify, options) => {
  const { services, translator, idp } = fastify[options.name];
  if (!options.runtime.idpEnabled) {
    return;
  }
  const { wrap } = translator;
  const base = `${options.prefix}/interaction/:uid`;
  const params = { type: 'object', required: ['uid'], properties: { uid: { type: 'string', description: '交互 uid（oidc-provider 跳转到登录交互页时带上的 uid）' } } };
  const tags = ['OIDC-登录交互'];
  const HINT = '依赖浏览器携带的 oidc-provider 交互 cookie；交互过期或 uid 不匹配返回 400（body 含 messageId，便于前端自动重开授权）';
  const redirect = description => success(description, { type: 'object', properties: { redirectTo: str('前端需要跳转的地址（回到授权端点继续流程）') } });

  // 本包错误带上稳定 messageId，供 SPA 识别会话失效并自动 restartLogin（勿只靠中文 msg）
  fastify.setErrorHandler(async (error, request, reply) => {
    if (error && error.messageScope === MESSAGE_SCOPE && error.messageId) {
      await translator.translateError(request, error);
      const statusCode = error.statusCode || 500;
      return reply.status(statusCode).send({
        statusCode,
        ...(error.code ? { code: error.code } : {}),
        message: error.message,
        messageId: error.messageId,
        ...(error.messageValues ? { messageValues: error.messageValues } : {})
      });
    }
    return reply.send(error);
  });

  // 校验交互 cookie 是否仍指向该 uid；失效时不要把死 uid 丢给 SPA（否则用户停在过期页反复失败）
  const isInteractionAlive = async (request, reply, uid) => {
    try {
      const provider = idp.getProvider();
      if (!provider) {
        return false;
      }
      const interaction = await provider.interactionDetails(request.raw, reply.raw);
      return interaction?.uid === uid;
    } catch (e) {
      return false;
    }
  };

  fastify.get(
    base,
    {
      schema: {
        'x-mcp-deny': true,
        tags,
        summary: '交互入口，跳转到前端登录交互页',
        description: '303 重定向到前端交互页。cookie 有效且与 uid 匹配时带 uid；会话已失效或不匹配时不带 uid、改带 error=interaction_expired，由前端重新发起登录，避免落入死会话页',
        params
      }
    },
    async (request, reply) => {
      const target = new URL(options.interactionPage, options.runtime.origin);
      const uid = request.params.uid;
      if (await isInteractionAlive(request, reply, uid)) {
        target.searchParams.set('uid', uid);
      } else {
        target.searchParams.set('error', 'interaction_expired');
      }
      return reply.redirect(target.toString(), 303);
    }
  );

  fastify.get(
    `${base}/details`,
    {
      schema: {
        'x-mcp-deny': true,
        tags,
        summary: '获取当前交互详情（步骤、client、用户、可选租户）',
        description: HINT,
        params,
        response: success('交互详情', {
          type: 'object',
          additionalProperties: true,
          properties: {
            uid: str('交互 uid'),
            prompt: obj('当前步骤', {
              name: str('步骤：login 登录，app_mfa 应用级多因素认证，tenant 选择租户，mfa 租户级多因素认证，consent 确认授权'),
              reasons: any('需要该步骤的原因'),
              details: any('步骤详情（如缺少的 scope）')
            }),
            params: obj('授权请求参数', {
              clientId: str('client_id'),
              scope: str('申请的 scope'),
              resource: any('申请的资源服务'),
              tenantId: str('指定的租户 ID'),
              loginProvider: str('第三方登录渠道：wecom 企业微信，dingtalk 钉钉，beisen 北森；账号密码登录时没有'),
              loginHint: str('登录提示'),
              uiLocales: str('界面语言')
            }),
            client: obj('发起授权的 client，不存在时为 null', {
              clientId: str('client_id'),
              clientName: str('应用名称'),
              logoUri: str('logo 地址'),
              clientUri: str('应用主页')
            }),
            user: obj('已登录用户，未登录时为 null', {
              id: str('用户 ID'),
              nickname: str('昵称'),
              avatar: any('头像文件 ID'),
              email: str('邮箱'),
              phone: str('手机号')
            }),
            tenants: obj('可选租户（仅 tenant 步骤返回，否则为 null）：{ list, defaultTenantId }'),
            mfa: obj('租户级多因素认证（仅 mfa 步骤返回）', {
              method: str('兼容字段。租户只允许短信时为 sms'),
              methods: any('当前账号可以直接使用的方式：sms、email、totp、webauthn'),
              configured: any('租户允许的方式'),
              tenantId: str('要求验证的租户 ID'),
              maxAge: any('租户配置的 MFA 有效期（秒）'),
              phoneMissing: any('租户只允许短信且账号没有手机号时为 true，此时 mfa/send 会以 access_denied 结束交互'),
              phoneMasked: str('脱敏手机号'),
              emailMasked: str('脱敏邮箱'),
              totpEnroll: any('允许验证器但账号尚未绑定时为 true'),
              webauthnEnroll: any('允许本机验证但账号尚未登记时为 true'),
              recoveryRemaining: any('剩余可用恢复码数量'),
              recoveryChoice: any('本轮已使用恢复码、正在等待用户选择直接进入或重新绑定时为 true'),
              resendAfter: any('距离可以重新发送验证码的秒数，0 表示可以发送')
            }),
            appMfa: obj('应用级多因素认证（仅 app_mfa 步骤返回）', {
              methods: any('当前账号可以直接使用的方式'),
              configured: any('环境变量允许的方式'),
              maxAge: any('应用级 MFA 有效期（秒）'),
              issuer: str('验证器二维码上的发行方名称'),
              phoneMasked: str('脱敏手机号'),
              emailMasked: str('脱敏邮箱'),
              totpEnroll: any('允许验证器但账号尚未绑定时为 true'),
              webauthnEnroll: any('允许本机验证但账号尚未登记时为 true'),
              recoveryRemaining: any('剩余可用恢复码数量'),
              recoveryChoice: any('本轮已使用恢复码、正在等待用户选择直接进入或重新绑定时为 true'),
              unavailable: any('没有任何可用方式且不能现场登记时为 true'),
              resendAfter: any('距离可以重新发送验证码的秒数，0 表示可以发送')
            })
          }
        })
      }
    },
    wrap(async (request, reply) => services.interaction.details({ request, reply, uid: request.params.uid }))
  );

  fastify.post(
    `${base}/login`,
    {
      schema: {
        'x-mcp-deny': true,
        tags,
        summary: '账号密码登录',
        description: `仅 login 步骤可调用，${HINT}。账号状态不允许登录时只返回 status，否则返回 redirectTo`,
        params,
        body: {
          type: 'object',
          required: ['password'],
          properties: {
            type: { type: 'string', enum: ['email', 'phone'], default: 'email', description: '登录方式：email 邮箱（默认），phone 手机号' },
            email: { type: 'string', description: '邮箱，type=email 时必填' },
            phone: { type: 'string', description: '手机号，type=phone 时必填' },
            password: { type: 'string', description: '密码' },
            remember: { type: 'boolean', default: true, description: '是否保持登录（持久会话 cookie），默认 true' }
          }
        },
        response: success('登录结果', {
          type: 'object',
          properties: {
            redirectTo: str('登录成功后前端需要跳转的地址'),
            status: any('账号状态，仅在账号不允许登录（如未激活、已禁用）时返回')
          }
        })
      }
    },
    wrap(async (request, reply) => {
      const { remember, ...credentials } = request.body;
      return services.interaction.login({ request, reply, uid: request.params.uid, credentials, remember });
    })
  );

  fastify.post(
    `${options.prefix}/third-login/redirect`,
    {
      schema: {
        'x-mcp-deny': true,
        tags,
        summary: '还原第三方登录短回跳地址',
        description: '无需登录。渠道回调带回的 redirect 若是短码，前端用它换回 /oidc-interaction?uid=。短码无效或过期返回 400',
        body: { type: 'object', required: ['code'], properties: { code: { type: 'string', description: 'third-login/start 交给渠道的短码；若已是交互页地址则原样返回' } } },
        response: success('还原后的回跳地址', {
          type: 'object',
          properties: {
            redirect: str('登录交互页地址，含 uid')
          }
        })
      }
    },
    wrap(async request => services.interaction.decodeThirdLoginRedirect({ code: request.body?.code }))
  );

  fastify.post(
    `${base}/third-login/start`,
    {
      schema: {
        'x-mcp-deny': true,
        tags,
        summary: '获取第三方登录跳转地址',
        description: `仅 login 步骤且授权请求带 login_provider、tenant_id 时可调用，${HINT}。第三方授权完成后回到登录交互页；交给渠道的 redirect 是短码`,
        params,
        body: { type: 'object', properties: { bindToken: { type: 'string', description: '第三方账号绑定 token，通过绑定链接进入时传入' } } },
        response: success('第三方登录跳转信息', {
          type: 'object',
          properties: {
            platform: str('第三方登录渠道'),
            tenantId: str('租户 ID'),
            redirectUrl: str('第三方登录跳转地址'),
            companyName: any('公司名称'),
            logo: any('公司 Logo 文件 ID')
          }
        })
      }
    },
    wrap(async (request, reply) => services.interaction.thirdLoginStart({ request, reply, uid: request.params.uid, bindToken: request.body?.bindToken }))
  );

  fastify.post(
    `${base}/third-login/complete`,
    {
      schema: {
        'x-mcp-deny': true,
        tags,
        summary: '核实第三方身份并完成登录',
        description: `仅 login 步骤且授权请求带 login_provider、tenant_id 时可调用，${HINT}。以租户用户身份建立会话，不关联平台账号；渠道与租户以授权请求为准`,
        params,
        body: { type: 'object', additionalProperties: true, description: '第三方回调参数（如 code、state）与 bindToken，原样交给宿主核实' },
        response: redirect('登录成功')
      }
    },
    wrap(async (request, reply) => services.interaction.thirdLoginComplete({ request, reply, uid: request.params.uid, payload: request.body || {} }))
  );

  fastify.post(
    `${base}/tenant`,
    {
      schema: {
        'x-mcp-deny': true,
        tags,
        summary: '选择租户',
        description: `tenant 初选或租户 MFA 步骤切换其他租户，${HINT}。租户不在用户可用列表中返回 400`,
        params,
        body: { type: 'object', required: ['tenantId'], properties: { tenantId: { type: 'string', description: '选择的租户 ID（来自交互详情的 tenants.list）' } } },
        response: redirect('选择成功')
      }
    },
    wrap(async (request, reply) => services.interaction.selectTenant({ request, reply, uid: request.params.uid, tenantId: request.body.tenantId }))
  );

  fastify.post(
    `${base}/mfa/send`,
    {
      schema: {
        'x-mcp-deny': true,
        tags,
        summary: '发送租户 MFA 验证码',
        description: `仅 mfa 步骤可调用，${HINT}。不传 method 时发送短信，保持原有行为。method=email 发到账号邮箱。租户只允许短信且账号没有手机号时以 access_denied 结束交互并返回 redirectTo`,
        params,
        body: { type: 'object', properties: { method: { type: 'string', enum: ['sms', 'email'], description: 'sms 短信（默认），email 邮箱验证码' } } },
        response: success('发送结果', {
          type: 'object',
          properties: {
            phoneMasked: str('脱敏手机号'),
            emailMasked: str('脱敏邮箱，method=email 时返回'),
            expiresIn: any('验证码有效期（秒）'),
            resendAfter: any('距离可以重新发送的秒数'),
            redirectTo: str('账号没有手机号、交互已结束时前端需要跳转的地址')
          }
        })
      }
    },
    wrap(async (request, reply) => services.interaction.mfaSend({ request, reply, uid: request.params.uid, method: request.body?.method }))
  );

  fastify.post(
    `${base}/mfa/verify`,
    {
      schema: {
        'x-mcp-deny': true,
        tags,
        summary: '校验租户 MFA',
        description: `仅 mfa 步骤可调用，${HINT}。不传 method 时校验短信。method 还可为 email、totp、recovery。通过后 id_token 的 amr 包含对应方式以及 mfa`,
        params,
        body: {
          type: 'object',
          required: ['code'],
          properties: {
            code: { type: 'string', description: '验证码或恢复码' },
            method: { type: 'string', enum: ['sms', 'email', 'totp', 'recovery'], description: '不传时按短信校验' }
          }
        },
        response: redirect('验证通过')
      }
    },
    wrap(async (request, reply) => services.interaction.mfaVerify({ request, reply, uid: request.params.uid, code: request.body.code, method: request.body.method }))
  );

  fastify.post(
    `${base}/confirm`,
    {
      schema: { 'x-mcp-deny': true, tags, summary: '确认授权（consent）', description: `仅 consent 步骤可调用，${HINT}。授予本次申请缺少的 scope 与资源权限`, params, response: redirect('授权成功') }
    },
    wrap(async (request, reply) => services.interaction.confirm({ request, reply, uid: request.params.uid }))
  );

  fastify.post(
    `${base}/abort`,
    {
      schema: { 'x-mcp-deny': true, tags, summary: '取消登录', description: `${HINT}。以 access_denied 结束授权流程，client 会收到错误回调`, params, response: redirect('已取消') }
    },
    wrap(async (request, reply) => services.interaction.abort({ request, reply, uid: request.params.uid }))
  );
});
