const { deriveKey } = require('../utils/crypto');
const { fillGrantFromRequest } = require('./grant-helpers');
const tokenExchange = require('./grants/token-exchange');
const { isMemberSubject } = require('../utils/member-subject');

const instantiate = (Adapter, name) => (Adapter.prototype ? new Adapter(name) : Adapter(name));

const escapeHtml = value => String(value).replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);

/**
 * 生成 oidc-provider 实例。每次密钥轮换后会重新调用本方法得到新实例。
 */
module.exports = async ({ fastify, options, identity, translator, jwks, getLocalJWKS, PayloadAdapter }) => {
  const { default: Provider, interactionPolicy, errors } = await import('oidc-provider');
  const { services } = fastify[options.name];
  const { runtime } = options;
  const { claims } = runtime;
  const t = (ctx, messageId, messageValues) => translator.t(ctx?.req?.kneOidcLocale, messageId, messageValues);

  const clientAdapter = {
    find: id => services.client.findForProvider(id),
    upsert: async () => {
      throw new Error('client 由 fastify-oidc 管理接口维护，不支持动态注册');
    },
    destroy: async () => {}
  };
  const adapters = new Map();
  const getAdapter = name => {
    if (name === 'Client') {
      return clientAdapter;
    }
    if (!adapters.has(name)) {
      adapters.set(name, instantiate(PayloadAdapter, name));
    }
    return adapters.get(name);
  };

  const resourceIncludePermissions = new Map();
  const includePermissions = resourceServer => {
    const value = resourceServer && resourceIncludePermissions.get(resourceServer.identifier());
    return typeof value === 'boolean' ? value : options.includePermissions;
  };

  const getResourceServerInfo = async (ctx, indicator, client) => {
    const allowed = client.allowed_resources || [];
    if (!allowed.includes(indicator)) {
      throw new errors.InvalidTarget(await t(ctx, 'resourceForbidden', { clientId: client.clientId, resource: indicator }));
    }
    const resourceServer = await services.resourceServer.findByIdentifier(indicator);
    if (!resourceServer) {
      throw new errors.InvalidTarget(await t(ctx, 'resourceUnavailable', { resource: indicator }));
    }
    resourceIncludePermissions.set(indicator, resourceServer.includePermissions);
    return {
      scope: resourceServer.scope || options.defaultResourceScope,
      audience: resourceServer.identifier,
      accessTokenTTL: resourceServer.accessTokenTTL || options.ttl.accessToken,
      accessTokenFormat: 'jwt',
      jwt: { sign: { alg: 'RS256' } }
    };
  };

  // 资源端因令牌没有租户拒绝时，前端带 acr_values 回来：tenant_mfa（租户 MFA 拒绝）、tenant_select（未选租户）。超管也要选租户并完成验证
  const tenantMfaStepUp = oidc =>
    String(oidc.params?.acr_values || '')
      .split(/\s+/)
      .some(value => value === 'tenant_mfa' || value === 'tenant_select');

  const tenantCheck = new interactionPolicy.Check('tenant_required', '需要选择租户', async ctx => {
    const { oidc } = ctx;
    const accountId = oidc.session.accountId;
    if (!accountId || !identity.tenantEnabled()) {
      return interactionPolicy.Check.NO_NEED_TO_PROMPT;
    }
    const sessionUid = oidc.session.uid;
    const requested = oidc.params.tenant_id ? String(oidc.params.tenant_id) : null;
    const chosen = oidc.result?.tenant?.tenantId ? String(oidc.result.tenant.tenantId) : null;
    // 子应用的 client 只考虑已开通该应用的租户
    const scope = services.app.scopeOfClient(oidc.client.clientId);
    const select = async tenantId => {
      await services.sessionTenant.set({ sessionUid, accountId, tenantId });
      return interactionPolicy.Check.NO_NEED_TO_PROMPT;
    };
    const canUse = tenantId => identity.isTenantMember(accountId, tenantId, scope);

    if (chosen && (await canUse(chosen))) {
      return select(chosen);
    }
    const current = await services.sessionTenant.get({ sessionUid });
    let currentTenantId = null;
    if (current && current.accountId === String(accountId)) {
      if (await canUse(current.tenantId)) {
        currentTenantId = current.tenantId;
      } else {
        // 会话指向已删/不可用租户：清掉，后面按可用列表重选
        await services.sessionTenant.remove({ sessionUid });
      }
    }

    if (requested) {
      if (requested === currentTenantId) {
        return interactionPolicy.Check.NO_NEED_TO_PROMPT;
      }
      if (await canUse(requested)) {
        return select(requested);
      }
      // 请求的租户无效（如子应用误传本地租户 id）但只有一个可用租户时直接进入，没得选就不弹选择页
      const { list } = await identity.listTenants(accountId, scope);
      if (list.length === 1) {
        return select(list[0].tenantId);
      }
      // 多个可选或全部失效：重新选择（列表为空则无法选，放行无租户令牌）
      if (list.length === 0) {
        return interactionPolicy.Check.NO_NEED_TO_PROMPT;
      }
      return interactionPolicy.Check.REQUEST_PROMPT;
    }
    if (currentTenantId) {
      return interactionPolicy.Check.NO_NEED_TO_PROMPT;
    }
    const { list } = await identity.listTenants(accountId, scope);
    if (list.length === 0) {
      return interactionPolicy.Check.NO_NEED_TO_PROMPT;
    }
    if (list.length === 1) {
      return select(list[0].tenantId);
    }
    // 平台超管进 admin 不强制选租户（多租户时）；进租户门户走 login-tenant / tenant_id
    // 单租户仍自动绑定；租户 MFA 交互由 mfaCheck 对「未明确进租户的超管」跳过，硬闸门在 authenticate.tenantUser
    if ((await identity.isSuperAdmin(accountId)) === true && !chosen && !requested && !tenantMfaStepUp(oidc)) {
      return interactionPolicy.Check.NO_NEED_TO_PROMPT;
    }
    return interactionPolicy.Check.REQUEST_PROMPT;
  });

  // 在 tenant 之后执行：tenantCheck 已把本次选定的租户写入 sessionTenant
  // 硬闸门在 authenticate.tenantUser；交互层仅在「明确进租户」时提示，避免超管进 admin 被残留租户误拦
  const mfaCheck = new interactionPolicy.Check('mfa_required', '需要多因素认证', async ctx => {
    const { oidc } = ctx;
    const accountId = oidc.session.accountId;
    if (!accountId || !identity.tenantEnabled()) {
      return interactionPolicy.Check.NO_NEED_TO_PROMPT;
    }
    // 本次授权刚完成验证，同一轮不再要求
    if (oidc.result?.mfa && String(oidc.result.mfa.accountId) === String(accountId)) {
      return interactionPolicy.Check.NO_NEED_TO_PROMPT;
    }
    const requested = oidc.params.tenant_id ? String(oidc.params.tenant_id) : null;
    const chosen = oidc.result?.tenant?.tenantId ? String(oidc.result.tenant.tenantId) : null;
    if (!requested && !chosen && !tenantMfaStepUp(oidc) && (await identity.isSuperAdmin(accountId)) === true) {
      return interactionPolicy.Check.NO_NEED_TO_PROMPT;
    }
    const sessionUid = oidc.session.uid;
    const current = await services.sessionTenant.get({ sessionUid });
    if (!current || current.accountId !== String(accountId) || !(await identity.isTenantMember(accountId, current.tenantId, services.app.scopeOfClient(oidc.client.clientId)))) {
      return interactionPolicy.Check.NO_NEED_TO_PROMPT;
    }
    const mfa = await identity.getTenantMfa(current.tenantId);
    // 租户已删：清会话租户，本轮跳过 MFA；下次授权由 tenantCheck 引导重选
    if (mfa.tenantMissing) {
      await services.sessionTenant.remove({ sessionUid });
      return interactionPolicy.Check.NO_NEED_TO_PROMPT;
    }
    if (!mfa.enabled) {
      return interactionPolicy.Check.NO_NEED_TO_PROMPT;
    }
    if (await services.mfa.isFresh({ sessionUid, accountId, maxAge: mfa.maxAge })) {
      return interactionPolicy.Check.NO_NEED_TO_PROMPT;
    }
    return interactionPolicy.Check.REQUEST_PROMPT;
  });

  // all：登录之后、选租户之前。admin：仅 acr_values=app_mfa 的提权授权。result 键是 appMfa，不能写成 mfa
  const appMfaCheck = new interactionPolicy.Check('app_mfa_required', '需要应用级多因素认证', async ctx => {
    const accountId = ctx.oidc.session?.accountId;
    if (!accountId) {
      return interactionPolicy.Check.NO_NEED_TO_PROMPT;
    }
    const stepUp = String(ctx.oidc.params?.acr_values || '')
      .split(/\s+/)
      .includes('app_mfa');
    const needed = await services.appMfa.needsPrompt({ accountId, sessionUid: ctx.oidc.session.uid, result: ctx.oidc.result, stepUp });
    return needed ? interactionPolicy.Check.REQUEST_PROMPT : interactionPolicy.Check.NO_NEED_TO_PROMPT;
  });

  // 带 login_provider 的授权每次都重新核实第三方身份，不沿用浏览器里已有的会话（可能是另一个人）。
  // 租户用户会话只能用于本应用自己的 client，不能登录子应用；成员停用或开关关闭后会话失效
  const thirdLoginCheck = new interactionPolicy.Check('third_login_required', '需要重新登录', 'login_required', async ctx => {
    const { oidc } = ctx;
    const provider = options.thirdLogin.enabled && oidc.params.login_provider;
    if (provider && oidc.result?.thirdLogin?.platform !== provider) {
      return interactionPolicy.Check.REQUEST_PROMPT;
    }
    const accountId = oidc.session.accountId;
    if (isMemberSubject(accountId) && (oidc.client.clientId !== runtime.clientId || !(await identity.getMember(accountId)))) {
      return interactionPolicy.Check.REQUEST_PROMPT;
    }
    return interactionPolicy.Check.NO_NEED_TO_PROMPT;
  });

  const policy = interactionPolicy.base();
  policy.get('login').checks.add(thirdLoginCheck);
  policy.add(new interactionPolicy.Prompt({ name: 'tenant', requestable: false }, ctx => ({ tenant_id: ctx.oidc.params.tenant_id }), tenantCheck), 1);
  policy.add(new interactionPolicy.Prompt({ name: 'mfa', requestable: false }, () => ({}), mfaCheck), 2);
  policy.add(new interactionPolicy.Prompt({ name: 'app_mfa', requestable: false }, () => ({}), appMfaCheck), 1);

  const ttl = options.ttl;
  const configuration = {
    adapter: getAdapter,
    jwks,
    clockTolerance: options.clockTolerance,
    cookies: {
      keys: [deriveKey(options.cookieSecret || options.keyEncryptionSecret, 'cookie').toString('base64url')]
    },
    claims: {
      // amr 归到 openid scope 才会写进 id_token，RP 据此判断本次登录是否做过 MFA（含 sms、mfa）
      openid: ['sub', 'amr'],
      profile: ['name', 'nickname', 'picture', 'gender', 'birthdate'],
      email: ['email'],
      phone: ['phone_number']
    },
    scopes: ['openid', 'offline_access', 'profile', 'email', 'phone'],
    extraParams: ['tenant_id', 'login_provider', 'login_target'],
    extraClientMetadata: {
      properties: ['skip_consent', 'allowed_resources'],
      validator(ctx, key, value) {
        if (key === 'skip_consent' && value !== undefined && typeof value !== 'boolean') {
          throw new errors.InvalidClientMetadata('skip_consent 必须是布尔值');
        }
        if (key === 'allowed_resources' && value !== undefined && !(Array.isArray(value) && value.every(item => typeof item === 'string'))) {
          throw new errors.InvalidClientMetadata('allowed_resources 必须是字符串数组');
        }
      }
    },
    features: {
      devInteractions: { enabled: false },
      resourceIndicators: {
        enabled: true,
        defaultResource: async (ctx, client, oneOf) => oneOf || (client.allowed_resources || [])[0],
        useGrantedResource: async () => true,
        getResourceServerInfo
      },
      rpInitiatedLogout: {
        enabled: true,
        logoutSource: async (ctx, form) => {
          const title = escapeHtml(await t(ctx, 'logoutPageTitle'));
          const confirm = escapeHtml(await t(ctx, 'logoutConfirm'));
          ctx.body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${title}</title></head><body>${form}<input type="hidden" name="logout" value="yes" form="op.logoutForm"/><noscript><button type="submit" form="op.logoutForm">${confirm}</button></noscript><script>document.getElementById('op.logoutForm').submit()</script></body></html>`;
        },
        postLogoutSuccessSource: async ctx => {
          const message = escapeHtml(await t(ctx, 'logoutSuccess'));
          ctx.body = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${message}</title></head><body><p>${message}</p></body></html>`;
        }
      },
      backchannelLogout: { enabled: true },
      clientCredentials: { enabled: true },
      dPoP: { enabled: true },
      revocation: { enabled: true },
      introspection: { enabled: true },
      userinfo: { enabled: true }
    },
    interactions: {
      policy,
      url: async (ctx, interaction) => `${options.prefix}/interaction/${interaction.uid}`
    },
    findAccount: identity.findAccount,
    loadExistingGrant: async ctx => {
      const { oidc } = ctx;
      const grantId = oidc.result?.consent?.grantId || oidc.session.grantIdFor(oidc.client.clientId);
      const existing = grantId && (await oidc.provider.Grant.find(grantId));
      if (existing) {
        if (oidc.client.skip_consent !== false) {
          fillGrantFromRequest(ctx, existing);
          await existing.save();
        }
        return existing;
      }
      if (oidc.client.skip_consent === false) {
        return undefined;
      }
      const grant = new oidc.provider.Grant({ clientId: oidc.client.clientId, accountId: oidc.session.accountId });
      fillGrantFromRequest(ctx, grant);
      await grant.save();
      return grant;
    },
    issueRefreshToken: async (ctx, client) => client.grantTypeAllowed('refresh_token'),
    rotateRefreshToken: () => true,
    extraTokenClaims: async (ctx, token) => {
      if (token.kind === 'ClientCredentials') {
        return { [claims.clientToken]: true };
      }
      const accountId = token.accountId;
      if (!accountId) {
        return undefined;
      }
      const extra = { [claims.issuedAtMs]: Date.now() };
      if (token.sessionUid) {
        extra[claims.sessionUid] = String(token.sessionUid);
      }
      let sid = token.sid;
      if (!sid && token.sessionUid) {
        const session = await ctx.oidc.provider.Session.findByUid(token.sessionUid);
        sid = session?.sidFor(token.clientId);
      }
      if (sid) {
        extra.sid = sid;
      }
      if (token.kneActor) {
        extra.act = { sub: token.kneActor };
      }
      let tenantId = token.kneTenantId;
      if (!tenantId && token.sessionUid) {
        tenantId = (await services.sessionTenant.get({ sessionUid: token.sessionUid }))?.tenantId;
      }
      // 资源属于子应用时：租户未开通该应用则不带租户 claims，权限只下发该应用的并去掉 apps:<code>: 前缀
      const tenantContext = await identity.getTenantContext(Object.assign({ accountId, tenantId }, services.app.scopeOfResource(token.resourceServer?.identifier())));
      if (tenantContext) {
        extra[claims.tenantId] = tenantContext.tenantId;
        extra[claims.tenantUserId] = tenantContext.tenantUserId;
        extra[claims.roles] = tenantContext.roles;
        if (includePermissions(token.resourceServer)) {
          extra[claims.permissions] = tenantContext.permissions;
        }
      }
      return extra;
    },
    ttl: {
      AccessToken: (ctx, token) => token.resourceServer?.accessTokenTTL || ttl.accessToken,
      ClientCredentials: (ctx, token) => token.resourceServer?.accessTokenTTL || ttl.accessToken,
      AuthorizationCode: () => 60,
      IdToken: () => ttl.idToken,
      RefreshToken: () => ttl.refreshToken,
      Interaction: () => ttl.interaction,
      Session: () => ttl.session,
      Grant: () => ttl.grant
    },
    fetch: (url, init) => {
      const { allowPrivateFetch } = options;
      if (allowPrivateFetch === true || (typeof allowPrivateFetch === 'function' && allowPrivateFetch(new URL(url)))) {
        delete init.dispatcher;
      }
      return globalThis.fetch(url, init);
    },
    // 浏览器授权失败（如 interaction 过期）时不要吐 JSON；跳 SPA 回调页由前端引导重新登录。
    // 纯 API 客户端（Accept 只要 JSON、不要 HTML）仍返回 JSON。
    // 发现文档声明 authorization_response_iss_parameter_supported 时，错误回调也须带 iss，否则 oauth 客户端报 iss missing。
    renderError: async (ctx, out) => {
      const accept = String(ctx.get('accept') || '');
      const wantsJson = accept.includes('application/json') && !accept.includes('text/html');
      if (wantsJson) {
        ctx.type = 'json';
        ctx.body = out;
        return;
      }
      const params = new URLSearchParams();
      if (out.error) {
        params.set('error', out.error);
      }
      if (out.error_description) {
        params.set('error_description', out.error_description);
      }
      if (out.state) {
        params.set('state', out.state);
      }
      params.set('iss', runtime.issuer);
      const path = options.errorRedirectPath || '/oidc-callback';
      const target = new URL(path, `${runtime.issuerOrigin}/`);
      target.search = params.toString();
      ctx.status = 303;
      ctx.redirect(target.toString());
    }
  };

  const provider = new Provider(runtime.issuer, configuration);
  provider.proxy = options.trustProxy;

  provider.registerGrantType(
    tokenExchange.GRANT_TYPE,
    tokenExchange.createTokenExchangeHandler({
      errors,
      t,
      options,
      identity,
      getResourceServerInfo,
      getLocalJWKS,
      isRevoked: payload => fastify[options.name].revocation.isRevoked(payload)
    }),
    tokenExchange.PARAMETERS
  );

  provider.on('end_session.success', async ctx => {
    const session = ctx.oidc.session;
    if (!session) {
      return;
    }
    try {
      for (const clientId of Object.keys(session.authorizations || {})) {
        const sid = session.sidFor(clientId);
        if (sid) {
          await fastify[options.name].revocation.revokeSession(sid);
        }
      }
      if (!(await getAdapter('Session').findByUid(session.uid))) {
        await services.sessionTenant.remove({ sessionUid: session.uid });
        // 通过态按会话：会话销毁后清本会话 MFA 记录，避免残留
        await services.mfa.removeSession({ sessionUid: session.uid });
        await services.appMfa.removeSession({ sessionUid: session.uid });
      }
    } catch (e) {
      fastify.log.warn({ err: e }, 'fastify-oidc: 登出后清理会话失败');
    }
  });

  provider.on('server_error', (ctx, err) => {
    fastify.log.error({ err }, 'fastify-oidc: provider server_error');
  });

  return { provider, getAdapter, errors };
};
