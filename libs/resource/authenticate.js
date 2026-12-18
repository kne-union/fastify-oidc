const httpErrors = require('http-errors');
const { normalizeClaims, normalizeLegacy } = require('./normalize-user');
const { createError } = require('../utils/intl');

const { Unauthorized, Forbidden } = httpErrors;

const parseAuthorization = value => {
  const index = value.indexOf(' ');
  const scheme = value.slice(0, index).toLowerCase();
  const token = value.slice(index + 1).trim();
  if (!['bearer', 'dpop'].includes(scheme) || !token) {
    return null;
  }
  return { scheme, token };
};

const isEventStream = request => String(request.headers.accept || '').includes('text/event-stream');

// 原生 EventSource 无法设置请求头，SSE 请求允许从 query 读取 Authorization / DPoP
const extractToken = request => {
  const header = request.headers.authorization;
  if (header) {
    return parseAuthorization(header);
  }
  if (!isEventStream(request)) {
    return null;
  }
  const query = request.query || {};
  const value = query.Authorization || query.authorization;
  const extracted = typeof value === 'string' ? parseAuthorization(value) : null;
  if (!extracted) {
    return null;
  }
  return Object.assign(extracted, { proof: query.DPoP || query.dpop });
};

/**
 * 与 fastify.account.authenticate 同形的认证中间件：
 * 填充 request.user（统一结构）以及兼容字段 request.userInfo / request.authenticatePayload / request.tenantUserInfo
 */
module.exports = ({ fastify, options, verifier, dpop, revocation, userMirror, serviceClient, tenantSync, platformContexts, translator }) => {
  const { runtime } = options;
  const account = () => fastify[options.accountNamespace];
  const tenant = () => options.getTenant();
  const independent = runtime.tenantRole === 'independent';

  const tenantSource = () => {
    if (options.tenantSource) {
      return options.tenantSource;
    }
    if (runtime.tenantRole === 'client') {
      return 'remote';
    }
    return (runtime.idpEnabled || independent) && tenant() ? 'local' : 'claims';
  };

  // independent：token 里是宿主租户，换成本地托管租户；当前租户交给本地 fastify-tenant 的默认租户决定
  const resolveIndependentTenant = async normalized => {
    normalized.hostTenantId = normalized.tenantId;
    normalized.tenantId = null;
    if (normalized.hostTenantId) {
      try {
        normalized.localTenantId = await tenantSync.ensureFresh(normalized.hostTenantId);
      } catch (err) {
        fastify.log.warn({ err, hostTenantId: normalized.hostTenantId }, 'fastify-oidc: 解析宿主租户对应的本地租户失败');
      }
    }
  };

  // standalone 已配对平台签发的令牌：宿主租户换成本地托管租户，下游 fastify-tenant 按本地租户 id 读成员与权限
  const resolvePlatformTenant = async (normalized, context) => {
    normalized.platformIssuer = context.issuer;
    normalized.hostTenantId = normalized.tenantId;
    normalized.tenantId = null;
    if (normalized.hostTenantId && context.tenantSync) {
      try {
        normalized.tenantId = await context.tenantSync.ensureFresh(normalized.hostTenantId);
      } catch (err) {
        fastify.log.warn({ err, issuer: context.issuer, hostTenantId: normalized.hostTenantId }, 'fastify-oidc: 解析平台租户对应的本地租户失败');
      }
    }
  };

  const getRequestUrl = request => (options.getRequestUrl ? options.getRequestUrl(request) : `${runtime.origin}${request.raw.url}`);

  const verifyRequest = async (request, { audience } = {}) => {
    const extracted = extractToken(request);
    if (!extracted) {
      return null;
    }
    let payload;
    try {
      payload = await verifier.verifyAccessToken(extracted.token, audience ? { audience } : undefined);
    } catch (e) {
      throw createError(Unauthorized, 'authenticationFailed');
    }
    if (payload.cnf?.jkt) {
      if (extracted.scheme !== 'dpop') {
        throw createError(Unauthorized, 'dpopSchemeRequired');
      }
      try {
        await dpop.verify({
          proof: extracted.proof || request.headers.dpop,
          method: request.method,
          url: getRequestUrl(request),
          accessToken: extracted.token,
          jkt: payload.cnf.jkt
        });
      } catch (e) {
        throw createError(Unauthorized, e.messageId || 'dpopInvalid');
      }
    } else if (extracted.scheme === 'dpop') {
      throw createError(Unauthorized, 'tokenNotDPoPBound');
    } else if (options.requireDPoP) {
      throw createError(Unauthorized, 'dpopRequired');
    }
    if (await revocation.isRevoked(payload)) {
      throw createError(Unauthorized, 'tokenRevoked');
    }
    return payload;
  };

  const resolveUserInfo = async userId => {
    if (!account()) {
      return { id: userId };
    }
    if (runtime.idpEnabled) {
      return account().services.user.getUser({ id: userId });
    }
    return userMirror.ensure(userId);
  };

  const requireAppMfaFresh = async accountId => {
    if (!accountId) {
      throw createError(Forbidden, 'appMfaRequired');
    }
    const check = fastify[options.name].services.appMfa?.isFresh;
    if (typeof check !== 'function') {
      return;
    }
    if (!(await check({ accountId }))) {
      throw createError(Forbidden, 'appMfaRequired');
    }
  };

  const user = async request => {
    const payload = await verifyRequest(request);
    if (!payload) {
      if (options.legacyToken && account()) {
        const { tokenUser, user: accountUser } = account().authenticate;
        await (tokenUser || accountUser)(request);
        request.user = normalizeLegacy(request);
        return;
      }
      throw createError(Unauthorized, 'accessTokenMissing');
    }
    const platformContext = runtime.idpEnabled && platformContexts ? platformContexts.forIssuer(payload.iss) : null;
    const normalized = normalizeClaims(payload, platformContext ? platformContext.claims : runtime.claims);
    if (normalized.isClient) {
      throw createError(Unauthorized, 'userTokenRequired');
    }
    if (independent) {
      await resolveIndependentTenant(normalized);
    } else if (platformContext) {
      await resolvePlatformTenant(normalized, platformContext);
    }
    request.user = normalized;
    request.authenticatePayload = { id: normalized.userId, tenantId: normalized.tenantId };
    request.userInfo = platformContext && account() ? await platformContext.userMirror.ensure(normalized.userId) : await resolveUserInfo(normalized.userId);
    request.appName = request.headers['x-app-name'];
    // 应用级 MFA=all：用户类接口（含 userInfo）未完成则拒绝
    if (options.appMfa?.audience === 'all') {
      await requireAppMfaFresh(normalized.userId || request.userInfo?.id);
    }
  };

  const getIndependentTenantUser = async currentUser => {
    const { services } = tenant();
    try {
      return await services.user.getTenantUserInfo({ id: currentUser.userId });
    } catch (e) {
      if (!currentUser.localTenantId) {
        throw e;
      }
      return services.user.getTenantUserInfo({ id: currentUser.userId, tenantId: currentUser.localTenantId });
    }
  };

  const buildTenantUserFromClaims = currentUser => ({
    id: currentUser.tenantUserId,
    tenantId: currentUser.tenantId,
    userId: currentUser.userId,
    status: 'open',
    roles: currentUser.roles,
    roleDetails: currentUser.roles.map(code => ({ code })),
    permissions: currentUser.permissions || [],
    tenant: { id: currentUser.tenantId, status: 'open' }
  });

  const requireTenantMfaFresh = async ({ accountId, tenantId }) => {
    const identity = fastify[options.name].idp?.identity;
    const mfaService = fastify[options.name].services?.mfa;
    if (!identity || typeof identity.getTenantMfa !== 'function' || typeof mfaService?.isFresh !== 'function') {
      return;
    }
    const mfa = await identity.getTenantMfa(tenantId);
    if (!mfa?.enabled) {
      return;
    }
    if (!(await mfaService.isFresh({ accountId, maxAge: mfa.maxAge }))) {
      throw createError(Forbidden, 'mfaRequired');
    }
  };

  const tenantUser = async request => {
    const contextName = options.tenantUserContextName;
    if (request[contextName]) {
      return;
    }
    if (!request.user) {
      throw createError(Unauthorized, 'userNotAuthenticated');
    }
    if (request.user.legacy && tenant()) {
      await tenant().authenticate.tenantUser(request);
      return;
    }
    if (independent && !options.tenantSource) {
      const info = await getIndependentTenantUser(request.user);
      request[contextName] = info;
      request.user.tenantId = info?.tenantId ? String(info.tenantId) : null;
      if (request.user.tenantId) {
        await requireTenantMfaFresh({ accountId: request.user.userId, tenantId: request.user.tenantId });
      }
      return;
    }
    if (!request.user.tenantId) {
      throw createError(Forbidden, 'tenantNotSelected');
    }
    await requireTenantMfaFresh({ accountId: request.user.userId, tenantId: request.user.tenantId });
    const source = tenantSource();
    if (source === 'local') {
      request[contextName] = await tenant().services.user.getTenantUserInfo({ id: request.user.userId, tenantId: request.user.tenantId });
      return;
    }
    if (source === 'remote') {
      request[contextName] = await serviceClient.getTenantUser({ userId: request.user.userId, tenantId: request.user.tenantId });
      return;
    }
    request[contextName] = buildTenantUserFromClaims(request.user);
  };

  const admin = async request => {
    if (!account()) {
      throw createError(Forbidden, 'accountPluginMissing');
    }
    await account().authenticate.admin(request);
  };

  const appMfaForAdmin = () => ['admin', 'all'].includes(options.appMfa?.audience);

  // 业务里的超管接口直接调用 account.authenticate.admin，不经过 oidc.authenticate.admin
  const accountAdmin = account()?.authenticate;
  if (accountAdmin?.admin && !accountAdmin.admin.kneAppMfa) {
    const originalAdmin = accountAdmin.admin;
    const guardedAdmin = async request => {
      await originalAdmin(request);
      if (!appMfaForAdmin()) {
        return;
      }
      await requireAppMfaFresh(request.user?.userId || request.userInfo?.id);
    };
    guardedAdmin.kneAppMfa = true;
    accountAdmin.admin = guardedAdmin;
  }

  // 账号插件的超管路由在 oidc 加载前就捕获了原来的 admin 函数，改属性拦不到。
  // 那些路由在请求时仍会调用 services.admin.checkIsSuperAdmin。
  const adminServices = account()?.services?.admin;
  if (adminServices?.checkIsSuperAdmin && !adminServices.checkIsSuperAdmin.kneAppMfa) {
    const originalCheck = adminServices.checkIsSuperAdmin.bind(adminServices);
    const guardedCheck = async user => {
      const isAdmin = await originalCheck(user);
      if (isAdmin !== true || !appMfaForAdmin()) {
        return isAdmin;
      }
      const accountId = user?.id || user?.userId;
      await requireAppMfaFresh(accountId);
      return isAdmin;
    };
    guardedCheck.kneAppMfa = true;
    guardedCheck.kneAppMfaOriginal = originalCheck;
    adminServices.checkIsSuperAdmin = guardedCheck;
  }

  const scope =
    (...required) =>
    async request => {
      const granted = new Set(request.user?.scope || []);
      const missing = required.filter(item => !granted.has(item));
      if (missing.length) {
        throw createError(Forbidden, 'scopeMissing', { scopes: missing.join(' ') });
      }
    };

  const permission =
    (...codes) =>
    async request => {
      let permissions = request.user?.permissions;
      if (tenantSource() !== 'claims' || !permissions) {
        await tenantUser(request);
        const info = request[options.tenantUserContextName];
        permissions = (info && typeof info.get === 'function' ? info.get('permissions') : info?.permissions) || [];
      }
      const missing = codes.filter(code => !permissions.includes(code));
      if (missing.length) {
        throw createError(Forbidden, 'permissionMissing', { permissions: missing.join(', ') });
      }
    };

  const client =
    (...scopes) =>
    async request => {
      const payload = await verifyRequest(request, { audience: runtime.serviceAudience });
      if (!payload) {
        throw createError(Unauthorized, 'accessTokenMissing');
      }
      const normalized = normalizeClaims(payload, runtime.claims);
      if (!normalized.isClient) {
        throw createError(Unauthorized, 'clientTokenRequired');
      }
      request.user = normalized;
      await scope(...scopes)(request);
    };

  const { wrap } = translator;
  return {
    user: wrap(user),
    tenantUser: wrap(tenantUser),
    admin: wrap(admin),
    scope: (...args) => wrap(scope(...args)),
    permission: (...args) => wrap(permission(...args)),
    client: (...args) => wrap(client(...args))
  };
};

module.exports.extractToken = extractToken;
