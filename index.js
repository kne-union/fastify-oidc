const fp = require('fastify-plugin');
const path = require('node:path');
const { pickBy } = require('lodash');
const resolveOptions = require('./libs/utils/resolve-options');
const createIdp = require('./libs/idp');
const mount = require('./libs/idp/mount');
const createRevocation = require('./libs/resource/revocation');
const createDPoP = require('./libs/resource/dpop');
const createVerifier = require('./libs/resource/verify-token');
const createServiceClient = require('./libs/resource/service-client');
const createUserMirror = require('./libs/resource/user-mirror');
const createAuthenticate = require('./libs/resource/authenticate');
const createTenantSync = require('./libs/resource/tenant-sync');
const createAppRegistry = require('./libs/resource/app-registry');
const createRemoteTenant = require('./libs/resource/remote-tenant');
const { createPlatformsRegistry } = require('./libs/utils/platforms');
const createPlatformContexts = require('./libs/resource/platform-context');
const { createPlatformAssertionSigner, createPlatformAssertionVerifier, createMemoryJtiStore } = require('./libs/utils/platform-assertion');
const { locale, createTranslator } = require('./libs/utils/intl');
const { createMemberSubject } = require('./libs/utils/member-subject');

const DAY = 24 * 60 * 60;
const INSECURE_SECRET = 'fastify-oidc-insecure-key-secret';

module.exports = fp(
  async (fastify, options) => {
    const env = process.env;
    options = Object.assign(
      {
        name: 'oidc',
        prefix: '/api/oidc',
        dbTableNamePrefix: 't_',
        mode: env.AUTH_MODE || 'standalone',
        isMain: env.OIDC_IS_MAIN === 'true',
        origin: env.ORIGIN,
        issuer: env.OIDC_ISSUER,
        mountPath: '/oidc',
        audience: env.OIDC_AUDIENCE,
        clientId: env.OIDC_CLIENT_ID,
        claimNamespace: null,
        keyEncryptionSecret: env.OIDC_KEY_SECRET,
        cookieSecret: env.OIDC_COOKIE_SECRET,
        trustProxy: true,
        allowPrivateFetch: false,
        adapter: null,
        clockTolerance: 5,
        retiredKeyTTL: 2 * DAY,
        keyReloadInterval: 60,
        cleanupInterval: 60 * 60,
        interactionPage: '/oidc-interaction',
        callbackPath: '/oidc-callback',
        legacyToken: true,
        tenantSource: null,
        tenantUserContextName: 'tenantUserInfo',
        requireDPoP: false,
        includePermissions: false,
        defaultResourceScope: 'api',
        accountNamespace: 'account',
        tenantNamespace: 'tenant',
        intlNamespace: 'intl',
        fileNamespace: 'fileManager',
        clients: [],
        resourceServers: [],
        /** central 多平台：初始 platforms[]，也可运行时 platforms.setAll / upsert */
        platforms: [],
        seedSelf: true,
        selfClient: {},
        serviceScopes: ['user:read', 'tenant:read', 'app:register', 'tenant:sync'],
        userMirrorTTL: 10 * 60,
        tenant: null,
        app: null,
        appPermissionPrefix: 'apps',
        appCenterName: '应用中心',
        appRegisterRetryMax: 5 * 60,
        tenantProxy: false,
        tenantSyncTTL: 10 * 60,
        tenantSyncPageSize: 200,
        tenantSyncDebounce: 1000,
        tenantSyncTimeout: 10 * 1000,
        tenantSyncTokenTTL: 5 * 60,
        revocationStore: null,
        dpopReplayStore: null,
        getAuthenticate: type => {
          const { authenticate } = fastify[options.name];
          if (/:manage$/.test(type)) {
            return [authenticate.user, authenticate.admin];
          }
          return [authenticate.user];
        }
      },
      options
    );
    options.ttl = Object.assign({ accessToken: 10 * 60, idToken: 60 * 60, refreshToken: 14 * DAY, interaction: 10 * 60, session: 14 * DAY, grant: 14 * DAY }, options.ttl);
    options.mfa = Object.assign({ codeTTL: 5 * 60, maxAttempts: 5, resendInterval: 60, smsType: 6 }, options.mfa);
    const appMfaMethods = ['sms', 'email', 'totp', 'webauthn'];
    const appMfaInput = options.appMfa || {};
    const parseAppMfaMethods = value => {
      if (value === undefined || value === null || value === '') {
        return appMfaMethods.slice();
      }
      const source = Array.isArray(value) ? value : String(value).split(',');
      return [...new Set(source.map(item => String(item).trim()).filter(item => appMfaMethods.includes(item)))];
    };
    const parseAppMfaMaxAge = value => {
      const number = Number(value);
      // 0、空、非法都用默认 24 小时。有效期只表示距上次验证多久后要再验，不是「每次登录」或「每次授权」
      if (!Number.isFinite(number) || number <= 0) {
        return 86400;
      }
      return Math.floor(number);
    };
    const audience = appMfaInput.audience !== undefined ? appMfaInput.audience : env.OIDC_APP_MFA;
    options.appMfa = {
      audience: ['off', 'admin', 'all'].includes(audience) ? audience : 'off',
      methods: parseAppMfaMethods(appMfaInput.methods !== undefined ? appMfaInput.methods : env.OIDC_APP_MFA_METHODS),
      maxAge: parseAppMfaMaxAge(appMfaInput.maxAge !== undefined ? appMfaInput.maxAge : env.OIDC_APP_MFA_MAX_AGE),
      issuer: appMfaInput.issuer || env.OIDC_APP_MFA_ISSUER || env.OIDC_APP_NAME || options.selfClient?.clientName || 'OIDC',
      image: appMfaInput.image || env.OIDC_APP_MFA_IMAGE || '',
      emailType: Number.isInteger(appMfaInput.emailType) ? appMfaInput.emailType : 7
    };
    // 第三方登录（企业微信 / 钉钉 / 北森）以租户用户身份建立 OIDC 会话，默认关闭
    options.thirdLogin = Object.assign({ enabled: env.OIDC_THIRD_LOGIN === 'true' }, options.thirdLogin);
    options.serviceClient = Object.assign({ clientId: env.OIDC_SERVICE_CLIENT_ID, clientSecret: env.OIDC_SERVICE_CLIENT_SECRET }, options.serviceClient);
    // 代码里的 app 作默认值（如 tenantMode），部署时宿主注入的环境变量优先；最终没有 code 视为未作为子应用部署
    const envApp = pickBy({ code: env.OIDC_APP_CODE, name: env.OIDC_APP_NAME, tenantMode: env.OIDC_APP_TENANT_MODE, tenantSyncUri: env.OIDC_APP_TENANT_SYNC_URI });
    const app = Object.assign({}, options.app, envApp);
    options.app = app.code ? app : null;
    options.runtime = resolveOptions(options);
    const { runtime } = options;
    // 显式传入 tenant（对象或 getter）开启应用中心 / 子应用租户；不传时回退 fastify[tenantNamespace]，保持兼容
    const tenantOption = options.tenant;
    options.getTenant = typeof tenantOption === 'function' ? tenantOption : () => tenantOption || fastify[options.tenantNamespace];

    if (runtime.idpEnabled && !options.keyEncryptionSecret) {
      fastify.log.warn('fastify-oidc: 未配置 keyEncryptionSecret（环境变量 OIDC_KEY_SECRET），正在使用不安全的默认值，生产环境必须配置');
      options.keyEncryptionSecret = INSECURE_SECRET;
    }

    if (!fastify.hasRequestDecorator('user')) {
      fastify.decorateRequest('user', null);
    }

    // 第三方登录回跳地址要缩短。宿主已有 fastify.shorten 就复用；否则用自己的 name 注册，避免占住模型名 shorten
    if (runtime.idpEnabled) {
      const hostShortenReady = fastify.hasDecorator('shorten') && fastify.shorten?.services?.sign && fastify.shorten?.services?.decode;
      const ownShortenReady = fastify.hasDecorator('oidc-shorten') && fastify['oidc-shorten']?.services?.sign && fastify['oidc-shorten']?.services?.decode;
      if (!hostShortenReady && !ownShortenReady) {
        await fastify.register(require('@kne/fastify-shorten'), {
          name: 'oidc-shorten',
          dbTableNamePrefix: `${options.dbTableNamePrefix}oidc_`,
          enableHttp: false
        });
      }
    }

    const translator = createTranslator({ fastify, options });
    const idp = runtime.idpEnabled ? createIdp({ fastify, options, translator }) : null;
    const revocation = createRevocation({
      store: options.revocationStore,
      ttl: Math.max(options.ttl.accessToken, options.ttl.idToken) + options.clockTolerance,
      issuedAtMsClaim: runtime.claims.issuedAtMs
    });
    const platforms = createPlatformsRegistry({ initial: options.platforms || [] });
    const verifier = createVerifier({
      options,
      getLocalJWKS: idp ? () => idp.getLocalJWKS() : null,
      getPlatforms: () => platforms.getAll()
    });
    let readyPromise = Promise.resolve();
    const platformAssertion = idp
      ? createPlatformAssertionSigner({
          issuer: runtime.issuer,
          clockTolerance: options.clockTolerance,
          getPrivateJwk: async () => {
            await readyPromise;
            return idp.getSigningJwk();
          }
        })
      : createPlatformAssertionVerifier({ clockTolerance: options.clockTolerance, jtiStore: createMemoryJtiStore() });
    const serviceClient = createServiceClient({ options });
    const userMirror = createUserMirror({ fastify, options, serviceClient });
    const dpop = createDPoP({ clockTolerance: options.clockTolerance, replayStore: options.dpopReplayStore });
    const tenantSync = runtime.tenantRole === 'independent' ? createTenantSync({ fastify, options, serviceClient, userMirror }) : null;
    const appRegistry = runtime.app ? createAppRegistry({ fastify, options, serviceClient }) : null;
    const remoteTenant = runtime.tenantRole === 'client' ? createRemoteTenant({ serviceClient }) : null;
    // standalone 与主平台配对后，按令牌 iss 用对应平台的服务凭据镜像用户、同步租户
    const platformContexts = runtime.idpEnabled ? createPlatformContexts({ fastify, options, platforms }) : null;
    const authenticate = createAuthenticate({ fastify, options, verifier, dpop, revocation, userMirror, serviceClient, tenantSync, platformContexts, translator });

    if (appRegistry) {
      fastify.addHook('onReady', async () => {
        appRegistry.start();
      });
      fastify.addHook('onClose', async () => appRegistry.stop());
    }
    if (tenantSync) {
      fastify.addHook('onClose', async () => tenantSync.close());
    }
    if (platformContexts) {
      fastify.addHook('onClose', async () => platformContexts.close());
    }

    const modules = [];
    if (runtime.idpEnabled) {
      modules.push([
        'models',
        await fastify.sequelize.addModels(path.resolve(__dirname, './libs/models'), {
          prefix: options.dbTableNamePrefix,
          modelPrefix: options.name
        })
      ]);
    }

    if (idp) {
      readyPromise = fastify.sequelize.syncPromise.then(() => idp.init());
      readyPromise.catch(err => fastify.log.error({ err }, 'fastify-oidc: IdP 初始化失败'));
      fastify.addHook('onClose', async () => idp.close());
      fastify.register(mount, { idp, mountPath: runtime.mountPath, translator });
    }

    fastify.register(require('@kne/fastify-namespace'), {
      options,
      name: options.name,
      modules: [
        ...modules,
        ['locale', locale],
        ['translator', translator],
        ['idp', idp],
        ['revocation', revocation],
        ['verifier', verifier],
        ['platforms', platforms],
        ['platformAssertion', platformAssertion],
        ['serviceClient', serviceClient],
        ['userMirror', userMirror],
        ['tenantSync', tenantSync],
        ['platformContexts', platformContexts],
        ['appRegistry', appRegistry],
        ['tenant', remoteTenant],
        ['authenticate', authenticate],
        ['whenReady', () => readyPromise],
        [
          'onPermissionChange',
          async ({ tenantId, userIds = [], tenantUserIds = [], logout = false } = {}) => {
            if (!idp) {
              return;
            }
            await readyPromise;
            const memberSubjects = options.thirdLogin.enabled && tenantId ? tenantUserIds.map(tenantUserId => createMemberSubject({ tenantId, tenantUserId })) : [];
            for (const subject of [...userIds, ...memberSubjects]) {
              await fastify[options.name].services.grant.revokeByAccount(subject, { logout });
            }
          }
        ],
        ['services', path.resolve(__dirname, './libs/services')],
        ['controllers', path.resolve(__dirname, './libs/controllers')]
      ]
    });
  },
  {
    name: 'fastify-oidc'
  }
);

module.exports.AUTH_ACTION_CODES = require('./libs/utils/error-codes').AUTH_ACTION_CODES;
