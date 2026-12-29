const { expect } = require('chai');
const { createApp } = require('./support/app');
const { createBrowser, discover, login, decodeJwt, getJson } = require('./support/http');
const { decodeBase32, hotp, currentStep } = require('../libs/utils/totp');

const USERS = [
  { id: '2001', nickname: '张三', email: 'zhangsan@test.com', phone: '13800138000', password: 'pwd-1' },
  { id: '2002', nickname: '管理员', email: 'admin@test.com', phone: '13800138001', password: 'pwd-2', isSuperAdmin: true }
];

const MEMBERSHIPS = {
  2001: [
    { id: 'tu-a', tenantId: 'tenant-a', name: '租户 A' },
    { id: 'tu-b', tenantId: 'tenant-b', name: '租户 B' }
  ],
  2002: [
    { id: 'tu-c', tenantId: 'tenant-a', name: '租户 A' },
    { id: 'tu-d', tenantId: 'tenant-b', name: '租户 B' }
  ]
};

const codeFor = secret => hotp(decodeBase32(secret), currentStep());

describe('@kne/fastify-oidc 应用级 MFA', function () {
  this.timeout(30000);

  const boot = async appMfa => {
    const tenantMfa = {};
    const app = await createApp({
      users: USERS,
      tenant: { options: { memberships: MEMBERSHIPS, mfa: tenantMfa } },
      oidc: { appMfa }
    });
    const as = await discover(`${app.origin}/oidc`);
    return { app, as, tenantMfa, clientId: 'oidc-spa', redirectUri: `${app.origin}/oidc-callback`, audience: `${app.origin}/api` };
  };

  const run = async (ctx, { browser = createBrowser(), credentials, tenantId, extra, onStep } = {}) => {
    const steps = [];
    const tokens = await login({
      as: ctx.as,
      browser,
      clientId: ctx.clientId,
      redirectUri: ctx.redirectUri,
      resource: ctx.audience,
      extra,
      onInteraction: async uid => {
        const base = `${ctx.app.origin}/api/oidc/interaction/${uid}`;
        const details = await (await browser.request(`${base}/details`)).json();
        steps.push(details.prompt.name);
        if (details.prompt.name === 'login') {
          return (await browser.json(`${base}/login`, credentials)).redirectTo;
        }
        if (details.prompt.name === 'tenant') {
          return (await browser.json(`${base}/tenant`, { tenantId })).redirectTo;
        }
        if (details.prompt.name === 'app_mfa' || details.prompt.name === 'mfa') {
          return onStep(base, details, browser);
        }
        if (details.prompt.name === 'consent') {
          return (await browser.json(`${base}/confirm`)).redirectTo;
        }
        throw new Error(`unexpected prompt ${details.prompt.name}`);
      }
    });
    return { tokens, browser, steps };
  };

  it('默认关闭，不出现 app_mfa', async () => {
    const ctx = await boot();
    try {
      const { steps } = await run(ctx, { credentials: { email: 'zhangsan@test.com', password: 'pwd-1' }, tenantId: 'tenant-a' });
      expect(steps).to.deep.equal(['login', 'tenant']);
    } finally {
      await ctx.app.fastify.close();
    }
  });

  it('全部用户开启后，短信验证发生在选租户之前，amr 带 app_mfa', async () => {
    const ctx = await boot({ audience: 'all', methods: ['sms'], maxAge: 86400 });
    try {
      const credentials = { email: 'zhangsan@test.com', password: 'pwd-1' };
      const first = await run(ctx, {
        credentials,
        tenantId: 'tenant-b',
        onStep: async (base, details, browser) => {
          expect(details.prompt.name).to.equal('app_mfa');
          expect(details.appMfa.methods).to.deep.equal(['sms']);
          const sent = await browser.json(`${base}/app-mfa/send`);
          expect(sent.phoneMasked).to.equal('138****8000');
          expect(ctx.app.fastify.account.sentCodes.at(-1)).to.include({ name: '13800138000', type: 6 });
          return (await browser.json(`${base}/app-mfa/verify`, { code: ctx.app.fastify.account.sentCodes.at(-1).code })).redirectTo;
        }
      });
      expect(first.steps).to.deep.equal(['login', 'app_mfa', 'tenant']);
      expect(decodeJwt(first.tokens.id_token).amr).to.deep.equal(['pwd', 'sms', 'app_mfa']);

      const again = await run(ctx, { browser: first.browser, credentials, tenantId: 'tenant-a', extra: { tenant_id: 'tenant-a' } });
      expect(again.steps).to.deep.equal([]);
    } finally {
      await ctx.app.fastify.close();
    }
  });

  it('退出后新会话须重新完成应用级 MFA（通过态按会话，不跨设备/会话）', async () => {
    const ctx = await boot({ audience: 'all', methods: ['sms'], maxAge: 86400 });
    try {
      const credentials = { email: 'zhangsan@test.com', password: 'pwd-1' };
      const pass = async browser =>
        run(ctx, {
          browser,
          credentials,
          tenantId: 'tenant-a',
          onStep: async (base, details, current) => {
            await current.json(`${base}/app-mfa/send`);
            return (await current.json(`${base}/app-mfa/verify`, { code: ctx.app.fastify.account.sentCodes.at(-1).code })).redirectTo;
          }
        });
      const first = await pass();
      expect(first.steps).to.include('app_mfa');

      const endUrl = new URL(ctx.as.end_session_endpoint);
      endUrl.searchParams.set('id_token_hint', first.tokens.id_token);
      endUrl.searchParams.set('post_logout_redirect_uri', `${ctx.app.origin}/`);
      const page = await (await first.browser.request(endUrl.toString())).text();
      const action = page.match(/action="([^"]+)"/)[1];
      const xsrf = page.match(/name="xsrf" value="([^"]+)"/)[1];
      const confirm = await first.browser.request(new URL(action, endUrl).toString(), {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ xsrf, logout: 'yes' }).toString()
      });
      expect(confirm.status).to.equal(303);

      const second = await pass(first.browser);
      expect(second.steps).to.include('app_mfa');
      expect(second.steps).to.include('login');
    } finally {
      await ctx.app.fastify.close();
    }
  });

  it('另一浏览器（新 OIDC 会话）不能复用本账号已通过的应用级 MFA', async () => {
    const ctx = await boot({ audience: 'all', methods: ['sms'], maxAge: 86400 });
    try {
      const credentials = { email: 'zhangsan@test.com', password: 'pwd-1' };
      const pass = async browser =>
        run(ctx, {
          browser,
          credentials,
          tenantId: 'tenant-a',
          onStep: async (base, details, current) => {
            await current.json(`${base}/app-mfa/send`);
            return (await current.json(`${base}/app-mfa/verify`, { code: ctx.app.fastify.account.sentCodes.at(-1).code })).redirectTo;
          }
        });
      const first = await pass();
      expect(first.steps).to.include('app_mfa');
      const second = await pass(createBrowser());
      expect(second.steps).to.include('login');
      expect(second.steps).to.include('app_mfa');
    } finally {
      await ctx.app.fastify.close();
    }
  });

  const expireAppMfa = (ctx, accountId) =>
    ctx.app.fastify.oidc.models.sessionAppMfa.update({ verifiedAt: new Date(Date.now() - 10 * 86400 * 1000) }, { where: { accountId: String(accountId) } });

  it('maxAge 为 0 时按默认 24 小时，未过期不再验证', async () => {
    const ctx = await boot({ audience: 'all', methods: ['sms'], maxAge: 0 });
    try {
      const credentials = { email: 'zhangsan@test.com', password: 'pwd-1' };
      const pass = async browser =>
        run(ctx, {
          browser,
          credentials,
          tenantId: 'tenant-a',
          onStep: async (base, details, current) => {
            await current.json(`${base}/app-mfa/send`);
            return (await current.json(`${base}/app-mfa/verify`, { code: ctx.app.fastify.account.sentCodes.at(-1).code })).redirectTo;
          }
        });
      const first = await pass();
      expect(first.steps).to.include('app_mfa');
      const second = await pass(first.browser);
      expect(second.steps).to.not.include('app_mfa');
    } finally {
      await ctx.app.fastify.close();
    }
  });

  it('超过 maxAge 后即使没有退出也要重新验证', async () => {
    const ctx = await boot({ audience: 'all', methods: ['sms'], maxAge: 60 });
    try {
      const credentials = { email: 'zhangsan@test.com', password: 'pwd-1' };
      const pass = async browser =>
        run(ctx, {
          browser,
          credentials,
          tenantId: 'tenant-a',
          onStep: async (base, details, current) => {
            await current.json(`${base}/app-mfa/send`);
            return (await current.json(`${base}/app-mfa/verify`, { code: ctx.app.fastify.account.sentCodes.at(-1).code })).redirectTo;
          }
        });
      const first = await pass();
      expect(first.steps).to.include('app_mfa');
      await expireAppMfa(ctx, '2001');
      const second = await pass(first.browser);
      expect(second.steps).to.include('app_mfa');
    } finally {
      await ctx.app.fastify.close();
    }
  });

  it('admin 不在进租户时验证，调用超管接口时才要求', async () => {
    const ctx = await boot({ audience: 'admin', methods: ['email'], maxAge: 86400 });
    try {
      const normal = await run(ctx, { credentials: { email: 'zhangsan@test.com', password: 'pwd-1' }, tenantId: 'tenant-a' });
      expect(normal.steps).to.deep.equal(['login', 'tenant']);
      const admin = await run(ctx, { credentials: { email: 'admin@test.com', password: 'pwd-2' }, tenantId: 'tenant-a', extra: { tenant_id: 'tenant-a' } });
      expect(admin.steps).to.not.include('app_mfa');
      const blocked = await getJson(`${ctx.app.origin}/api/admin-only`, admin.tokens.access_token);
      expect(blocked.status).to.equal(403);
      expect(blocked.body.messageId).to.equal('appMfaRequired');
      expect(blocked.body.code).to.equal('40301');
      const accountAdmin = await getJson(`${ctx.app.origin}/api/account-admin`, admin.tokens.access_token);
      expect(accountAdmin.status).to.equal(403);
      expect(accountAdmin.body.message).to.equal('需要先完成应用级安全验证');
      const stepped = await run(ctx, {
        browser: admin.browser,
        credentials: { email: 'admin@test.com', password: 'pwd-2' },
        extra: { acr_values: 'app_mfa' },
        onStep: async (base, details, browser) => {
          expect(details.prompt.name).to.equal('app_mfa');
          expect(details.appMfa.methods).to.deep.equal(['email']);
          await browser.json(`${base}/app-mfa/send`, { method: 'email' });
          return (await browser.json(`${base}/app-mfa/verify`, { code: ctx.app.fastify.account.sentCodes.at(-1).code, method: 'email' })).redirectTo;
        }
      });
      expect(stepped.steps).to.deep.equal(['app_mfa']);
      expect(decodeJwt(stepped.tokens.id_token).amr).to.include.members(['email', 'app_mfa']);
      const allowed = await getJson(`${ctx.app.origin}/api/admin-only`, stepped.tokens.access_token);
      expect(allowed.status).to.equal(200);
      const accountAllowed = await getJson(`${ctx.app.origin}/api/account-admin`, stepped.tokens.access_token);
      expect(accountAllowed.status).to.equal(200);
    } finally {
      await ctx.app.fastify.close();
    }
  });

  it('无用户会话的超管请求只校验身份，不要求应用级 MFA', async () => {
    const ctx = await boot({ audience: 'admin', methods: ['email'], maxAge: 86400 });
    try {
      const allowed = await getJson(`${ctx.app.origin}/api/open-admin`, null, { 'x-open-user': '2002' });
      expect(allowed.status).to.equal(200);
      const accountAllowed = await getJson(`${ctx.app.origin}/api/account-open-admin`, null, { 'x-open-user': '2002' });
      expect(accountAllowed.status).to.equal(200);
      const denied = await getJson(`${ctx.app.origin}/api/open-admin`, null, { 'x-open-user': '2001' });
      expect(denied.status).to.equal(403);
      expect(denied.body.messageId).to.equal('superAdminRequired');
      const identity = await getJson(`${ctx.app.origin}/api/super-admin-identity?id=2002`);
      expect(identity.status).to.equal(200);
      expect(identity.body.ok).to.equal(true);
      const admin = await run(ctx, { credentials: { email: 'admin@test.com', password: 'pwd-2' }, tenantId: 'tenant-a' });
      const blocked = await getJson(`${ctx.app.origin}/api/admin-only`, admin.tokens.access_token);
      expect(blocked.status).to.equal(403);
      expect(blocked.body.messageId).to.equal('appMfaRequired');
    } finally {
      await ctx.app.fastify.close();
    }
  });

  it('超管接口按验证时间放行，超过 maxAge 后即使没有退出也会拒绝', async () => {
    const ctx = await boot({ audience: 'admin', methods: ['email'], maxAge: 60 });
    try {
      const admin = await run(ctx, { credentials: { email: 'admin@test.com', password: 'pwd-2' }, tenantId: 'tenant-a' });
      const blocked = await getJson(`${ctx.app.origin}/api/account-admin`, admin.tokens.access_token);
      expect(blocked.status).to.equal(403);
      const stepped = await run(ctx, {
        browser: admin.browser,
        credentials: { email: 'admin@test.com', password: 'pwd-2' },
        extra: { acr_values: 'app_mfa' },
        onStep: async (base, details, browser) => {
          expect(details.prompt.name).to.equal('app_mfa');
          await browser.json(`${base}/app-mfa/send`, { method: 'email' });
          return (await browser.json(`${base}/app-mfa/verify`, { code: ctx.app.fastify.account.sentCodes.at(-1).code, method: 'email' })).redirectTo;
        }
      });
      const allowed = await getJson(`${ctx.app.origin}/api/account-admin`, stepped.tokens.access_token);
      expect(allowed.status).to.equal(200);
      await expireAppMfa(ctx, '2002');
      const expired = await getJson(`${ctx.app.origin}/api/account-admin`, stepped.tokens.access_token);
      expect(expired.status).to.equal(403);
      expect(expired.body.message).to.equal('需要先完成应用级安全验证');
    } finally {
      await ctx.app.fastify.close();
    }
  });

  it('应用级与租户级各绑各的验证器，互不通用，恢复码只返回一次', async () => {
    const ctx = await boot({ audience: 'all', methods: ['totp'], maxAge: 86400 });
    ctx.tenantMfa['tenant-a'] = { enabled: true, methods: ['totp'], maxAge: 3600 };
    try {
      const credentials = { email: 'zhangsan@test.com', password: 'pwd-1' };
      let appSecret;
      let tenantSecret;
      const first = await run(ctx, {
        credentials,
        tenantId: 'tenant-a',
        onStep: async (base, details, browser) => {
          if (details.prompt.name === 'app_mfa') {
            expect(details.appMfa.totpEnroll).to.equal(true);
            const begun = await browser.json(`${base}/app-mfa/totp/begin`);
            appSecret = begun.secret;
            expect(begun.otpauthUrl).to.include('otpauth://totp/');
            expect(begun.otpauthUrl).to.include('algorithm=SHA1');
            const confirmed = await browser.json(`${base}/app-mfa/totp/confirm`, { code: codeFor(appSecret) });
            expect(confirmed.recoveryCodes).to.have.length(8);
            expect(confirmed.redirectTo).to.equal(undefined);
            const reset = await browser.json(`${base}/app-mfa/recovery/reset`);
            expect(reset.recoveryCodes).to.have.length(8);
            expect(reset.recoveryCodes).to.not.deep.equal(confirmed.recoveryCodes);
            const stale = await browser.json(`${base}/app-mfa/verify`, { code: confirmed.recoveryCodes[0], method: 'recovery' }).catch(error => error);
            expect(stale.statusCode).to.equal(400);
            await ctx.app.fastify.oidc.models.accountTotp.update({ lastStep: '0' }, { where: { accountId: '2001', scope: 'app' } });
            return (await browser.json(`${base}/app-mfa/recovery/continue`, { method: 'totp' })).redirectTo;
          }
          // 应用级已绑定，租户级仍要求单独绑定，应用级密钥在租户级无效
          expect(details.mfa.methods).to.deep.equal([]);
          expect(details.mfa.totpEnroll).to.equal(true);
          const crossed = await browser.json(`${base}/mfa/verify`, { code: codeFor(appSecret), method: 'totp' }).catch(error => error);
          expect(crossed.statusCode).to.equal(400);
          const begun = await browser.json(`${base}/mfa/totp/begin`);
          tenantSecret = begun.secret;
          expect(tenantSecret).to.not.equal(appSecret);
          const confirmed = await browser.json(`${base}/mfa/totp/confirm`, { code: codeFor(tenantSecret) });
          expect(confirmed.recoveryCodes).to.have.length(8);
          return (await browser.json(`${base}/mfa/recovery/continue`, { method: 'totp' })).redirectTo;
        }
      });
      expect(first.steps).to.deep.equal(['login', 'app_mfa', 'tenant', 'mfa']);
      const amr = decodeJwt(first.tokens.id_token).amr;
      expect(amr).to.include.members(['otp', 'app_mfa', 'mfa']);
      const { accountFactors } = ctx.app.fastify.oidc.services;
      const appStatus = await accountFactors.status({ accountId: '2001', scope: 'app' });
      expect(appStatus.totpEnabled).to.equal(true);
      expect(appStatus.recoveryRemaining).to.equal(8);
      const tenantStatus = await accountFactors.status({ accountId: '2001', scope: 'tenant' });
      expect(tenantStatus.totpEnabled).to.equal(true);
      expect(tenantStatus.recoveryRemaining).to.equal(8);

      // 重置租户级只解绑租户级，应用级不受影响
      await ctx.app.fastify.oidc.services.mfa.resetAccount({ accountId: '2001' });
      expect((await accountFactors.status({ accountId: '2001', scope: 'tenant' })).totpEnabled).to.equal(false);
      expect((await accountFactors.status({ accountId: '2001', scope: 'app' })).totpEnabled).to.equal(true);
      // 重置应用级同理
      await ctx.app.fastify.oidc.services.appMfa.resetAccount({ accountId: '2001' });
      expect((await accountFactors.status({ accountId: '2001', scope: 'app' })).totpEnabled).to.equal(false);
    } finally {
      await ctx.app.fastify.close();
    }
  });

  it('使用恢复码后可以选择直接进入或先重新绑定', async () => {
    const ctx = await boot({ audience: 'all', methods: ['totp'], maxAge: 86400 });
    try {
      const credentials = { email: 'zhangsan@test.com', password: 'pwd-1' };
      let secret;
      let recovery;
      const first = await run(ctx, {
        credentials,
        tenantId: 'tenant-a',
        onStep: async (base, details, browser) => {
          const begun = await browser.json(`${base}/app-mfa/totp/begin`);
          secret = begun.secret;
          const confirmed = await browser.json(`${base}/app-mfa/totp/confirm`, { code: codeFor(secret) });
          recovery = confirmed.recoveryCodes[0];
          return (await browser.json(`${base}/app-mfa/recovery/continue`, { method: 'totp' })).redirectTo;
        }
      });
      expect(first.steps).to.include('app_mfa');
      await expireAppMfa(ctx, '2001');
      const second = await run(ctx, {
        browser: first.browser,
        credentials,
        tenantId: 'tenant-a',
        onStep: async (base, details, browser) => {
          const early = await browser.json(`${base}/app-mfa/recovery/enter`).catch(error => error);
          expect(early.statusCode).to.equal(400);
          const blocked = await browser.json(`${base}/app-mfa/totp/begin`).catch(error => error);
          expect(blocked.statusCode).to.equal(400);
          const verified = await browser.json(`${base}/app-mfa/verify`, { code: recovery, method: 'recovery' });
          expect(verified).to.deep.equal({ recoveryChoice: true, recoveryRemaining: 7 });
          const again = await (await browser.request(`${base}/details`)).json();
          expect(again.appMfa.recoveryChoice).to.equal(true);
          const rebound = await browser.json(`${base}/app-mfa/totp/begin`);
          expect(rebound.otpauthUrl).to.include('otpauth://totp/');
          return (await browser.json(`${base}/app-mfa/recovery/enter`)).redirectTo;
        }
      });
      expect(second.steps).to.deep.equal(['app_mfa']);
      expect(decodeJwt(second.tokens.id_token).amr).to.include.members(['otp', 'app_mfa']);
    } finally {
      await ctx.app.fastify.close();
    }
  });

  it('本机验证参数要求平台认证器，并且只列出当前账号的凭证', async () => {
    const ctx = await boot({ audience: 'all', methods: ['webauthn'] });
    try {
      await run(ctx, {
        credentials: { email: 'zhangsan@test.com', password: 'pwd-1' },
        tenantId: 'tenant-a',
        onStep: async (base, details, browser) => {
          expect(details.appMfa.webauthnEnroll).to.equal(true);
          const options = await browser.json(`${base}/app-mfa/webauthn/options`);
          expect(options.enroll).to.equal(true);
          expect(options.publicKey.rp.id).to.equal('127.0.0.1');
          expect(options.publicKey.authenticatorSelection).to.include({ authenticatorAttachment: 'platform', userVerification: 'required' });
          expect(options.publicKey.user.id).to.equal('2001:app');
          const failed = await browser.json(`${base}/app-mfa/webauthn/verify`, { enroll: true, response: { id: 'bad' } }).catch(error => error);
          expect(failed.statusCode).to.equal(400);
          return (await browser.json(`${ctx.app.origin}/api/oidc/interaction/${details.uid}/abort`)).redirectTo;
        }
      }).catch(error => {
        expect(error.error).to.equal('access_denied');
      });
    } finally {
      await ctx.app.fastify.close();
    }
  });
});
