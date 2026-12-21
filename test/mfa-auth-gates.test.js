const { expect } = require('chai');
const { createApp } = require('./support/app');
const { createBrowser, discover, login, decodeJwt } = require('./support/http');

const USERS = [
  { id: '9001', nickname: '超管', email: 'admin@test.com', phone: '13900000001', password: 'pwd-1', isSuperAdmin: true },
  { id: '9002', nickname: '成员', email: 'member@test.com', phone: '13900000002', password: 'pwd-2' }
];

const MEMBERSHIPS = {
  9001: [{ id: 'tu-1', tenantId: 'tenant-mfa', name: 'MFA 租户' }],
  9002: [{ id: 'tu-2', tenantId: 'tenant-mfa', name: 'MFA 租户' }]
};

describe('@kne/fastify-oidc MFA 三路闸门', function () {
  this.timeout(30000);

  describe('超管进 admin 不因单租户自动绑定被租户 MFA 交互拦住', () => {
    let app, as, clientId, redirectUri, audience;

    before(async () => {
      app = await createApp({
        users: USERS,
        tenant: { options: { memberships: MEMBERSHIPS, mfa: { 'tenant-mfa': { enabled: true, maxAge: 60 } } } }
      });
      clientId = 'oidc-spa';
      redirectUri = `${app.origin}/oidc-callback`;
      audience = `${app.origin}/api`;
      as = await discover(`${app.origin}/oidc`);
    });

    after(async () => {
      await app.fastify.close();
    });

    it('超管单租户自动绑定后交互仍跳过 mfa，admin 接口可访问', async () => {
      const browser = createBrowser();
      const steps = [];
      const tokens = await login({
        as,
        browser,
        clientId,
        redirectUri,
        resource: audience,
        onInteraction: async uid => {
          const base = `${app.origin}/api/oidc/interaction/${uid}`;
          const details = await (await browser.request(`${base}/details`)).json();
          steps.push(details.prompt.name);
          if (details.prompt.name === 'login') {
            return (await browser.json(`${base}/login`, { email: 'admin@test.com', password: 'pwd-1' })).redirectTo;
          }
          if (details.prompt.name === 'consent') {
            return (await browser.json(`${base}/confirm`)).redirectTo;
          }
          throw new Error(`unexpected prompt ${details.prompt.name}`);
        }
      });
      expect(steps).to.not.include('mfa');
      expect(decodeJwt(tokens.access_token)[`${app.origin}/tenant_id`]).to.equal('tenant-mfa');
      const admin = await browser.request(`${app.origin}/api/admin-only`, {
        headers: { Authorization: `Bearer ${tokens.access_token}` }
      });
      expect(admin.status).to.equal(200);
    });
  });

  describe('authenticate.tenantUser 未完成租户 MFA 拒绝', () => {
    let app, as, clientId, redirectUri, audience;

    before(async () => {
      app = await createApp({
        users: USERS,
        tenant: { options: { memberships: MEMBERSHIPS, mfa: { 'tenant-mfa': { enabled: true, maxAge: 60 } } } }
      });
      clientId = 'oidc-spa';
      redirectUri = `${app.origin}/oidc-callback`;
      audience = `${app.origin}/api`;
      as = await discover(`${app.origin}/oidc`);
    });

    after(async () => {
      await app.fastify.close();
    });

    it('完成交互 MFA 后 tenant-me 可通过；重置后拒绝', async () => {
      const browser = createBrowser();
      const lastCode = () => app.fastify.account.sentCodes[app.fastify.account.sentCodes.length - 1];
      const tokens = await login({
        as,
        browser,
        clientId,
        redirectUri,
        resource: audience,
        extra: { tenant_id: 'tenant-mfa' },
        onInteraction: async uid => {
          const base = `${app.origin}/api/oidc/interaction/${uid}`;
          const details = await (await browser.request(`${base}/details`)).json();
          if (details.prompt.name === 'login') {
            return (await browser.json(`${base}/login`, { email: 'member@test.com', password: 'pwd-2' })).redirectTo;
          }
          if (details.prompt.name === 'mfa') {
            await browser.json(`${base}/mfa/send`);
            return (await browser.json(`${base}/mfa/verify`, { code: lastCode().code })).redirectTo;
          }
          if (details.prompt.name === 'consent') {
            return (await browser.json(`${base}/confirm`)).redirectTo;
          }
          throw new Error(`unexpected prompt ${details.prompt.name}`);
        }
      });
      const ok = await browser.request(`${app.origin}/api/tenant-me`, {
        headers: { Authorization: `Bearer ${tokens.access_token}` }
      });
      expect(ok.status).to.equal(200);

      await app.fastify.oidc.services.mfa.resetAccount({ accountId: '9002' });
      const denied = await browser.request(`${app.origin}/api/tenant-me`, {
        headers: { Authorization: `Bearer ${tokens.access_token}` }
      });
      expect(denied.status).to.equal(403);
      const body = await denied.json();
      expect(body.messageId || body.msg).to.match(/mfaRequired|租户级安全验证/);
      expect(body.code).to.equal('40302');
    });
  });

  describe('超管多租户不带 tenant_id 登录：租户插件回落默认租户也要过租户 MFA', () => {
    let app, as, clientId, redirectUri, audience;
    const lastCode = () => app.fastify.account.sentCodes[app.fastify.account.sentCodes.length - 1];

    before(async () => {
      app = await createApp({
        users: USERS,
        tenant: {
          options: {
            memberships: {
              9001: [
                { id: 'tu-1', tenantId: 'tenant-mfa', name: 'MFA 租户' },
                { id: 'tu-3', tenantId: 'tenant-plain', name: '普通租户' }
              ]
            },
            mfa: { 'tenant-mfa': { enabled: true, maxAge: 60 } }
          }
        }
      });
      clientId = 'oidc-spa';
      redirectUri = `${app.origin}/oidc-callback`;
      audience = `${app.origin}/api`;
      as = await discover(`${app.origin}/oidc`);
    });

    after(async () => {
      await app.fastify.close();
    });

    const run = (browser, extra) => {
      const steps = [];
      return login({
        as,
        browser,
        clientId,
        redirectUri,
        resource: audience,
        extra,
        onInteraction: async uid => {
          const base = `${app.origin}/api/oidc/interaction/${uid}`;
          const details = await (await browser.request(`${base}/details`)).json();
          steps.push(details.prompt.name);
          if (details.prompt.name === 'login') {
            return (await browser.json(`${base}/login`, { email: 'admin@test.com', password: 'pwd-1' })).redirectTo;
          }
          if (details.prompt.name === 'tenant') {
            return (await browser.json(`${base}/tenant`, { tenantId: 'tenant-mfa' })).redirectTo;
          }
          if (details.prompt.name === 'mfa') {
            await browser.json(`${base}/mfa/send`);
            return (await browser.json(`${base}/mfa/verify`, { code: lastCode().code })).redirectTo;
          }
          if (details.prompt.name === 'consent') {
            return (await browser.json(`${base}/confirm`)).redirectTo;
          }
          throw new Error(`unexpected prompt ${details.prompt.name}`);
        }
      }).then(tokens => ({ tokens, steps }));
    };

    it('令牌无租户时回落到开启 MFA 的默认租户被拒；带 acr_values=tenant_mfa 选租户并验证后放行', async () => {
      const browser = createBrowser();
      const first = await run(browser);
      expect(first.steps).to.not.include('mfa');
      expect(decodeJwt(first.tokens.access_token)[`${app.origin}/tenant_id`]).to.equal(undefined);
      const denied = await browser.request(`${app.origin}/api/host-tenant-me`, {
        headers: { Authorization: `Bearer ${first.tokens.access_token}` }
      });
      expect(denied.status).to.equal(403);
      const body = await denied.json();
      expect(body.messageId || body.msg || body.message).to.match(/mfaRequired|租户级安全验证/);
      expect(body.code).to.equal('40302');

      const stepUp = await run(browser, { acr_values: 'tenant_mfa' });
      expect(stepUp.steps).to.include('tenant');
      expect(stepUp.steps).to.include('mfa');
      expect(decodeJwt(stepUp.tokens.access_token)[`${app.origin}/tenant_id`]).to.equal('tenant-mfa');
      const ok = await browser.request(`${app.origin}/api/host-tenant-me`, {
        headers: { Authorization: `Bearer ${stepUp.tokens.access_token}` }
      });
      expect(ok.status).to.equal(200);

      const other = await run(createBrowser(), { tenant_id: 'tenant-mfa' });
      expect(other.steps).to.include('mfa');
    });

    it('令牌无租户时 tenantUser 返回 40303；带 acr_values=tenant_select 选租户并验证后放行', async () => {
      const browser = createBrowser();
      const first = await run(browser);
      expect(decodeJwt(first.tokens.access_token)[`${app.origin}/tenant_id`]).to.equal(undefined);
      const denied = await browser.request(`${app.origin}/api/tenant-me`, {
        headers: { Authorization: `Bearer ${first.tokens.access_token}` }
      });
      expect(denied.status).to.equal(403);
      const body = await denied.json();
      expect(body.messageId).to.equal('tenantNotSelected');
      expect(body.code).to.equal('40303');

      const selected = await run(browser, { acr_values: 'tenant_select' });
      expect(selected.steps).to.include('tenant');
      expect(selected.steps).to.include('mfa');
      expect(decodeJwt(selected.tokens.access_token)[`${app.origin}/tenant_id`]).to.equal('tenant-mfa');
      const ok = await browser.request(`${app.origin}/api/tenant-me`, {
        headers: { Authorization: `Bearer ${selected.tokens.access_token}` }
      });
      expect(ok.status).to.equal(200);
    });
  });

  describe('令牌里的租户已不可用', () => {
    let app, as;
    const memberships = { 9002: [{ id: 'tu-p', tenantId: 'tenant-plain', name: '普通租户' }] };

    before(async () => {
      app = await createApp({ users: USERS, tenant: { options: { memberships } } });
      as = await discover(`${app.origin}/oidc`);
    });

    after(async () => {
      await app.fastify.close();
    });

    it('成员被停用后 tenantUser 与宿主租户钩子都返回 403 + 40303', async () => {
      const browser = createBrowser();
      const tokens = await login({
        as,
        browser,
        clientId: 'oidc-spa',
        redirectUri: `${app.origin}/oidc-callback`,
        resource: `${app.origin}/api`,
        extra: { tenant_id: 'tenant-plain' },
        onInteraction: async uid => {
          const base = `${app.origin}/api/oidc/interaction/${uid}`;
          const details = await (await browser.request(`${base}/details`)).json();
          if (details.prompt.name === 'login') {
            return (await browser.json(`${base}/login`, { email: 'member@test.com', password: 'pwd-2' })).redirectTo;
          }
          if (details.prompt.name === 'consent') {
            return (await browser.json(`${base}/confirm`)).redirectTo;
          }
          throw new Error(`unexpected prompt ${details.prompt.name}`);
        }
      });
      const headers = { Authorization: `Bearer ${tokens.access_token}` };
      expect((await browser.request(`${app.origin}/api/tenant-me`, { headers })).status).to.equal(200);

      memberships[9002][0].status = 'closed';
      for (const path of ['/api/tenant-me', '/api/host-tenant-me']) {
        const denied = await browser.request(`${app.origin}${path}`, { headers });
        expect(denied.status, path).to.equal(403);
        const body = await denied.json();
        expect(body.code, path).to.equal('40303');
        expect(body.messageId || body.msg || body.message, path).to.match(/tenantUserUnavailable|租户用户不可用/);
      }
    });
  });

  describe('应用级 MFA=all 时用户接口闸门', () => {
    let app, as, clientId, redirectUri, audience;

    before(async () => {
      app = await createApp({
        users: USERS,
        tenant: { options: { memberships: MEMBERSHIPS } },
        oidc: { appMfa: { audience: 'all', methods: ['sms'], maxAge: 3600 } }
      });
      clientId = 'oidc-spa';
      redirectUri = `${app.origin}/oidc-callback`;
      audience = `${app.origin}/api`;
      as = await discover(`${app.origin}/oidc`);
    });

    after(async () => {
      await app.fastify.close();
    });

    it('未完成应用级 MFA 时 /api/me 拒绝', async () => {
      const browser = createBrowser();
      // 用 admin 受众跳过登录态的 app_mfa 交互（audience=all 时登录会要求 app_mfa；这里用临时改 needs 困难）
      // 直接发令牌：走 login 但不做 app_mfa —— 若策略强制 app_mfa 交互则先完成再清通过态
      const lastCode = () => app.fastify.account.sentCodes[app.fastify.account.sentCodes.length - 1];
      const tokens = await login({
        as,
        browser,
        clientId,
        redirectUri,
        resource: audience,
        onInteraction: async uid => {
          const base = `${app.origin}/api/oidc/interaction/${uid}`;
          const details = await (await browser.request(`${base}/details`)).json();
          if (details.prompt.name === 'login') {
            return (await browser.json(`${base}/login`, { email: 'member@test.com', password: 'pwd-2' })).redirectTo;
          }
          if (details.prompt.name === 'app_mfa') {
            await browser.json(`${base}/app-mfa/send`, { method: 'sms' });
            return (await browser.json(`${base}/app-mfa/verify`, { code: lastCode().code, method: 'sms' })).redirectTo;
          }
          if (details.prompt.name === 'tenant') {
            return (await browser.json(`${base}/tenant`, { tenantId: 'tenant-mfa' })).redirectTo;
          }
          if (details.prompt.name === 'consent') {
            return (await browser.json(`${base}/confirm`)).redirectTo;
          }
          throw new Error(`unexpected prompt ${details.prompt.name}`);
        }
      });
      const ok = await browser.request(`${app.origin}/api/me`, {
        headers: { Authorization: `Bearer ${tokens.access_token}` }
      });
      expect(ok.status).to.equal(200);

      await app.fastify.oidc.services.appMfa.resetAccount({ accountId: '9002' });
      const denied = await browser.request(`${app.origin}/api/me`, {
        headers: { Authorization: `Bearer ${tokens.access_token}` }
      });
      expect(denied.status).to.equal(403);
      const body = await denied.json();
      expect(body.messageId || body.msg).to.match(/appMfaRequired|应用级安全验证/);
      expect(body.code).to.equal('40301');
    });
  });
});
