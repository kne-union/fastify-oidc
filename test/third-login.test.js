const { expect } = require('chai');
const { createApp } = require('./support/app');
const { createBrowser, discover, login, refresh, getJson, decodeJwt, oauth, insecure } = require('./support/http');

const USERS = [{ id: '3001', nickname: '李四', email: 'lisi@test.com', phone: '13900139000', password: 'pwd-1', isSuperAdmin: true }];

const createMemberships = () => ({
  // 同一个人：在租户 A 绑定了平台账号（且是超管），还加入了租户 B
  3001: [
    { id: 'tu-bound', tenantId: 'tenant-a', name: '租户 A', thirdId: 'lisi', permissions: ['order:read'] },
    { id: 'tu-other', tenantId: 'tenant-b', name: '租户 B', thirdId: 'lisi-b' }
  ]
});
const createPending = () => ({
  'tenant-a': [{ id: 'tu-pending', memberName: '王五', thirdId: 'wangwu', phone: '13700137000', permissions: ['order:read'] }],
  'tenant-mfa': [
    { id: 'tu-mfa', memberName: '赵六', thirdId: 'zhaoliu', phone: '13600136000' },
    { id: 'tu-nophone', memberName: '无手机', thirdId: 'nophone' }
  ]
});

describe('@kne/fastify-oidc 第三方登录（租户用户身份）', function () {
  this.timeout(30000);
  let app, as, redirectUri, audience, memberships, pending;

  const start = async (thirdLogin = { enabled: true }) => {
    memberships = createMemberships();
    pending = createPending();
    app = await createApp({
      users: USERS,
      tenant: { options: { memberships, pendingMembers: pending, mfa: { 'tenant-mfa': { enabled: true, maxAge: 3600 } } } },
      oidc: { thirdLogin, clients: [{ clientId: 'other-spa', redirect_uris: ['https://other.test/callback'], allowedResources: [] }] },
      setup: fastify => {
        fastify.get('/api/member-me', { onRequest: [fastify.oidc.authenticate.member, fastify.oidc.authenticate.tenantUser] }, async request => ({
          user: Object.assign({}, request.user, { payload: undefined }),
          userInfo: request.userInfo,
          tenantUserInfo: request.tenantUserInfo
        }));
        fastify.get('/api/member-permission', { onRequest: [fastify.oidc.authenticate.member, fastify.oidc.authenticate.permission('order:read')] }, async () => ({ ok: true }));
        fastify.get('/api/member-admin', { onRequest: [fastify.oidc.authenticate.member, fastify.oidc.authenticate.admin] }, async () => ({ ok: true }));
      }
    });
    redirectUri = `${app.origin}/oidc-callback`;
    audience = `${app.origin}/api`;
    as = await discover(`${app.origin}/oidc`);
  };

  beforeEach(() => start());
  afterEach(() => app.fastify.close());

  const signIn = async ({ code, tenantId = 'tenant-a', browser = createBrowser(), extra, clientId = 'oidc-spa', onMfa } = {}) => {
    const steps = [];
    const onInteraction = async uid => {
      const base = `${app.origin}/api/oidc/interaction/${uid}`;
      const details = await (await browser.request(`${base}/details`)).json();
      steps.push(details.prompt.name);
      if (details.prompt.name === 'login') {
        if (!code) {
          return (await browser.json(`${base}/login`, { email: 'lisi@test.com', password: 'pwd-1' })).redirectTo;
        }
        expect(details.params.loginProvider).to.equal('wecom');
        const started = await browser.json(`${base}/third-login/start`);
        const short = new URL(started.redirectUrl).searchParams.get('redirect');
        expect(short).to.match(/^[A-Z0-9]{6}$/);
        const restored = await browser.json(`${app.origin}/api/oidc/third-login/redirect`, { code: short });
        expect(restored.redirect).to.equal(`/oidc-interaction?uid=${uid}`);
        expect(JSON.stringify(started)).not.to.contain('channel-secret');
        return (await browser.json(`${base}/third-login/complete`, { code, tenantId: 'tenant-b', platform: 'dingtalk' })).redirectTo;
      }
      if (details.prompt.name === 'mfa') {
        return onMfa(base, browser);
      }
      if (details.prompt.name === 'tenant') {
        return (await browser.json(`${base}/tenant`, { tenantId })).redirectTo;
      }
      throw new Error(`unexpected prompt ${details.prompt.name}`);
    };
    const thirdParams = code ? { login_provider: 'wecom', tenant_id: tenantId } : {};
    const tokens = await login({ as, browser, clientId, redirectUri, resource: audience, extra: Object.assign(thirdParams, extra), onInteraction });
    return { tokens, browser, steps };
  };
  const get = (path, tokens) => getJson(`${app.origin}${path}`, tokens.access_token);

  it('没有平台账号的成员可以登录，令牌主体锁定租户用户', async () => {
    const { tokens, steps } = await signIn({ code: 'wangwu' });
    expect(steps).to.deep.equal(['login']);
    const payload = decodeJwt(tokens.access_token);
    expect(payload.sub).to.equal('tenant-user:tenant-a:tu-pending');
    expect(decodeJwt(tokens.id_token).amr).to.deep.equal(['wecom']);
    const { status, body } = await get('/api/member-me', tokens);
    expect(status).to.equal(200);
    expect(body.user).to.include({ userId: null, isMember: true, tenantId: 'tenant-a', tenantUserId: 'tu-pending' });
    expect(body.userInfo).not.to.have.property('id');
    expect(body.tenantUserInfo.id).to.equal('tu-pending');
    expect((await get('/api/member-permission', tokens)).status).to.equal(200);
    const renewed = await refresh({ as, clientId: 'oidc-spa', refreshToken: tokens.refresh_token, resource: audience });
    expect(decodeJwt(renewed.access_token).sub).to.equal(payload.sub);
  });

  it('绑定了超管平台账号也不获得平台身份：账号接口与超管接口 403，且带动作码', async () => {
    const { tokens } = await signIn({ code: 'lisi' });
    expect(decodeJwt(tokens.access_token).sub).to.equal('tenant-user:tenant-a:tu-bound');
    const me = await get('/api/me', tokens);
    expect(me.status).to.equal(403);
    expect(String(me.body.code)).to.equal('40304');
    for (const path of ['/api/admin-only', '/api/account-admin', '/api/member-admin', '/api/oidc/app-mfa/status']) {
      expect((await get(path, tokens)).status, path).to.equal(403);
    }
  });

  it('平台账号访问 member 接口不受影响', async () => {
    const { tokens } = await signIn({ tenantId: 'tenant-b', extra: { tenant_id: 'tenant-b' } });
    const { status, body } = await get('/api/member-me', tokens);
    expect(status).to.equal(200);
    expect(body.user).to.include({ userId: '3001', isMember: false });
    expect(body.userInfo.id).to.equal('3001');
  });

  it('其他租户的第三方身份不能登录当前租户', async () => {
    const error = await signIn({ code: 'lisi-b' }).catch(e => e);
    expect(error.statusCode).to.equal(403);
  });

  it('没有 login_provider 的授权不能调用第三方登录接口', async () => {
    const browser = createBrowser();
    const error = await login({
      as,
      browser,
      clientId: 'oidc-spa',
      redirectUri,
      resource: audience,
      onInteraction: uid => browser.json(`${app.origin}/api/oidc/interaction/${uid}/third-login/complete`, { code: 'wangwu', tenantId: 'tenant-a', platform: 'wecom' })
    }).catch(e => e);
    expect(error.statusCode).to.equal(400);
    expect(error.data.messageId).to.equal('thirdLoginUnavailable');
  });

  it('已有平台账号会话时切换为租户用户，再次第三方登录会重新核实身份', async () => {
    const { browser, tokens: accountTokens } = await signIn({ tenantId: 'tenant-b', extra: { tenant_id: 'tenant-b' } });
    const first = await signIn({ code: 'wangwu', browser });
    expect(decodeJwt(first.tokens.access_token).sub).to.equal('tenant-user:tenant-a:tu-pending');
    expect((await get('/api/me', accountTokens)).status).to.equal(401);
    const second = await signIn({ code: 'lisi', browser });
    expect(second.steps).to.deep.equal(['login']);
    expect(decodeJwt(second.tokens.access_token).sub).to.equal('tenant-user:tenant-a:tu-bound');
  });

  it('同一会话续期不需要再登录；子应用 client 不能沿用租户用户会话', async () => {
    const { browser } = await signIn({ code: 'wangwu' });
    const silent = await login({ as, browser, clientId: 'oidc-spa', redirectUri, resource: audience, extra: { prompt: 'none' }, onInteraction: () => expect.fail('不应出现交互') });
    expect(decodeJwt(silent.access_token).sub).to.equal('tenant-user:tenant-a:tu-pending');
    const url = new URL(as.authorization_endpoint);
    const challenge = await oauth.calculatePKCECodeChallenge(oauth.generateRandomCodeVerifier());
    Object.entries({ client_id: 'other-spa', redirect_uri: 'https://other.test/callback', response_type: 'code', scope: 'openid', prompt: 'none', code_challenge: challenge, code_challenge_method: 'S256' }).forEach(([key, value]) =>
      url.searchParams.set(key, value)
    );
    const response = await browser.request(url.toString());
    expect(new URL(response.headers.get('location')).searchParams.get('error')).to.equal('login_required');
  });

  it('成员查询异常不能报成租户不可用，成员停用和租户关闭仍报 tenantNotAvailable', async () => {
    const browser = createBrowser();
    const complete = async () => {
      let completeError;
      await login({
        as,
        browser,
        clientId: 'oidc-spa',
        redirectUri,
        resource: audience,
        extra: { login_provider: 'wecom', tenant_id: 'tenant-a' },
        onInteraction: async uid => {
          const base = `${app.origin}/api/oidc/interaction/${uid}`;
          await browser.json(`${base}/third-login/start`);
          try {
            return (await browser.json(`${base}/third-login/complete`, { code: 'wangwu' })).redirectTo;
          } catch (error) {
            completeError = error;
            throw error;
          }
        }
      }).catch(error => {
        throw completeError || error;
      });
    };
    const lookup = app.fastify.tenant.services.user.getThirdLoginTenantUserInfo;
    app.fastify.tenant.services.user.getThirdLoginTenantUserInfo = async () => {
      throw new Error('Connection terminated unexpectedly');
    };
    const failed = await complete().catch(error => error);
    expect(failed.data.messageId).to.not.equal('tenantNotAvailable');
    expect(failed.data.message).to.not.equal('当前用户不属于该租户或租户已关闭');
    expect(failed.statusCode).to.equal(500);
    expect(failed.data.message).to.equal('Connection terminated unexpectedly');

    for (const messageId of ['tenantUserUnavailable', 'tenantUnavailable']) {
      app.fastify.tenant.services.user.getThirdLoginTenantUserInfo = async () => {
        throw Object.assign(new Error(messageId), { statusCode: 403, messageScope: '@kne/fastify-tenant', messageId });
      };
      const closed = await complete().catch(error => error);
      expect(closed.statusCode, messageId).to.equal(400);
      expect(closed.data.messageId, messageId).to.equal('tenantNotAvailable');
    }

    app.fastify.tenant.services.user.getThirdLoginTenantUserInfo = lookup;
    await complete();
  });

  it('停用成员后令牌、刷新与会话全部失效', async () => {
    const { tokens, browser } = await signIn({ code: 'wangwu' });
    pending['tenant-a'][0].status = 'closed';
    expect((await get('/api/member-me', tokens)).status).to.equal(403);
    await app.fastify.oidc.onPermissionChange({ tenantId: 'tenant-a', userIds: [], tenantUserIds: ['tu-pending'] });
    expect((await get('/api/member-me', tokens)).status).to.equal(401);
    expect(await refresh({ as, clientId: 'oidc-spa', refreshToken: tokens.refresh_token, resource: audience }).catch(e => e)).to.be.instanceOf(Error);
    const relogin = await signIn({ code: 'wangwu', browser }).catch(e => e);
    expect(relogin.statusCode).to.equal(403);
  });

  it('租户 MFA 对第三方登录生效，可按租户用户重置', async () => {
    const lastCode = () => app.fastify.account.sentCodes.at(-1).code;
    const onMfa = async (base, browser) => {
      await browser.json(`${base}/mfa/send`);
      return (await browser.json(`${base}/mfa/verify`, { code: lastCode() })).redirectTo;
    };
    const { tokens, steps, browser } = await signIn({ code: 'zhaoliu', tenantId: 'tenant-mfa', onMfa });
    expect(steps).to.deep.equal(['login', 'mfa']);
    expect(decodeJwt(tokens.id_token).amr).to.deep.equal(['wecom', 'sms', 'mfa']);
    expect((await get('/api/member-me', tokens)).status).to.equal(200);
    expect((await signIn({ code: 'zhaoliu', tenantId: 'tenant-mfa', onMfa, browser })).steps).to.deep.equal(['login']);
    const reset = await fetch(`${app.origin}/api/oidc/tenant/mfa/reset`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokens.access_token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ tenantUserId: 'tu-mfa' })
    });
    expect(reset.status).to.equal(200);
    const blocked = await get('/api/member-me', tokens);
    expect(blocked.status).to.equal(403);
    expect(String(blocked.body.code)).to.equal('40302');
  });

  it('租户只允许短信且成员没有手机号时以 access_denied 结束', async () => {
    const error = await signIn({ code: 'nophone', tenantId: 'tenant-mfa', onMfa: async (base, browser) => (await browser.json(`${base}/mfa/send`)).redirectTo }).catch(e => e);
    expect(error.error).to.equal('access_denied');
  });

  it('租户用户令牌不能做 Token Exchange', async () => {
    const { tokens } = await signIn({ code: 'wangwu' });
    const grantType = 'urn:ietf:params:oauth:grant-type:token-exchange';
    await app.fastify.oidc.services.client.create({
      clientId: 'exchange-service',
      clientSecret: 'exchange-secret',
      metadata: { grant_types: [grantType], response_types: [], token_endpoint_auth_method: 'client_secret_post' },
      allowedResources: [audience]
    });
    const response = await oauth.genericTokenEndpointRequest(
      as,
      { client_id: 'exchange-service' },
      oauth.ClientSecretPost('exchange-secret'),
      grantType,
      { subject_token: tokens.access_token, subject_token_type: 'urn:ietf:params:oauth:token-type:access_token', resource: audience },
      insecure
    );
    expect(response.status).to.equal(400);
    expect((await response.json()).error).to.equal('invalid_grant');
  });

  it('没有宿主 shorten 时自行注册 oidc-shorten，start 只把短码交给渠道', async () => {
    expect(app.fastify.shorten).to.equal(undefined);
    expect(app.fastify['oidc-shorten'].services.sign).to.be.a('function');
    const browser = createBrowser();
    await login({
      as,
      browser,
      clientId: 'oidc-spa',
      redirectUri,
      resource: audience,
      extra: { login_provider: 'wecom', tenant_id: 'tenant-a' },
      onInteraction: async uid => {
        const started = await browser.json(`${app.origin}/api/oidc/interaction/${uid}/third-login/start`);
        const short = new URL(started.redirectUrl).searchParams.get('redirect');
        expect(short).to.match(/^[A-Z0-9]{6}$/);
        expect(await app.fastify['oidc-shorten'].services.decode(short)).to.equal(`/oidc-interaction?uid=${uid}`);
        const restored = await browser.json(`${app.origin}/api/oidc/third-login/redirect`, { code: short });
        expect(restored).to.deep.equal({ redirect: `/oidc-interaction?uid=${uid}` });
        return (await browser.json(`${app.origin}/api/oidc/interaction/${uid}/third-login/complete`, { code: 'wangwu' })).redirectTo;
      }
    });
    const invalid = await fetch(`${app.origin}/api/oidc/third-login/redirect`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code: 'NOPE00' }) });
    expect(invalid.status).to.equal(400);
    expect((await invalid.json()).messageId).to.equal('thirdLoginRedirectInvalid');
  });

  it('宿主已有 fastify.shorten 时复用，不再注册 oidc-shorten', async () => {
    await app.fastify.close();
    memberships = createMemberships();
    pending = createPending();
    app = await createApp({
      users: USERS,
      tenant: { options: { memberships, pendingMembers: pending } },
      oidc: { thirdLogin: { enabled: true } },
      beforeOidc: async fastify => {
        await fastify.register(require('@kne/fastify-shorten'), { name: 'shorten', dbTableNamePrefix: 't_host_shorten_' });
      }
    });
    redirectUri = `${app.origin}/oidc-callback`;
    audience = `${app.origin}/api`;
    as = await discover(`${app.origin}/oidc`);
    expect(app.fastify.shorten.services.sign).to.be.a('function');
    expect(app.fastify['oidc-shorten']).to.equal(undefined);
    const browser = createBrowser();
    await login({
      as,
      browser,
      clientId: 'oidc-spa',
      redirectUri,
      resource: audience,
      extra: { login_provider: 'wecom', tenant_id: 'tenant-a' },
      onInteraction: async uid => {
        const started = await browser.json(`${app.origin}/api/oidc/interaction/${uid}/third-login/start`);
        const short = new URL(started.redirectUrl).searchParams.get('redirect');
        expect(await app.fastify.shorten.services.decode(short)).to.equal(`/oidc-interaction?uid=${uid}`);
        return (await browser.json(`${app.origin}/api/oidc/interaction/${uid}/third-login/complete`, { code: 'wangwu' })).redirectTo;
      }
    });
  });

  it('开关默认关闭：忽略 login_provider，第三方登录接口不可用，已签发令牌失效', async () => {
    const config = await (await fetch(`${app.origin}/api/oidc/config`)).json();
    expect(config.thirdLogin).to.equal(true);
    const { tokens } = await signIn({ code: 'wangwu' });
    app.fastify.oidc.options.thirdLogin.enabled = false;
    expect((await get('/api/member-me', tokens)).status).to.equal(401);
    await app.fastify.close();
    await start({});
    expect((await (await fetch(`${app.origin}/api/oidc/config`)).json()).thirdLogin).to.equal(false);
    const error = await signIn({ code: 'wangwu' }).catch(e => e);
    expect(error).to.be.instanceOf(Error);
  });
});
