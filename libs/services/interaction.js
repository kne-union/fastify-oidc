const fp = require('fastify-plugin');
const httpErrors = require('http-errors');
const { fillGrantFromDetails } = require('../idp/grant-helpers');
const { createError } = require('../utils/intl');
const { createMemberSubject } = require('../utils/member-subject');

const { BadRequest } = httpErrors;

module.exports = fp(async (fastify, options) => {
  const { services, translator } = fastify[options.name];
  if (!options.runtime.idpEnabled) {
    return;
  }
  const getIdp = () => fastify[options.name].idp;

  const loadInteraction = async ({ request, reply, uid, prompt }) => {
    const provider = getIdp().getProvider();
    let interaction;
    try {
      interaction = await provider.interactionDetails(request.raw, reply.raw);
    } catch (e) {
      throw createError(BadRequest, 'interactionExpired');
    }
    if (interaction.uid !== uid) {
      throw createError(BadRequest, 'interactionMismatch');
    }
    if (prompt && interaction.prompt.name !== prompt) {
      throw createError(BadRequest, 'interactionPromptMismatch', { current: interaction.prompt.name, expected: prompt });
    }
    return { provider, interaction };
  };

  const finish = async ({ provider, request, reply, result, merge = true }) => {
    const redirectTo = await provider.interactionResult(request.raw, reply.raw, result, { mergeWithLastSubmission: merge });
    return { redirectTo };
  };

  const details = async ({ request, reply, uid }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid });
    const { identity } = getIdp();
    const { prompt, params, session } = interaction;
    const client = await provider.Client.find(params.client_id);
    const output = {
      uid: interaction.uid,
      prompt: { name: prompt.name, reasons: prompt.reasons, details: prompt.details },
      params: {
        clientId: params.client_id,
        scope: params.scope,
        resource: params.resource,
        tenantId: params.tenant_id,
        loginProvider: options.thirdLogin.enabled ? params.login_provider : undefined,
        loginHint: params.login_hint,
        uiLocales: params.ui_locales
      },
      client: client ? { clientId: client.clientId, clientName: client.clientName, logoUri: client.logoUri, clientUri: client.clientUri } : null,
      user: null,
      tenants: null
    };
    if (session?.accountId) {
      const user = await identity.getUser(session.accountId);
      output.user = user && { id: String(user.id), nickname: user.nickname, avatar: user.avatar, email: user.email, phone: user.phone };
    }
    if (prompt.name === 'tenant' && session?.accountId) {
      output.tenants = await identity.listTenants(session.accountId, services.app.scopeOfClient(params.client_id));
    }
    if (prompt.name === 'mfa' && session?.accountId) {
      const scope = services.app.scopeOfClient(params.client_id);
      const current = await services.sessionTenant.get({ sessionUid: session.uid });
      const policy = current ? await identity.getTenantMfa(current.tenantId) : { enabled: false, methods: ['sms'] };
      const allowed = policy.methods?.length ? policy.methods : ['sms'];
      const described = await services.accountFactors.describe({ scope: 'tenant', accountId: session.accountId, user: output.user, allowed });
      // 多租户时前端可在 MFA 页切换其他租户
      output.tenants = await identity.listTenants(session.accountId, scope);
      output.mfa = {
        method: allowed.includes('sms') ? 'sms' : allowed[0],
        methods: described.methods,
        configured: described.configured,
        tenantId: current?.tenantId || null,
        maxAge: policy.maxAge ?? null,
        phoneMissing: allowed.length === 1 && allowed[0] === 'sms' && !output.user?.phone,
        phoneMasked: described.phoneMasked,
        emailMasked: described.emailMasked,
        totpEnroll: described.totpEnroll,
        webauthnEnroll: described.webauthnEnroll,
        recoveryRemaining: described.recoveryRemaining,
        recoveryChoice: await services.accountFactors.hasRecoveryChoice({ scope: 'tenant', accountId: session.accountId, uid: interaction.uid }),
        resendAfter: await services.mfa.getChallengeState({ interactionUid: interaction.uid })
      };
    }
    if (prompt.name === 'app_mfa' && session?.accountId) {
      const described = await services.accountFactors.describe({ scope: 'app', accountId: session.accountId, user: output.user, allowed: options.appMfa.methods });
      output.appMfa = {
        methods: described.methods,
        configured: described.configured,
        maxAge: options.appMfa.maxAge,
        issuer: options.appMfa.issuer,
        phoneMasked: described.phoneMasked,
        emailMasked: described.emailMasked,
        totpEnroll: described.totpEnroll,
        webauthnEnroll: described.webauthnEnroll,
        recoveryRemaining: described.recoveryRemaining,
        recoveryChoice: await services.accountFactors.hasRecoveryChoice({ scope: 'app', accountId: session.accountId, uid: interaction.uid }),
        unavailable: described.methods.length === 0 && !described.totpEnroll && !described.webauthnEnroll,
        resendAfter: await services.appMfa.getChallengeState({ interactionUid: interaction.uid })
      };
    }
    return output;
  };

  const login = async ({ request, reply, uid, credentials, remember = true }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'login' });
    const { status, user } = await getIdp().identity.verifyCredentials(credentials);
    if (!user) {
      return { status };
    }
    // 密码重登只清「本 OIDC 会话」的 MFA 通过态，不影响其它浏览器/会话
    const sessionUid = interaction.session?.uid;
    if (sessionUid) {
      await services.mfa.removeSession({ sessionUid });
      await services.appMfa.removeSession({ sessionUid });
    }
    return finish({
      provider,
      request,
      reply,
      result: { login: { accountId: String(user.id), remember: remember !== false, amr: ['pwd'] } },
      merge: false
    });
  };

  const loadThirdLogin = async ({ request, reply, uid }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'login' });
    const { client_id: clientId, login_provider: platform, tenant_id: tenantId, login_target: targetId } = interaction.params;
    const tenantUser = options.getTenant()?.services.user;
    if (!options.thirdLogin.enabled || !platform || !tenantId || clientId !== options.runtime.clientId || typeof tenantUser?.resolveThirdLoginIdentity !== 'function') {
      throw createError(BadRequest, 'thirdLoginUnavailable');
    }
    return { provider, interaction, tenantUser, platform, tenantId, targetId };
  };

  const interactionRedirect = uid => `${options.interactionPage}?uid=${encodeURIComponent(uid)}`;

  const getShortenServices = () => {
    if (fastify.hasDecorator('shorten') && fastify.shorten?.services?.sign && fastify.shorten?.services?.decode) {
      return fastify.shorten.services;
    }
    if (fastify.hasDecorator('oidc-shorten') && fastify['oidc-shorten']?.services?.sign && fastify['oidc-shorten']?.services?.decode) {
      return fastify['oidc-shorten'].services;
    }
    return null;
  };

  // 企微等渠道对回跳地址长度有限制，只把短码交给渠道
  const shortenInteractionRedirect = async uid => {
    const redirect = interactionRedirect(uid);
    const shorten = getShortenServices();
    if (!shorten) {
      throw createError(BadRequest, 'thirdLoginRedirectInvalid');
    }
    return shorten.sign(redirect, Date.now() + options.ttl.interaction * 1000);
  };

  const decodeThirdLoginRedirect = async ({ code }) => {
    const value = String(code || '').trim();
    if (!value) {
      throw createError(BadRequest, 'thirdLoginRedirectInvalid');
    }
    if (value.startsWith(`${options.interactionPage}?`)) {
      return { redirect: value };
    }
    const shorten = getShortenServices();
    if (!shorten) {
      throw createError(BadRequest, 'thirdLoginRedirectInvalid');
    }
    let redirect;
    try {
      redirect = await shorten.decode(value);
    } catch (e) {
      throw createError(BadRequest, 'thirdLoginRedirectInvalid');
    }
    const prefix = `${options.interactionPage}?uid=`;
    if (typeof redirect !== 'string' || !redirect.startsWith(prefix) || !/^[A-Za-z0-9_-]+$/.test(redirect.slice(prefix.length))) {
      throw createError(BadRequest, 'thirdLoginRedirectInvalid');
    }
    return { redirect };
  };

  // 第三方授权完成后回到交互页继续。渠道与租户只取自授权请求，不接受前端另传
  const thirdLoginStart = async ({ request, reply, uid, bindToken }) => {
    const { interaction, tenantUser, platform, tenantId, targetId } = await loadThirdLogin({ request, reply, uid });
    const redirect = await shortenInteractionRedirect(interaction.uid);
    const { redirectUrl, companyName, logo } = await tenantUser.getThirdLoginUrl({ tenantId, platform, targetId, redirect, bindToken });
    return { platform, tenantId, redirectUrl, companyName, logo };
  };

  const thirdLoginComplete = async ({ request, reply, uid, payload }) => {
    const { provider, tenantUser, platform, tenantId, targetId } = await loadThirdLogin({ request, reply, uid });
    const { user } = await tenantUser.resolveThirdLoginIdentity(Object.assign({}, payload, { tenantId, platform, targetId: targetId || payload.targetId }));
    if (String(user.tenantId) !== String(tenantId)) {
      throw createError(BadRequest, 'tenantNotAvailable');
    }
    const accountId = createMemberSubject({ tenantId, tenantUserId: user.id });
    if (!(await getIdp().identity.getMember(accountId))) {
      throw createError(BadRequest, 'tenantNotAvailable');
    }
    return finish({ provider, request, reply, result: { login: { accountId, amr: [platform] }, thirdLogin: { platform } }, merge: false });
  };

  const selectTenant = async ({ request, reply, uid, tenantId }) => {
    // tenant 步骤初选，或租户 MFA 步骤换到其他租户
    const { provider, interaction } = await loadInteraction({ request, reply, uid });
    const promptName = interaction.prompt?.name;
    if (promptName !== 'tenant' && promptName !== 'mfa') {
      throw createError(BadRequest, 'interactionPromptMismatch', { current: promptName, expected: 'tenant|mfa' });
    }
    const accountId = interaction.session?.accountId;
    const scope = services.app.scopeOfClient(interaction.params.client_id);
    if (!accountId || !(await getIdp().identity.isTenantMember(accountId, tenantId, scope))) {
      throw createError(BadRequest, 'tenantNotAvailable');
    }
    const nextId = String(tenantId);
    // MFA 页换租户：先写会话，resume 后 mfaCheck 按新租户判定
    if (promptName === 'mfa' && interaction.session?.uid) {
      await services.sessionTenant.set({ sessionUid: interaction.session.uid, accountId, tenantId: nextId });
    }
    return finish({ provider, request, reply, result: { tenant: { tenantId: nextId } } });
  };

  const loadUser = async accountId => (accountId ? getIdp().identity.getUser(accountId) : null);

  // 恢复码通过后登录先不结束，等用户选直接进入或重新绑定
  const useRecovery = async ({ scope, accountId, uid, code }) => {
    await services.accountFactors.verifyRecovery({ scope, accountId, code });
    await services.accountFactors.markRecoveryChoice({ scope, accountId, uid });
    return { recoveryChoice: true, recoveryRemaining: (await services.accountFactors.status({ accountId, scope })).recoveryRemaining };
  };

  const deadEnd = described => described.methods.length === 0 && !described.totpEnroll && !described.webauthnEnroll;

  const deny = async ({ provider, request, reply, messageId }) =>
    finish({
      provider,
      request,
      reply,
      result: { error: 'access_denied', error_description: await translator.t(request, messageId) },
      merge: false
    });

  // 把本次验证写进 amr。应用级用 app_mfa，租户级仍用 mfa，两边的 result 键也不能相同
  const finishFactor = async ({ provider, request, reply, session, method, scope }) => {
    const amrMethod = method === 'totp' || method === 'recovery' ? 'otp' : method;
    const marker = scope === 'app' ? 'app_mfa' : 'mfa';
    if (scope === 'app') {
      await services.appMfa.markSession({ sessionUid: session.uid, accountId: session.accountId, method });
    } else {
      await services.mfa.markSession({ sessionUid: session.uid, accountId: session.accountId, method });
    }
    const current = await provider.Session.findByUid(session.uid);
    const amr = [...new Set([...(current?.amr || session.amr || ['pwd']), amrMethod, marker])];
    const login = Object.assign({ accountId: session.accountId, amr, remember: !current?.transient }, current?.loginTs ? { ts: current.loginTs } : {}, current?.acr ? { acr: current.acr } : {});
    const resultKey = scope === 'app' ? 'appMfa' : 'mfa';
    return finish({ provider, request, reply, result: { login, [resultKey]: { accountId: session.accountId, method } } });
  };

  const tenantMfaPolicy = async session => {
    const current = await services.sessionTenant.get({ sessionUid: session.uid });
    const policy = current ? await getIdp().identity.getTenantMfa(current.tenantId) : { methods: ['sms'] };
    return policy.methods?.length ? policy.methods : ['sms'];
  };

  // 只剩短信且没有手机号时结束授权。还有别的方式时只拒绝这一次发送，不结束登录
  const mfaSend = async ({ request, reply, uid, method = 'sms' }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    const accountId = interaction.session?.accountId;
    const user = await loadUser(accountId);
    const allowed = await tenantMfaPolicy(interaction.session);
    services.accountFactors.assertAllowed(allowed, method);
    if (!['sms', 'email'].includes(method)) {
      throw createError(BadRequest, 'appMfaMethodRejected');
    }
    const described = await services.accountFactors.describe({ scope: 'tenant', accountId, user, allowed });
    if ((method === 'sms' && !user?.phone) || (method === 'email' && !user?.email)) {
      if (deadEnd(described)) {
        return deny({ provider, request, reply, messageId: method === 'email' ? 'mfaEmailRequired' : 'mfaPhoneRequired' });
      }
      throw createError(BadRequest, method === 'email' ? 'mfaEmailRequired' : 'mfaPhoneRequired');
    }
    return services.mfa.sendCode({ interactionUid: interaction.uid, accountId, phone: user.phone, email: user.email, method });
  };

  const mfaVerify = async ({ request, reply, uid, code, method = 'sms' }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    const { session } = interaction;
    const allowed = await tenantMfaPolicy(session);
    services.accountFactors.assertAllowed(allowed, method);
    if (method === 'recovery') {
      return useRecovery({ scope: 'tenant', accountId: session.accountId, uid: interaction.uid, code });
    }
    const verified =
      method === 'totp' ? await services.accountFactors.verifyTotp({ scope: 'tenant', accountId: session.accountId, code }) : await services.mfa.verifyCode({ interactionUid: interaction.uid, accountId: session.accountId, code });
    return finishFactor({ provider, request, reply, session, method: verified.method, scope: 'tenant' });
  };

  const assertRecoveryRebind = async ({ scope, accountId, uid, enabled }) => {
    if (enabled && !(await services.accountFactors.hasRecoveryChoice({ scope, accountId, uid }))) {
      throw createError(BadRequest, 'mfaRecoveryChoiceRequired');
    }
  };

  const factorUser = async interaction => {
    const accountId = interaction.session?.accountId;
    return { accountId, user: await loadUser(accountId) };
  };

  const mfaTotpBegin = async ({ request, reply, uid }) => {
    const { interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    const allowed = await tenantMfaPolicy(interaction.session);
    services.accountFactors.assertAllowed(allowed, 'totp');
    const { accountId, user } = await factorUser(interaction);
    await assertRecoveryRebind({ scope: 'tenant', accountId, uid: interaction.uid, enabled: (await services.accountFactors.status({ accountId, scope: 'tenant' })).totpEnabled });
    return services.accountFactors.beginTotp({ scope: 'tenant', accountId, user });
  };

  const holdRecovery = async ({ scope, accountId, uid, recoveryCodes, method }) => {
    if (!recoveryCodes?.length) {
      return null;
    }
    await services.accountFactors.markRecoveryReveal({ scope, accountId, uid, method });
    return { recoveryCodes, method };
  };

  const mfaTotpConfirm = async ({ request, reply, uid, code }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    const allowed = await tenantMfaPolicy(interaction.session);
    services.accountFactors.assertAllowed(allowed, 'totp');
    const confirmed = await services.accountFactors.confirmTotp({ scope: 'tenant', accountId: interaction.session.accountId, code });
    const pending = await holdRecovery({ scope: 'tenant', accountId: interaction.session.accountId, uid: interaction.uid, recoveryCodes: confirmed.recoveryCodes, method: 'totp' });
    if (pending) {
      return pending;
    }
    return finishFactor({ provider, request, reply, session: interaction.session, method: 'totp', scope: 'tenant' });
  };

  const mfaWebauthnOptions = async ({ request, reply, uid, enroll }) => {
    const { interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    const allowed = await tenantMfaPolicy(interaction.session);
    services.accountFactors.assertAllowed(allowed, 'webauthn');
    const { accountId, user } = await factorUser(interaction);
    const current = await services.accountFactors.status({ accountId, scope: 'tenant' });
    const register = enroll === true || (enroll !== false && current.webauthnCount === 0);
    await assertRecoveryRebind({ scope: 'tenant', accountId, uid: interaction.uid, enabled: register && current.webauthnCount > 0 });
    const publicKey = register ? await services.accountFactors.registrationOptions({ scope: 'tenant', accountId, user }) : await services.accountFactors.authenticationOptions({ scope: 'tenant', accountId });
    return { enroll: register, publicKey };
  };

  const mfaWebauthnVerify = async ({ request, reply, uid, enroll, response }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    const allowed = await tenantMfaPolicy(interaction.session);
    services.accountFactors.assertAllowed(allowed, 'webauthn');
    const accountId = interaction.session.accountId;
    if (enroll) {
      const registered = await services.accountFactors.verifyRegistration({ scope: 'tenant', accountId, response });
      const pending = await holdRecovery({ scope: 'tenant', accountId, uid: interaction.uid, recoveryCodes: registered.recoveryCodes, method: 'webauthn' });
      if (pending) {
        return pending;
      }
    } else {
      await services.accountFactors.verifyAuthentication({ scope: 'tenant', accountId, response });
    }
    return finishFactor({ provider, request, reply, session: interaction.session, method: 'webauthn', scope: 'tenant' });
  };

  const mfaRecoveryReset = async ({ request, reply, uid }) => {
    const { interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    return services.accountFactors.resetRecoveryCodes({ scope: 'tenant', accountId: interaction.session.accountId, uid: interaction.uid });
  };

  const mfaRecoveryEnter = async ({ request, reply, uid }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    await services.accountFactors.consumeRecoveryChoice({ scope: 'tenant', accountId: interaction.session.accountId, uid: interaction.uid });
    return finishFactor({ provider, request, reply, session: interaction.session, method: 'recovery', scope: 'tenant' });
  };

  const mfaRecoveryContinue = async ({ request, reply, uid, method }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    await services.accountFactors.consumeRecoveryReveal({ scope: 'tenant', accountId: interaction.session.accountId, uid: interaction.uid, method });
    return finishFactor({ provider, request, reply, session: interaction.session, method, scope: 'tenant' });
  };

  const appMfaSend = async ({ request, reply, uid, method = 'sms' }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    const accountId = interaction.session?.accountId;
    const user = await loadUser(accountId);
    const allowed = options.appMfa.methods;
    services.accountFactors.assertAllowed(allowed, method);
    if (!['sms', 'email'].includes(method)) {
      throw createError(BadRequest, 'appMfaMethodRejected');
    }
    const described = await services.accountFactors.describe({ scope: 'app', accountId, user, allowed });
    if (deadEnd(described)) {
      return deny({ provider, request, reply, messageId: 'appMfaUnavailable' });
    }
    if ((method === 'sms' && !user?.phone) || (method === 'email' && !user?.email)) {
      throw createError(BadRequest, method === 'email' ? 'mfaEmailRequired' : 'mfaPhoneRequired');
    }
    return services.appMfa.sendCode({ interactionUid: interaction.uid, accountId, method, phone: user?.phone, email: user?.email });
  };

  const appMfaVerify = async ({ request, reply, uid, code, method = 'sms' }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    const { session } = interaction;
    services.accountFactors.assertAllowed(options.appMfa.methods, method);
    if (method === 'recovery') {
      return useRecovery({ scope: 'app', accountId: session.accountId, uid: interaction.uid, code });
    }
    const verified =
      method === 'totp' ? await services.accountFactors.verifyTotp({ scope: 'app', accountId: session.accountId, code }) : await services.appMfa.verifyCode({ interactionUid: interaction.uid, accountId: session.accountId, code });
    return finishFactor({ provider, request, reply, session, method: verified.method, scope: 'app' });
  };

  const appMfaTotpBegin = async ({ request, reply, uid }) => {
    const { interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    services.accountFactors.assertAllowed(options.appMfa.methods, 'totp');
    const { accountId, user } = await factorUser(interaction);
    await assertRecoveryRebind({ scope: 'app', accountId, uid: interaction.uid, enabled: (await services.accountFactors.status({ accountId, scope: 'app' })).totpEnabled });
    return services.accountFactors.beginTotp({ scope: 'app', accountId, user });
  };

  const appMfaTotpConfirm = async ({ request, reply, uid, code }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    services.accountFactors.assertAllowed(options.appMfa.methods, 'totp');
    const confirmed = await services.accountFactors.confirmTotp({ scope: 'app', accountId: interaction.session.accountId, code });
    const pending = await holdRecovery({ scope: 'app', accountId: interaction.session.accountId, uid: interaction.uid, recoveryCodes: confirmed.recoveryCodes, method: 'totp' });
    if (pending) {
      return pending;
    }
    return finishFactor({ provider, request, reply, session: interaction.session, method: 'totp', scope: 'app' });
  };

  const appMfaWebauthnOptions = async ({ request, reply, uid, enroll }) => {
    const { interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    services.accountFactors.assertAllowed(options.appMfa.methods, 'webauthn');
    const { accountId, user } = await factorUser(interaction);
    const current = await services.accountFactors.status({ accountId, scope: 'app' });
    const register = enroll === true || (enroll !== false && current.webauthnCount === 0);
    await assertRecoveryRebind({ scope: 'app', accountId, uid: interaction.uid, enabled: register && current.webauthnCount > 0 });
    const publicKey = register ? await services.accountFactors.registrationOptions({ scope: 'app', accountId, user }) : await services.accountFactors.authenticationOptions({ scope: 'app', accountId });
    return { enroll: register, publicKey };
  };

  const appMfaWebauthnVerify = async ({ request, reply, uid, enroll, response }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    services.accountFactors.assertAllowed(options.appMfa.methods, 'webauthn');
    const accountId = interaction.session.accountId;
    if (enroll) {
      const registered = await services.accountFactors.verifyRegistration({ scope: 'app', accountId, response });
      const pending = await holdRecovery({ scope: 'app', accountId, uid: interaction.uid, recoveryCodes: registered.recoveryCodes, method: 'webauthn' });
      if (pending) {
        return pending;
      }
    } else {
      await services.accountFactors.verifyAuthentication({ scope: 'app', accountId, response });
    }
    return finishFactor({ provider, request, reply, session: interaction.session, method: 'webauthn', scope: 'app' });
  };

  const appMfaRecoveryReset = async ({ request, reply, uid }) => {
    const { interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    return services.accountFactors.resetRecoveryCodes({ scope: 'app', accountId: interaction.session.accountId, uid: interaction.uid });
  };

  const appMfaRecoveryEnter = async ({ request, reply, uid }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    await services.accountFactors.consumeRecoveryChoice({ scope: 'app', accountId: interaction.session.accountId, uid: interaction.uid });
    return finishFactor({ provider, request, reply, session: interaction.session, method: 'recovery', scope: 'app' });
  };

  const appMfaRecoveryContinue = async ({ request, reply, uid, method }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    await services.accountFactors.consumeRecoveryReveal({ scope: 'app', accountId: interaction.session.accountId, uid: interaction.uid, method });
    return finishFactor({ provider, request, reply, session: interaction.session, method, scope: 'app' });
  };

  const confirm = async ({ request, reply, uid }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'consent' });
    const { params, session, prompt } = interaction;
    let grant;
    if (interaction.grantId) {
      grant = await provider.Grant.find(interaction.grantId);
    }
    if (!grant) {
      grant = new provider.Grant({ accountId: session.accountId, clientId: params.client_id });
    }
    fillGrantFromDetails(grant, prompt.details);
    const grantId = await grant.save();
    return finish({ provider, request, reply, result: { consent: { grantId } } });
  };

  const abort = async ({ request, reply, uid }) => {
    const { provider } = await loadInteraction({ request, reply, uid });
    return finish({
      provider,
      request,
      reply,
      result: { error: 'access_denied', error_description: await translator.t(request, 'interactionAborted') },
      merge: false
    });
  };

  services.interaction = {
    details,
    login,
    thirdLoginStart,
    thirdLoginComplete,
    decodeThirdLoginRedirect,
    selectTenant,
    mfaSend,
    mfaVerify,
    mfaTotpBegin,
    mfaTotpConfirm,
    mfaWebauthnOptions,
    mfaWebauthnVerify,
    mfaRecoveryReset,
    mfaRecoveryEnter,
    mfaRecoveryContinue,
    appMfaSend,
    appMfaVerify,
    appMfaTotpBegin,
    appMfaTotpConfirm,
    appMfaWebauthnOptions,
    appMfaWebauthnVerify,
    appMfaRecoveryReset,
    appMfaRecoveryEnter,
    appMfaRecoveryContinue,
    confirm,
    abort
  };
});
