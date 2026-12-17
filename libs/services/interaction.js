const fp = require('fastify-plugin');
const httpErrors = require('http-errors');
const { fillGrantFromDetails } = require('../idp/grant-helpers');
const { createError } = require('../utils/intl');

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
      const current = await services.sessionTenant.get({ sessionUid: session.uid });
      const policy = current ? await identity.getTenantMfa(current.tenantId) : { enabled: false, methods: ['sms'] };
      const allowed = policy.methods?.length ? policy.methods : ['sms'];
      const described = await services.accountFactors.describe({ accountId: session.accountId, user: output.user, allowed });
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
        recoveryChoice: await services.accountFactors.hasRecoveryChoice({ accountId: session.accountId, uid: interaction.uid }),
        resendAfter: await services.mfa.getChallengeState({ interactionUid: interaction.uid })
      };
    }
    if (prompt.name === 'app_mfa' && session?.accountId) {
      const described = await services.accountFactors.describe({ accountId: session.accountId, user: output.user, allowed: options.appMfa.methods });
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
        recoveryChoice: await services.accountFactors.hasRecoveryChoice({ accountId: session.accountId, uid: interaction.uid }),
        unavailable: described.methods.length === 0 && !described.totpEnroll && !described.webauthnEnroll,
        resendAfter: await services.appMfa.getChallengeState({ interactionUid: interaction.uid })
      };
    }
    return output;
  };

  const login = async ({ request, reply, uid, credentials, remember = true }) => {
    const { provider } = await loadInteraction({ request, reply, uid, prompt: 'login' });
    const { status, user } = await getIdp().identity.verifyCredentials(credentials);
    if (!user) {
      return { status };
    }
    return finish({
      provider,
      request,
      reply,
      result: { login: { accountId: String(user.id), remember: remember !== false, amr: ['pwd'] } },
      merge: false
    });
  };

  const selectTenant = async ({ request, reply, uid, tenantId }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'tenant' });
    const accountId = interaction.session?.accountId;
    const scope = services.app.scopeOfClient(interaction.params.client_id);
    if (!accountId || !(await getIdp().identity.isTenantMember(accountId, tenantId, scope))) {
      throw createError(BadRequest, 'tenantNotAvailable');
    }
    return finish({ provider, request, reply, result: { tenant: { tenantId: String(tenantId) } } });
  };

  const loadUser = async accountId => (accountId ? getIdp().identity.getUser(accountId) : null);

  // 恢复码通过后登录先不结束，等用户选直接进入或重新绑定
  const useRecovery = async ({ accountId, uid, code }) => {
    await services.accountFactors.verifyRecovery({ accountId, code });
    await services.accountFactors.markRecoveryChoice({ accountId, uid });
    return { recoveryChoice: true, recoveryRemaining: (await services.accountFactors.status(accountId)).recoveryRemaining };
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
    const described = await services.accountFactors.describe({ accountId, user, allowed });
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
      return useRecovery({ accountId: session.accountId, uid: interaction.uid, code });
    }
    const verified = method === 'totp' ? await services.accountFactors.verifyTotp({ accountId: session.accountId, code }) : await services.mfa.verifyCode({ interactionUid: interaction.uid, accountId: session.accountId, code });
    return finishFactor({ provider, request, reply, session, method: verified.method, scope: 'tenant' });
  };

  const assertRecoveryRebind = async ({ accountId, uid, enabled }) => {
    if (enabled && !(await services.accountFactors.hasRecoveryChoice({ accountId, uid }))) {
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
    await assertRecoveryRebind({ accountId, uid: interaction.uid, enabled: (await services.accountFactors.status(accountId)).totpEnabled });
    return services.accountFactors.beginTotp({ accountId, user });
  };

  const holdRecovery = async ({ accountId, uid, recoveryCodes, method }) => {
    if (!recoveryCodes?.length) {
      return null;
    }
    await services.accountFactors.markRecoveryReveal({ accountId, uid, method });
    return { recoveryCodes, method };
  };

  const mfaTotpConfirm = async ({ request, reply, uid, code }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    const allowed = await tenantMfaPolicy(interaction.session);
    services.accountFactors.assertAllowed(allowed, 'totp');
    const confirmed = await services.accountFactors.confirmTotp({ accountId: interaction.session.accountId, code });
    const pending = await holdRecovery({ accountId: interaction.session.accountId, uid: interaction.uid, recoveryCodes: confirmed.recoveryCodes, method: 'totp' });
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
    const current = await services.accountFactors.status(accountId);
    const register = enroll === true || (enroll !== false && current.webauthnCount === 0);
    await assertRecoveryRebind({ accountId, uid: interaction.uid, enabled: register && current.webauthnCount > 0 });
    const publicKey = register ? await services.accountFactors.registrationOptions({ accountId, user }) : await services.accountFactors.authenticationOptions({ accountId });
    return { enroll: register, publicKey };
  };

  const mfaWebauthnVerify = async ({ request, reply, uid, enroll, response }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    const allowed = await tenantMfaPolicy(interaction.session);
    services.accountFactors.assertAllowed(allowed, 'webauthn');
    const accountId = interaction.session.accountId;
    if (enroll) {
      const registered = await services.accountFactors.verifyRegistration({ accountId, response });
      const pending = await holdRecovery({ accountId, uid: interaction.uid, recoveryCodes: registered.recoveryCodes, method: 'webauthn' });
      if (pending) {
        return pending;
      }
    } else {
      await services.accountFactors.verifyAuthentication({ accountId, response });
    }
    return finishFactor({ provider, request, reply, session: interaction.session, method: 'webauthn', scope: 'tenant' });
  };

  const mfaRecoveryReset = async ({ request, reply, uid }) => {
    const { interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    return services.accountFactors.resetRecoveryCodes({ accountId: interaction.session.accountId, uid: interaction.uid });
  };

  const mfaRecoveryEnter = async ({ request, reply, uid }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    await services.accountFactors.consumeRecoveryChoice({ accountId: interaction.session.accountId, uid: interaction.uid });
    return finishFactor({ provider, request, reply, session: interaction.session, method: 'recovery', scope: 'tenant' });
  };

  const mfaRecoveryContinue = async ({ request, reply, uid, method }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'mfa' });
    await services.accountFactors.consumeRecoveryReveal({ accountId: interaction.session.accountId, uid: interaction.uid, method });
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
    const described = await services.accountFactors.describe({ accountId, user, allowed });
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
      return useRecovery({ accountId: session.accountId, uid: interaction.uid, code });
    }
    const verified = method === 'totp' ? await services.accountFactors.verifyTotp({ accountId: session.accountId, code }) : await services.appMfa.verifyCode({ interactionUid: interaction.uid, accountId: session.accountId, code });
    return finishFactor({ provider, request, reply, session, method: verified.method, scope: 'app' });
  };

  const appMfaTotpBegin = async ({ request, reply, uid }) => {
    const { interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    services.accountFactors.assertAllowed(options.appMfa.methods, 'totp');
    const { accountId, user } = await factorUser(interaction);
    await assertRecoveryRebind({ accountId, uid: interaction.uid, enabled: (await services.accountFactors.status(accountId)).totpEnabled });
    return services.accountFactors.beginTotp({ accountId, user });
  };

  const appMfaTotpConfirm = async ({ request, reply, uid, code }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    services.accountFactors.assertAllowed(options.appMfa.methods, 'totp');
    const confirmed = await services.accountFactors.confirmTotp({ accountId: interaction.session.accountId, code });
    const pending = await holdRecovery({ accountId: interaction.session.accountId, uid: interaction.uid, recoveryCodes: confirmed.recoveryCodes, method: 'totp' });
    if (pending) {
      return pending;
    }
    return finishFactor({ provider, request, reply, session: interaction.session, method: 'totp', scope: 'app' });
  };

  const appMfaWebauthnOptions = async ({ request, reply, uid, enroll }) => {
    const { interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    services.accountFactors.assertAllowed(options.appMfa.methods, 'webauthn');
    const { accountId, user } = await factorUser(interaction);
    const current = await services.accountFactors.status(accountId);
    const register = enroll === true || (enroll !== false && current.webauthnCount === 0);
    await assertRecoveryRebind({ accountId, uid: interaction.uid, enabled: register && current.webauthnCount > 0 });
    const publicKey = register ? await services.accountFactors.registrationOptions({ accountId, user }) : await services.accountFactors.authenticationOptions({ accountId });
    return { enroll: register, publicKey };
  };

  const appMfaWebauthnVerify = async ({ request, reply, uid, enroll, response }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    services.accountFactors.assertAllowed(options.appMfa.methods, 'webauthn');
    const accountId = interaction.session.accountId;
    if (enroll) {
      const registered = await services.accountFactors.verifyRegistration({ accountId, response });
      const pending = await holdRecovery({ accountId, uid: interaction.uid, recoveryCodes: registered.recoveryCodes, method: 'webauthn' });
      if (pending) {
        return pending;
      }
    } else {
      await services.accountFactors.verifyAuthentication({ accountId, response });
    }
    return finishFactor({ provider, request, reply, session: interaction.session, method: 'webauthn', scope: 'app' });
  };

  const appMfaRecoveryReset = async ({ request, reply, uid }) => {
    const { interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    return services.accountFactors.resetRecoveryCodes({ accountId: interaction.session.accountId, uid: interaction.uid });
  };

  const appMfaRecoveryEnter = async ({ request, reply, uid }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    await services.accountFactors.consumeRecoveryChoice({ accountId: interaction.session.accountId, uid: interaction.uid });
    return finishFactor({ provider, request, reply, session: interaction.session, method: 'recovery', scope: 'app' });
  };

  const appMfaRecoveryContinue = async ({ request, reply, uid, method }) => {
    const { provider, interaction } = await loadInteraction({ request, reply, uid, prompt: 'app_mfa' });
    await services.accountFactors.consumeRecoveryReveal({ accountId: interaction.session.accountId, uid: interaction.uid, method });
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
