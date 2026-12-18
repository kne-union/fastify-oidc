const fp = require('fastify-plugin');
const crypto = require('node:crypto');
const httpErrors = require('http-errors');
const { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } = require('@simplewebauthn/server');
const { decrypt, deriveKey, encrypt } = require('../utils/crypto');
const { maskEmail, maskPhone } = require('../utils/mask');
const { decodeBase32, encodeBase32, matchTotp, otpauthUrl } = require('../utils/totp');
const { createError } = require('../utils/intl');

const { BadRequest } = httpErrors;

const METHODS = ['sms', 'email', 'totp', 'webauthn'];
const SCOPES = ['app', 'tenant'];
const CHALLENGE_TTL = 5 * 60 * 1000;
const RECOVERY_REVEAL_TTL = 30 * 60 * 1000;
const RECOVERY_REVEAL = 'recovery-reveal';
const RECOVERY_CHOICE = 'recovery-choice';
const RECOVERY_COUNT = 8;

/**
 * 账号级验证因子。应用级（scope=app）和租户级（scope=tenant）各自一套验证器密钥、恢复码和本机凭证，互不通用。
 */
module.exports = fp(async (fastify, options) => {
  const { models } = fastify[options.name];
  if (!options.runtime.idpEnabled) {
    return;
  }
  const { maxAttempts } = options.mfa;
  const recoveryKey = deriveKey(options.keyEncryptionSecret, 'mfa-recovery');

  const accountIdOf = accountId => String(accountId);

  const scopeOf = scope => {
    if (!SCOPES.includes(scope)) {
      throw new Error(`accountFactors scope must be one of ${SCOPES.join('/')}, got ${scope}`);
    }
    return scope;
  };

  const whereOf = (accountId, scope) => ({ accountId: accountIdOf(accountId), scope: scopeOf(scope) });

  // challenge 表按 purpose 唯一，级别拼进 purpose，避免两边的登记 / 验证 challenge 互相覆盖
  const purposeOf = (scope, purpose) => `${scopeOf(scope)}:${purpose}`;

  const relyingParty = () => {
    const url = new URL(options.origin);
    return { rpID: url.hostname, origin: url.origin, issuer: options.appMfa.issuer || 'OIDC', image: options.appMfa.image || '' };
  };

  const hashRecovery = code => crypto.createHmac('sha256', recoveryKey).update(String(code).replace(/-/g, '').toLowerCase()).digest('base64url');

  const sameHash = (left, right) => {
    const a = Buffer.from(left);
    const b = Buffer.from(right);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  };

  const findTotp = ({ accountId, scope }) => models.accountTotp.findOne({ where: whereOf(accountId, scope) });

  const status = async ({ accountId, scope }) => {
    const row = await findTotp({ accountId, scope });
    const webauthnCount = await models.accountWebauthn.count({ where: whereOf(accountId, scope) });
    const recoveryRemaining = await models.accountRecoveryCode.count({ where: Object.assign(whereOf(accountId, scope), { usedAt: null }) });
    return { totpEnabled: !!(row && row.secret && row.confirmedAt), webauthnCount, recoveryRemaining };
  };

  const describe = async ({ accountId, scope, user, allowed }) => {
    const configured = (allowed || []).filter(item => METHODS.includes(item));
    const current = await status({ accountId, scope });
    const methods = configured.filter(method => {
      if (method === 'sms') {
        return !!user?.phone;
      }
      if (method === 'email') {
        return !!user?.email;
      }
      if (method === 'totp') {
        return current.totpEnabled;
      }
      if (method === 'webauthn') {
        return current.webauthnCount > 0;
      }
      return false;
    });
    return {
      configured,
      methods,
      totpEnroll: configured.includes('totp') && !current.totpEnabled,
      webauthnEnroll: configured.includes('webauthn') && current.webauthnCount === 0,
      phoneMasked: user?.phone ? maskPhone(user.phone) : null,
      emailMasked: user?.email ? maskEmail(user.email) : null,
      totpEnabled: current.totpEnabled,
      webauthnCount: current.webauthnCount,
      recoveryRemaining: current.recoveryRemaining
    };
  };

  const assertAllowed = (allowed, method) => {
    const list = allowed || [];
    if (method === 'recovery') {
      if (list.includes('totp') || list.includes('webauthn')) {
        return;
      }
      throw createError(BadRequest, 'appMfaMethodRejected');
    }
    if (!list.includes(method)) {
      throw createError(BadRequest, 'appMfaMethodRejected');
    }
  };

  const accountLabel = user => user?.email || user?.phone || '';

  const assertTotpOpen = row => {
    if (row?.lockedUntil && new Date(row.lockedUntil).getTime() > Date.now()) {
      throw createError(BadRequest, 'mfaTooManyAttempts');
    }
  };

  const failTotp = async row => {
    const attempts = (row.attempts || 0) + 1;
    const locked = attempts >= maxAttempts;
    await row.update({ attempts, lockedUntil: locked ? new Date(Date.now() + options.mfa.codeTTL * 1000) : null });
    throw createError(BadRequest, locked ? 'mfaTooManyAttempts' : 'mfaCodeInvalid');
  };

  const beginTotp = async ({ accountId, scope, user }) => {
    const secret = encodeBase32(crypto.randomBytes(20));
    const label = accountLabel(user) || accountIdOf(accountId);
    const { issuer, image } = relyingParty();
    const values = { pendingSecret: encrypt(options.keyEncryptionSecret, secret) };
    const row = await findTotp({ accountId, scope });
    if (row) {
      await row.update(values);
    } else {
      await models.accountTotp.create(Object.assign(whereOf(accountId, scope), values));
    }
    return { secret, otpauthUrl: otpauthUrl({ issuer, account: label, secret, image }) };
  };

  const replaceRecovery = async ({ accountId, scope }) => {
    const where = whereOf(accountId, scope);
    await models.accountRecoveryCode.destroy({ where });
    const codes = Array.from({ length: RECOVERY_COUNT }, () => {
      const raw = crypto.randomBytes(4).toString('hex');
      return `${raw.slice(0, 4)}-${raw.slice(4)}`;
    });
    await models.accountRecoveryCode.bulkCreate(codes.map(code => Object.assign({}, where, { codeHash: hashRecovery(code) })));
    return codes;
  };

  const confirmTotp = async ({ accountId, scope, code }) => {
    const row = await findTotp({ accountId, scope });
    if (!row?.pendingSecret) {
      throw createError(BadRequest, 'appMfaFactorMissing');
    }
    let secret;
    try {
      secret = decrypt(options.keyEncryptionSecret, row.pendingSecret);
    } catch (e) {
      throw createError(BadRequest, 'appMfaFactorMissing');
    }
    const step = matchTotp(decodeBase32(secret), code);
    if (!step) {
      throw createError(BadRequest, 'mfaCodeInvalid');
    }
    await row.update({
      secret: row.pendingSecret,
      pendingSecret: null,
      confirmedAt: row.confirmedAt || new Date(),
      lastStep: step,
      attempts: 0,
      lockedUntil: null
    });
    return { recoveryCodes: await replaceRecovery({ accountId, scope }), method: 'totp' };
  };

  const recoveryRemainingCount = ({ accountId, scope }) => models.accountRecoveryCode.count({ where: Object.assign(whereOf(accountId, scope), { usedAt: null }) });

  const saveChallenge = async ({ accountId, scope, purpose, challenge, ttl = CHALLENGE_TTL }) => {
    const where = { accountId: accountIdOf(accountId), purpose: purposeOf(scope, purpose) };
    const values = { challenge, expiresAt: new Date(Date.now() + ttl) };
    const row = await models.webauthnChallenge.findOne({ where });
    if (row) {
      await row.update(values);
      return;
    }
    await models.webauthnChallenge.create(Object.assign({}, where, values));
  };

  const findChallenge = ({ accountId, scope, purpose }) => models.webauthnChallenge.findOne({ where: { accountId: accountIdOf(accountId), purpose: purposeOf(scope, purpose) } });

  const dropChallenge = ({ accountId, scope, purpose }) => models.webauthnChallenge.destroy({ where: { accountId: accountIdOf(accountId), purpose: purposeOf(scope, purpose) } });

  const takeChallenge = async ({ accountId, scope, purpose }) => {
    const row = await findChallenge({ accountId, scope, purpose });
    if (!row || new Date(row.expiresAt).getTime() < Date.now()) {
      throw createError(BadRequest, 'mfaCodeExpired');
    }
    const challenge = row.challenge;
    await row.destroy();
    return challenge;
  };

  const markRecoveryReveal = ({ accountId, scope, uid, method }) => saveChallenge({ accountId, scope, purpose: RECOVERY_REVEAL, challenge: `${uid}:${method}`, ttl: RECOVERY_REVEAL_TTL });

  const assertRecoveryReveal = async ({ accountId, scope, uid, method }) => {
    const row = await findChallenge({ accountId, scope, purpose: RECOVERY_REVEAL });
    const expected = method ? `${uid}:${method}` : `${uid}:`;
    const matched = row && (method ? row.challenge === expected : String(row.challenge).startsWith(expected));
    if (!matched || new Date(row.expiresAt).getTime() < Date.now()) {
      throw createError(BadRequest, 'mfaCodeExpired');
    }
  };

  const clearRecoveryReveal = ({ accountId, scope }) => dropChallenge({ accountId, scope, purpose: RECOVERY_REVEAL });

  const markRecoveryChoice = ({ accountId, scope, uid }) => saveChallenge({ accountId, scope, purpose: RECOVERY_CHOICE, challenge: uid, ttl: RECOVERY_REVEAL_TTL });

  const hasRecoveryChoice = async ({ accountId, scope, uid }) => {
    const row = await findChallenge({ accountId, scope, purpose: RECOVERY_CHOICE });
    return !!(row && row.challenge === String(uid) && new Date(row.expiresAt).getTime() >= Date.now());
  };

  const consumeRecoveryChoice = async ({ accountId, scope, uid }) => {
    if (!(await hasRecoveryChoice({ accountId, scope, uid }))) {
      throw createError(BadRequest, 'mfaRecoveryChoiceRequired');
    }
    await dropChallenge({ accountId, scope, purpose: RECOVERY_CHOICE });
  };

  const dropRecoveryIfNoFactor = async ({ accountId, scope }) => {
    const current = await status({ accountId, scope });
    if (!current.totpEnabled && current.webauthnCount === 0) {
      await models.accountRecoveryCode.destroy({ where: whereOf(accountId, scope) });
      await clearRecoveryReveal({ accountId, scope });
    }
  };

  const verifyTotp = async ({ accountId, scope, code }) => {
    const row = await findTotp({ accountId, scope });
    if (!row?.secret || !row.confirmedAt) {
      throw createError(BadRequest, 'appMfaFactorMissing');
    }
    assertTotpOpen(row);
    let secret;
    try {
      secret = decrypt(options.keyEncryptionSecret, row.secret);
    } catch (e) {
      throw createError(BadRequest, 'appMfaFactorMissing');
    }
    const step = matchTotp(decodeBase32(secret), code, { lastStep: row.lastStep });
    if (!step) {
      return failTotp(row);
    }
    await row.update({ lastStep: step, attempts: 0, lockedUntil: null });
    return { method: 'totp' };
  };

  const verifyRecovery = async ({ accountId, scope, code }) => {
    const rows = await models.accountRecoveryCode.findAll({ where: Object.assign(whereOf(accountId, scope), { usedAt: null }) });
    const hashed = hashRecovery(code);
    const matched = rows.find(row => sameHash(row.codeHash, hashed));
    if (!matched) {
      throw createError(BadRequest, 'mfaCodeInvalid');
    }
    const [count] = await models.accountRecoveryCode.update({ usedAt: new Date() }, { where: { id: matched.id, usedAt: null } });
    if (count === 0) {
      throw createError(BadRequest, 'mfaCodeInvalid');
    }
    return { method: 'recovery' };
  };

  const disableTotp = async ({ accountId, scope }) => {
    const row = await findTotp({ accountId, scope });
    if (row) {
      await row.update({ secret: null, pendingSecret: null, confirmedAt: null, lastStep: null, attempts: 0, lockedUntil: null });
    }
    await dropRecoveryIfNoFactor({ accountId, scope });
  };

  const regenerateRecovery = async ({ accountId, scope, code }) => {
    await verifyTotp({ accountId, scope, code });
    return { recoveryCodes: await replaceRecovery({ accountId, scope }) };
  };

  const resetRecoveryCodes = async ({ accountId, scope, uid }) => {
    await assertRecoveryReveal({ accountId, scope, uid });
    return { recoveryCodes: await replaceRecovery({ accountId, scope }) };
  };

  const consumeRecoveryReveal = async ({ accountId, scope, uid, method }) => {
    if (method !== 'totp' && method !== 'webauthn') {
      throw createError(BadRequest, 'appMfaMethodRejected');
    }
    await assertRecoveryReveal({ accountId, scope, uid, method });
    await clearRecoveryReveal({ accountId, scope });
  };

  const listWebauthn = async ({ accountId, scope }) => {
    const rows = await models.accountWebauthn.findAll({ where: whereOf(accountId, scope), order: [['id', 'ASC']] });
    return rows.map(row => ({ id: row.id, createdAt: row.createdAt }));
  };

  const registrationOptions = async ({ accountId, scope, user }) => {
    const { rpID, issuer } = relyingParty();
    const label = accountLabel(user) || accountIdOf(accountId);
    const existing = await models.accountWebauthn.findAll({ where: whereOf(accountId, scope) });
    const publicKey = await generateRegistrationOptions({
      rpName: issuer,
      rpID,
      // 两个级别各登记各的凭证，userID 带上级别，认证器即便存成可发现凭证也不会互相覆盖
      userID: `${accountIdOf(accountId)}:${scopeOf(scope)}`,
      userName: label,
      userDisplayName: user?.nickname || label,
      attestationType: 'none',
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'discouraged' },
      excludeCredentials: existing.map(item => ({ id: Buffer.from(item.credentialId, 'base64url'), type: 'public-key' }))
    });
    await saveChallenge({ accountId, scope, purpose: 'registration', challenge: publicKey.challenge });
    return publicKey;
  };

  const authenticationOptions = async ({ accountId, scope }) => {
    const rows = await models.accountWebauthn.findAll({ where: whereOf(accountId, scope) });
    if (rows.length === 0) {
      throw createError(BadRequest, 'appMfaFactorMissing');
    }
    const { rpID } = relyingParty();
    const publicKey = await generateAuthenticationOptions({
      rpID,
      userVerification: 'required',
      allowCredentials: rows.map(item => ({ id: Buffer.from(item.credentialId, 'base64url'), type: 'public-key' }))
    });
    await saveChallenge({ accountId, scope, purpose: 'authentication', challenge: publicKey.challenge });
    return publicKey;
  };

  const verifyRegistration = async ({ accountId, scope, response }) => {
    const expectedChallenge = await takeChallenge({ accountId, scope, purpose: 'registration' });
    const { origin, rpID } = relyingParty();
    let verification;
    try {
      verification = await verifyRegistrationResponse({ response, expectedChallenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true });
    } catch (e) {
      throw createError(BadRequest, 'appMfaWebauthnFailed');
    }
    if (!verification.verified || !verification.registrationInfo) {
      throw createError(BadRequest, 'appMfaWebauthnFailed');
    }
    const info = verification.registrationInfo;
    await models.accountWebauthn.create(
      Object.assign(whereOf(accountId, scope), {
        credentialId: Buffer.from(info.credentialID).toString('base64url'),
        publicKey: Buffer.from(info.credentialPublicKey).toString('base64url'),
        counter: info.counter || 0
      })
    );
    const recoveryCodes = (await recoveryRemainingCount({ accountId, scope })) === 0 ? await replaceRecovery({ accountId, scope }) : null;
    return { method: 'webauthn', recoveryCodes };
  };

  const verifyAuthentication = async ({ accountId, scope, response }) => {
    const expectedChallenge = await takeChallenge({ accountId, scope, purpose: 'authentication' });
    const credentialId = response?.id;
    const row = credentialId ? await models.accountWebauthn.findOne({ where: Object.assign(whereOf(accountId, scope), { credentialId }) }) : null;
    if (!row) {
      throw createError(BadRequest, 'appMfaWebauthnFailed');
    }
    const { origin, rpID } = relyingParty();
    let verification;
    try {
      verification = await verifyAuthenticationResponse({
        response,
        expectedChallenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        requireUserVerification: true,
        authenticator: {
          credentialID: Buffer.from(row.credentialId, 'base64url'),
          credentialPublicKey: Buffer.from(row.publicKey, 'base64url'),
          counter: row.counter
        }
      });
    } catch (e) {
      throw createError(BadRequest, 'appMfaWebauthnFailed');
    }
    if (!verification.verified) {
      throw createError(BadRequest, 'appMfaWebauthnFailed');
    }
    await row.update({ counter: verification.authenticationInfo.newCounter });
    return { method: 'webauthn' };
  };

  // 管理端「重置二次验证」：只清本级别的验证器 / 本机凭证 / 恢复码，下次须重新绑定；另一级别不受影响
  const resetAll = async ({ accountId, scope }) => {
    const where = whereOf(accountId, scope);
    await models.accountTotp.destroy({ where });
    await models.accountWebauthn.destroy({ where });
    await models.accountRecoveryCode.destroy({ where });
    const { Op } = fastify.sequelize.Sequelize;
    await models.webauthnChallenge.destroy({ where: { accountId: accountIdOf(accountId), purpose: { [Op.like]: `${scopeOf(scope)}:%` } } });
  };

  const removeWebauthn = async ({ accountId, scope, id }) => {
    const count = await models.accountWebauthn.destroy({ where: Object.assign(whereOf(accountId, scope), { id }) });
    if (count === 0) {
      throw createError(BadRequest, 'appMfaFactorMissing');
    }
    await dropRecoveryIfNoFactor({ accountId, scope });
  };

  const cleanup = async () => {
    const { Op } = fastify.sequelize.Sequelize;
    await models.webauthnChallenge.destroy({ where: { expiresAt: { [Op.lt]: new Date() } } });
  };

  fastify[options.name].services.accountFactors = {
    METHODS,
    SCOPES,
    status,
    describe,
    assertAllowed,
    beginTotp,
    confirmTotp,
    verifyTotp,
    verifyRecovery,
    disableTotp,
    regenerateRecovery,
    resetRecoveryCodes,
    markRecoveryReveal,
    consumeRecoveryReveal,
    markRecoveryChoice,
    hasRecoveryChoice,
    consumeRecoveryChoice,
    registrationOptions,
    authenticationOptions,
    verifyRegistration,
    verifyAuthentication,
    listWebauthn,
    removeWebauthn,
    resetAll,
    cleanup
  };
});
