const fp = require('fastify-plugin');
const crypto = require('node:crypto');
const httpErrors = require('http-errors');
const { deriveKey } = require('../utils/crypto');
const { maskEmail, maskPhone } = require('../utils/mask');
const { createError } = require('../utils/intl');

const { BadRequest } = httpErrors;

/**
 * 应用级 MFA 的验证码和通过记录。与租户短信挑战、session_mfa 分开，避免同一次登录里两个步骤互相覆盖。
 * 通过态按 OIDC Session.uid 保留。是否再验证只看「本会话」距上次通过是否超过 maxAge；
 * 新会话 / 新设备必须重新验证。管理端重置会清验证器等凭证并清通过态。
 */
module.exports = fp(async (fastify, options) => {
  const { models } = fastify[options.name];
  if (!options.runtime.idpEnabled) {
    return;
  }
  const { codeTTL, maxAttempts, resendInterval, smsType } = options.mfa;
  const emailType = options.appMfa.emailType;
  const hmacKey = deriveKey(options.keyEncryptionSecret, 'app-mfa');

  const hashCode = (interactionUid, code) =>
    crypto
      .createHmac('sha256', hmacKey)
      .update(`${interactionUid}:${String(code).trim()}`)
      .digest('base64url');

  const sameHash = (left, right) => {
    const a = Buffer.from(left);
    const b = Buffer.from(right);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  };

  const resendAfter = challenge => (challenge ? Math.max(Math.ceil((new Date(challenge.sentAt).getTime() + resendInterval * 1000 - Date.now()) / 1000), 0) : 0);

  const getChallengeState = async ({ interactionUid }) => resendAfter(await models.appMfaChallenge.findOne({ where: { interactionUid } }));

  const sendCode = async ({ interactionUid, accountId, method, phone, email }) => {
    const account = fastify[options.accountNamespace];
    if (typeof account?.services?.account?.sendVerificationCode !== 'function') {
      throw new Error('fastify-oidc: 应用级 MFA 需要 @kne/fastify-account 提供 services.account.sendVerificationCode');
    }
    const target = method === 'email' ? email : phone;
    if (!target) {
      throw createError(BadRequest, method === 'email' ? 'mfaEmailRequired' : 'mfaPhoneRequired');
    }
    const existing = await models.appMfaChallenge.findOne({ where: { interactionUid } });
    const wait = resendAfter(existing);
    if (wait > 0) {
      throw createError(BadRequest, 'mfaResendTooFrequent', { seconds: wait });
    }
    const code = await account.services.account.sendVerificationCode({
      name: target,
      type: method === 'email' ? emailType : smsType,
      options: { purpose: 'app-mfa' }
    });
    const now = Date.now();
    const values = {
      accountId: String(accountId),
      method,
      codeHash: hashCode(interactionUid, code),
      attempts: 0,
      status: 'pending',
      sentAt: new Date(now),
      expiresAt: new Date(now + codeTTL * 1000)
    };
    if (existing) {
      await existing.update(values);
    } else {
      await models.appMfaChallenge.create(Object.assign({ interactionUid }, values));
    }
    const common = { expiresIn: codeTTL, resendAfter: resendInterval };
    return method === 'email' ? Object.assign({ emailMasked: maskEmail(target) }, common) : Object.assign({ phoneMasked: maskPhone(target) }, common);
  };

  const verifyCode = async ({ interactionUid, accountId, code }) => {
    const challenge = await models.appMfaChallenge.findOne({ where: { interactionUid } });
    if (!challenge || challenge.accountId !== String(accountId) || challenge.status === 'verified') {
      throw createError(BadRequest, 'mfaCodeInvalid');
    }
    if (challenge.status === 'locked') {
      throw createError(BadRequest, 'mfaTooManyAttempts');
    }
    if (new Date(challenge.expiresAt).getTime() < Date.now()) {
      throw createError(BadRequest, 'mfaCodeExpired');
    }
    if (!sameHash(challenge.codeHash, hashCode(interactionUid, code))) {
      const attempts = challenge.attempts + 1;
      const locked = attempts >= maxAttempts;
      await models.appMfaChallenge.update({ attempts, status: locked ? 'locked' : 'pending' }, { where: { id: challenge.id, status: 'pending' } });
      throw createError(BadRequest, locked ? 'mfaTooManyAttempts' : 'mfaCodeInvalid');
    }
    const [count] = await models.appMfaChallenge.update({ status: 'verified' }, { where: { id: challenge.id, status: 'pending' } });
    if (count === 0) {
      throw createError(BadRequest, 'mfaCodeInvalid');
    }
    return { method: challenge.method };
  };

  const getSessionVerifiedAt = async ({ sessionUid, accountId }) => {
    if (!sessionUid) {
      return null;
    }
    const where = { sessionUid: String(sessionUid) };
    if (accountId) {
      where.accountId = String(accountId);
    }
    const item = await models.sessionAppMfa.findOne({ where });
    return item ? item.verifiedAt : null;
  };

  const markSession = async ({ sessionUid, accountId, method }) => {
    const values = { accountId: String(accountId), method, verifiedAt: new Date() };
    const item = await models.sessionAppMfa.findOne({ where: { sessionUid } });
    if (item) {
      await item.update(values);
      return;
    }
    await models.sessionAppMfa.create(Object.assign({ sessionUid }, values));
  };

  const removeSession = async ({ sessionUid }) => {
    await models.sessionAppMfa.destroy({ where: { sessionUid } });
  };

  const isFresh = async ({ sessionUid, accountId }) => {
    const verifiedAt = await getSessionVerifiedAt({ sessionUid, accountId });
    if (!verifiedAt || !options.appMfa) {
      return false;
    }
    const age = Number(options.appMfa.maxAge);
    const ttl = Number.isFinite(age) && age > 0 ? Math.floor(age) : 86400;
    return Date.now() - new Date(verifiedAt).getTime() <= ttl * 1000;
  };

  // audience=admin 不在登录或进租户时出现，只在 acr_values=app_mfa 的提权授权里出现
  const needsPrompt = async ({ accountId, sessionUid, result, stepUp }) => {
    const config = options.appMfa;
    if (!accountId || !config || config.audience === 'off') {
      return false;
    }
    if (result?.appMfa && String(result.appMfa.accountId) === String(accountId)) {
      return false;
    }
    if (config.audience === 'admin') {
      if (!stepUp) {
        return false;
      }
      const admin = await fastify[options.name].idp.identity.isSuperAdmin(accountId);
      if (admin !== true) {
        return false;
      }
    } else if (config.audience !== 'all') {
      return false;
    }
    const verifiedAt = await getSessionVerifiedAt({ sessionUid, accountId });
    if (verifiedAt && Date.now() - new Date(verifiedAt).getTime() <= config.maxAge * 1000) {
      return false;
    }
    return true;
  };

  const cleanup = async ({ olderThan }) => {
    const { Op } = fastify.sequelize.Sequelize;
    await models.appMfaChallenge.destroy({ where: { expiresAt: { [Op.lt]: new Date() } } });
    const keepAfter = new Date(Date.now() - Math.max(options.appMfa.maxAge, 0) * 1000);
    const cutoff = olderThan < keepAfter ? olderThan : keepAfter;
    await models.sessionAppMfa.destroy({ where: { verifiedAt: { [Op.lt]: cutoff } } });
  };

  // 管理端重置（解绑）：清应用级凭证 + 应用级通过态；下次须重新绑定并验证。租户级凭证不受影响
  const resetAccount = async ({ accountId }) => {
    const id = String(accountId);
    await fastify[options.name].services.accountFactors.resetAll({ accountId: id, scope: 'app' });
    await models.sessionAppMfa.destroy({ where: { accountId: id } });
    await models.appMfaChallenge.destroy({ where: { accountId: id } });
  };

  fastify[options.name].services.appMfa = {
    maskEmail,
    sendCode,
    verifyCode,
    getChallengeState,
    getSessionVerifiedAt,
    markSession,
    removeSession,
    isFresh,
    needsPrompt,
    resetAccount,
    cleanup
  };
});
