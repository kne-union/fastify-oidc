const fp = require('fastify-plugin');
const crypto = require('node:crypto');
const httpErrors = require('http-errors');
const { deriveKey } = require('../utils/crypto');
const { maskEmail, maskPhone } = require('../utils/mask');
const { createError } = require('../utils/intl');

const { BadRequest } = httpErrors;

/**
 * OIDC 交互中的短信 MFA：验证码绑定 interaction、只能用一次、限制错误次数和重发间隔；
 * 通过态按 OIDC Session.uid 保留。是否再验证只看「本会话」距上次通过是否超过该租户 maxAge；
 * 新会话 / 新设备必须重新验证。管理端重置会清凭证（见 appMfa.resetAccount）并清本表通过态。
 */
module.exports = fp(async (fastify, options) => {
  const { models, services } = fastify[options.name];
  if (!options.runtime.idpEnabled) {
    return;
  }
  const { codeTTL, maxAttempts, resendInterval, smsType } = options.mfa;
  const emailType = options.appMfa.emailType;
  const hmacKey = deriveKey(options.keyEncryptionSecret, 'mfa');

  const hashCode = (interactionUid, code) =>
    crypto
      .createHmac('sha256', hmacKey)
      .update(`${interactionUid}:${String(code).trim()}`)
      .digest('base64url');

  const sameHash = (a, b) => {
    const left = Buffer.from(a);
    const right = Buffer.from(b);
    return left.length === right.length && crypto.timingSafeEqual(left, right);
  };

  const getSessionVerifiedAt = async ({ sessionUid, accountId }) => {
    if (!sessionUid) {
      return null;
    }
    const where = { sessionUid: String(sessionUid) };
    if (accountId) {
      where.accountId = String(accountId);
    }
    const item = await models.sessionMfa.findOne({ where });
    return item ? item.verifiedAt : null;
  };

  const markSession = async ({ sessionUid, accountId, method }) => {
    const values = { accountId: String(accountId), method, verifiedAt: new Date() };
    const item = await models.sessionMfa.findOne({ where: { sessionUid } });
    if (item) {
      await item.update(values);
      return;
    }
    await models.sessionMfa.create(Object.assign({ sessionUid }, values));
  };

  const removeSession = async ({ sessionUid }) => {
    await models.sessionMfa.destroy({ where: { sessionUid } });
  };

  const isFresh = async ({ sessionUid, accountId, maxAge }) => {
    const verifiedAt = await getSessionVerifiedAt({ sessionUid, accountId });
    if (!verifiedAt) {
      return false;
    }
    const age = Number(maxAge);
    const ttl = Number.isFinite(age) && age > 0 ? Math.floor(age) : 86400;
    return Date.now() - new Date(verifiedAt).getTime() <= ttl * 1000;
  };

  // 管理端重置（解绑）：清租户级凭证 + 全部租户 MFA 通过态 / 挑战；应用级凭证不受影响
  const resetAccount = async ({ accountId }) => {
    if (!accountId) {
      return;
    }
    await fastify[options.name].services.accountFactors?.resetAll({ accountId: String(accountId), scope: 'tenant' });
    await models.sessionMfa.destroy({ where: { accountId: String(accountId) } });
    await models.mfaChallenge.destroy({ where: { accountId: String(accountId) } });
  };

  const resendAfter = challenge => (challenge ? Math.max(Math.ceil((new Date(challenge.sentAt).getTime() + resendInterval * 1000 - Date.now()) / 1000), 0) : 0);

  const getChallengeState = async ({ interactionUid }) => resendAfter(await models.mfaChallenge.findOne({ where: { interactionUid } }));

  const sendCode = async ({ interactionUid, accountId, phone, email, method = 'sms' }) => {
    const account = fastify[options.accountNamespace];
    if (typeof account?.services?.account?.sendVerificationCode !== 'function') {
      throw new Error('fastify-oidc: 短信 MFA 需要 @kne/fastify-account 提供 services.account.sendVerificationCode');
    }
    const target = method === 'email' ? email : phone;
    if (!target) {
      throw createError(BadRequest, method === 'email' ? 'mfaEmailRequired' : 'mfaPhoneRequired');
    }
    const existing = await models.mfaChallenge.findOne({ where: { interactionUid } });
    const wait = resendAfter(existing);
    if (wait > 0) {
      throw createError(BadRequest, 'mfaResendTooFrequent', { seconds: wait });
    }
    const code = await account.services.account.sendVerificationCode({
      name: target,
      type: method === 'email' ? emailType : smsType,
      options: { purpose: method === 'email' ? 'mfa-email' : 'mfa' }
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
      await models.mfaChallenge.create(Object.assign({ interactionUid }, values));
    }
    const common = { expiresIn: codeTTL, resendAfter: resendInterval };
    return method === 'email' ? Object.assign({ emailMasked: maskEmail(target) }, common) : Object.assign({ phoneMasked: maskPhone(target) }, common);
  };

  const verifyCode = async ({ interactionUid, accountId, code }) => {
    const challenge = await models.mfaChallenge.findOne({ where: { interactionUid } });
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
      await models.mfaChallenge.update({ attempts, status: locked ? 'locked' : 'pending' }, { where: { id: challenge.id, status: 'pending' } });
      throw createError(BadRequest, locked ? 'mfaTooManyAttempts' : 'mfaCodeInvalid');
    }
    // 条件更新保证并发提交同一个验证码时只有一次成功
    const [count] = await models.mfaChallenge.update({ status: 'verified' }, { where: { id: challenge.id, status: 'pending' } });
    if (count === 0) {
      throw createError(BadRequest, 'mfaCodeInvalid');
    }
    return { method: challenge.method };
  };

  const cleanup = async ({ olderThan }) => {
    const { Op } = fastify.sequelize.Sequelize;
    await models.mfaChallenge.destroy({ where: { expiresAt: { [Op.lt]: new Date() } } });
    await models.sessionMfa.destroy({ where: { updatedAt: { [Op.lt]: olderThan } } });
  };

  services.mfa = { maskPhone, getSessionVerifiedAt, markSession, removeSession, isFresh, resetAccount, getChallengeState, sendCode, verifyCode, cleanup };
});
