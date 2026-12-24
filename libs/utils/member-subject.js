/**
 * 第三方登录（企业微信 / 钉钉 / 北森）的主体是租户用户，不是平台账号：sub = tenant-user:{tenantId}:{tenantUserId}。
 * 该身份只在这一个租户内有效，即使成员绑定了平台账号也不能换成平台账号，否则控制企业通讯录的人可以进入成员的其他租户。
 */
const PREFIX = 'tenant-user:';

const createMemberSubject = ({ tenantId, tenantUserId }) => `${PREFIX}${tenantId}:${tenantUserId}`;

const isMemberSubject = subject => typeof subject === 'string' && subject.startsWith(PREFIX);

const parseMemberSubject = subject => {
  if (!isMemberSubject(subject)) {
    return null;
  }
  const [tenantId, tenantUserId, ...rest] = subject.slice(PREFIX.length).split(':');
  return tenantId && tenantUserId && !rest.length ? { tenantId, tenantUserId } : null;
};

module.exports = { createMemberSubject, isMemberSubject, parseMemberSubject };
