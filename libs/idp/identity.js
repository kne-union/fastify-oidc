const { appModuleCode, scopePermissions, isAppEnabledIn } = require('../utils/app-permissions');
const { COMPANY_FIELDS } = require('../utils/tenant-images');
const { TENANT_SELECT_MESSAGE_IDS } = require('../utils/error-codes');
const { isMemberSubject, parseMemberSubject } = require('../utils/member-subject');

const ACTIVE_USER_STATUS = [0, 1];
const SNAPSHOT_TENANT_FIELDS = ['themeColor', 'description', 'accountCount', 'supportLanguage', 'defaultLanguage', 'serviceStartTime', 'serviceEndTime'];

const plain = item => (item && typeof item.get === 'function' ? item.get({ plain: true }) : item);
const pickFields = (item, fields) => Object.fromEntries(fields.filter(key => item[key] !== undefined).map(key => [key, item[key]]));
const toOrgIds = member => (Array.isArray(member.tenantOrgIds) ? member.tenantOrgIds : member.tenantOrgId ? [member.tenantOrgId] : []).map(String);

/**
 * oidc-provider 与 kne 包之间的唯一桥接层：
 * 用户来自 fastify-account，租户 / 角色 / 权限来自 fastify-tenant（可选）
 */
module.exports = ({ fastify, options }) => {
  const account = () => {
    const ns = fastify[options.accountNamespace];
    if (!ns) {
      throw new Error(`fastify-oidc: 未找到 fastify.${options.accountNamespace}，IdP 模式需要先注册 @kne/fastify-account`);
    }
    return ns;
  };
  const tenant = () => options.getTenant();
  const prefix = options.appPermissionPrefix;

  const tenantEnabled = () => !!tenant();

  const getTenantPermissionCodes = async tenantId => {
    try {
      return (await tenant().services.permission.list({ tenantId })).codes || [];
    } catch (e) {
      return [];
    }
  };

  const moduleCodeOf = appCode => appModuleCode(prefix, appCode, fastify[options.name].services.app?.findByCode(appCode));

  const isAppEnabled = async (tenantId, appCode) => isAppEnabledIn(await getTenantPermissionCodes(tenantId), moduleCodeOf(appCode));

  const scopeAppPermissions = (permissions, appCode) => scopePermissions(permissions, moduleCodeOf(appCode));

  // 第三方登录的租户用户；开关关闭、成员停用、租户关闭或租户不匹配时返回 null
  // 数据库等查询异常必须抛出。吞掉后 thirdLoginComplete 会误报 tenantNotAvailable，日志里也看不到原因
  const getMember = async subject => {
    const member = parseMemberSubject(subject);
    if (!member || !options.thirdLogin.enabled || !tenantEnabled()) {
      return null;
    }
    try {
      const info = plain(await tenant().services.user.getThirdLoginTenantUserInfo({ id: member.tenantUserId }));
      return info && String(info.tenantId) === member.tenantId ? info : null;
    } catch (e) {
      if (TENANT_SELECT_MESSAGE_IDS.includes(e?.messageId)) {
        return null;
      }
      fastify.log.error({ err: e, tenantId: member.tenantId, tenantUserId: member.tenantUserId }, 'fastify-oidc: 查询第三方登录成员失败');
      throw e;
    }
  };

  const getUser = async id => {
    if (isMemberSubject(id)) {
      const info = await getMember(id);
      return info && { id, nickname: info.name, avatar: info.avatar, email: info.email, phone: info.phone, gender: info.gender, status: ACTIVE_USER_STATUS[0] };
    }
    try {
      return await account().services.user.getUser({ id });
    } catch (e) {
      return null;
    }
  };

  const isSuperAdmin = async id => {
    if (isMemberSubject(id)) {
      return false;
    }
    const check = account().services.admin?.checkIsSuperAdmin;
    const predicate = check?.kneAppMfaOriginal || check;
    if (!predicate) {
      return undefined;
    }
    try {
      return (await predicate({ id })) === true;
    } catch (e) {
      return undefined;
    }
  };

  const toProfileClaims = user => ({
    sub: String(user.id),
    name: user.nickname || undefined,
    nickname: user.nickname || undefined,
    picture: user.avatar || undefined,
    email: user.email || undefined,
    phone_number: user.phone || undefined,
    gender: user.gender || undefined,
    birthdate: user.birthday ? String(user.birthday).slice(0, 10) : undefined
  });

  const findAccount = async (ctx, sub) => {
    const user = await getUser(sub);
    if (!user || !ACTIVE_USER_STATUS.includes(user.status)) {
      return undefined;
    }
    return {
      accountId: String(user.id),
      async claims() {
        return toProfileClaims(user);
      }
    };
  };

  const verifyCredentials = async credentials => {
    const { services } = account();
    if (typeof services.account.verifyCredentials !== 'function') {
      throw new Error('fastify-oidc: 需要 @kne/fastify-account 提供 services.account.verifyCredentials，请升级 fastify-account');
    }
    return services.account.verifyCredentials(credentials);
  };

  // 租户行是否仍存在（membership 可能残留指向已删租户）
  const tenantExists = async tenantId => {
    if (!tenantEnabled() || !tenantId) {
      return false;
    }
    const detail = tenant().services.tenant?.detail;
    if (typeof detail === 'function') {
      try {
        const row = plain(await detail({ id: tenantId }));
        return !!row && row.status !== 'closed';
      } catch (e) {
        if (e?.messageId === 'tenantNotFound') {
          return false;
        }
        throw e;
      }
    }
    return true;
  };

  // appCode：只保留已开通该子应用的租户；appOpen=false（应用已停用 / 删除）时没有可用租户
  const listTenants = async (accountId, { appCode, appOpen = true } = {}) => {
    if (!tenantEnabled() || (appCode && !appOpen)) {
      return { list: [], defaultTenantId: null };
    }
    const memberTenantList = async () => {
      const info = await getMember(accountId);
      return { list: info ? [info] : [], defaultTenantId: info?.tenantId };
    };
    const { list, defaultTenantId } = isMemberSubject(accountId) ? await memberTenantList() : await tenant().services.user.tenantList({ id: accountId });
    let result = list
      .map(plain)
      // 必须有租户实体且未关闭；orphan membership（tenant 缺失）不得出现在可选列表
      .filter(item => item.status === 'open' && item.tenant && item.tenant.status === 'open')
      .map(item => ({
        tenantId: String(item.tenantId),
        tenantUserId: String(item.id),
        name: item.tenant?.name,
        logo: item.tenant?.logo,
        companyName: item.tenant?.company?.name
      }));
    if (result.length) {
      const alive = await Promise.all(result.map(item => tenantExists(item.tenantId)));
      result = result.filter((item, index) => alive[index]);
    }
    if (appCode) {
      const enabled = await Promise.all(result.map(item => isAppEnabled(item.tenantId, appCode)));
      result = result.filter((item, index) => enabled[index]);
    }
    const normalizedDefault = defaultTenantId ? String(defaultTenantId) : null;
    return {
      list: result,
      defaultTenantId: result.some(item => item.tenantId === normalizedDefault) ? normalizedDefault : result[0]?.tenantId || null
    };
  };

  const isTenantMember = async (accountId, tenantId, scope = {}) => {
    const { list } = await listTenants(accountId, scope);
    return list.some(item => item.tenantId === String(tenantId));
  };

  // 租户 MFA 配置来自 fastify-tenant 的 services.setting.getMfa；未启用租户或旧版本 fastify-tenant 没有该方法时视为未开启
  // sessionTenant 可能残留已删租户：getMfa→detail 会抛 tenantNotFound，绝不能冒泡成 authorization server_error
  const getTenantMfa = async tenantId => {
    const getMfa = tenantEnabled() && tenantId ? tenant().services.setting?.getMfa : null;
    if (typeof getMfa !== 'function') {
      return { enabled: false };
    }
    let mfa;
    try {
      mfa = (await getMfa({ tenantId })) || {};
    } catch (e) {
      if (e?.messageId === 'tenantNotFound') {
        return { enabled: false, tenantMissing: true };
      }
      throw e;
    }
    if (!mfa.enabled) {
      return { enabled: false };
    }
    const maxAge = Number(mfa.maxAge);
    return { enabled: true, methods: mfa.methods?.length ? mfa.methods : ['sms'], maxAge: Number.isFinite(maxAge) && maxAge > 0 ? Math.floor(maxAge) : 86400 };
  };

  const loadTenantUserInfo = async ({ accountId, tenantId }) => (isMemberSubject(accountId) ? getMember(accountId) : plain(await tenant().services.user.getTenantUserInfo({ id: accountId, tenantId })));

  const getTenantUserInfo = async ({ accountId, tenantId, appCode }) => {
    const info = await loadTenantUserInfo({ accountId, tenantId });
    if (!appCode) {
      return info;
    }
    return Object.assign({}, info, { permissions: scopeAppPermissions(info.permissions, appCode) });
  };

  const getTenantContext = async ({ accountId, tenantId, appCode, appOpen = true }) => {
    if (!tenantEnabled() || !tenantId || (appCode && !appOpen)) {
      return null;
    }
    if (appCode && !(await isAppEnabled(tenantId, appCode))) {
      return null;
    }
    let info;
    try {
      info = await loadTenantUserInfo({ accountId, tenantId });
    } catch (e) {
      return null;
    }
    if (!info || String(info.tenantId) !== String(tenantId)) {
      return null;
    }
    return {
      tenantId: String(info.tenantId),
      tenantUserId: String(info.id),
      roles: (info.roleDetails || []).map(role => role.code || String(role.id)).filter(Boolean),
      permissions: appCode ? scopeAppPermissions(info.permissions, appCode) : info.permissions || []
    };
  };

  // independent 子应用回拉的租户快照，id 均为宿主侧 id，权限已按应用去前缀；成员另走分页接口
  const getTenantSnapshot = async ({ tenantId, appCode, appOpen = true }) => {
    const { models, services } = tenant();
    // 宿主已删除该租户：返回 removed，子应用据此关闭托管租户（否则回拉一直失败，托管租户停在 open）
    if (!(await models.tenant.findByPk(tenantId))) {
      return { tenant: { id: String(tenantId), status: 'closed' }, enabled: false, removed: true, permissions: [], roles: [], orgs: [] };
    }
    const hostTenant = plain(await services.tenant.detail({ id: tenantId, withTenantSetting: false }));
    const codes = await getTenantPermissionCodes(tenantId);
    const enabled = appOpen && isAppEnabledIn(codes, moduleCodeOf(appCode));
    const snapshot = {
      tenant: Object.assign(pickFields(hostTenant, SNAPSHOT_TENANT_FIELDS), {
        id: String(hostTenant.id),
        name: hostTenant.name,
        status: hostTenant.status,
        logo: hostTenant.logo || null,
        companyName: hostTenant.tenantCompany?.name || hostTenant.company?.name,
        company: pickFields(plain(hostTenant.tenantCompany || hostTenant.company) || {}, COMPANY_FIELDS)
      }),
      enabled,
      permissions: [],
      roles: [],
      orgs: []
    };
    if (!enabled) {
      return snapshot;
    }
    snapshot.permissions = scopeAppPermissions(codes, appCode);
    const roles = await models.role.findAll({ where: { tenantId } });
    snapshot.roles = roles.map(plain).map(role => ({
      id: String(role.id),
      code: role.code || `role-${role.id}`,
      name: role.name,
      description: role.description,
      type: role.type,
      status: role.status,
      permissions: scopeAppPermissions(role.permissions, appCode)
    }));
    const orgs = await models.org.findAll({ where: { tenantId } });
    snapshot.orgs = orgs.map(plain).map(org => ({
      id: String(org.id),
      parentId: org.parentId != null ? String(org.parentId) : null,
      name: org.name,
      description: org.description,
      index: org.index,
      status: org.status,
      leaderTenantUserId: org.leaderUserId != null ? String(org.leaderUserId) : null
    }));
    return snapshot;
  };

  // 按宿主租户用户 id 全量同步成员；userId 可为空（Excel/手动新建尚未加入账号），子应用以 sourceId=id 落托管租户用户，有账号时再镜像
  const listTenantMembers = async ({ tenantId, currentPage = 1, perPage = 200 }) => {
    const { models } = tenant();
    const roleCodes = new Map((await models.role.findAll({ where: { tenantId } })).map(plain).map(role => [String(role.id), role.code || `role-${role.id}`]));
    const { rows, count } = await models.user.findAndCountAll({
      where: { tenantId },
      offset: perPage * (currentPage - 1),
      limit: perPage,
      order: [['createdAt', 'ASC']]
    });
    return {
      pageData: rows.map(plain).map(member => ({
        id: String(member.id),
        userId: member.userId != null ? String(member.userId) : null,
        name: member.name,
        email: member.email,
        phone: member.phone,
        avatar: member.avatar,
        status: member.status,
        roleCodes: (member.roles || []).map(id => roleCodes.get(String(id))).filter(Boolean),
        tenantOrgIds: toOrgIds(member)
      })),
      totalCount: count
    };
  };

  return {
    tenant,
    tenantEnabled,
    getUser,
    getMember,
    isSuperAdmin,
    toProfileClaims,
    findAccount,
    verifyCredentials,
    listTenants,
    isTenantMember,
    tenantExists,
    getTenantMfa,
    getTenantUserInfo,
    getTenantContext,
    isAppEnabled,
    scopePermissions: scopeAppPermissions,
    getTenantSnapshot,
    listTenantMembers
  };
};
