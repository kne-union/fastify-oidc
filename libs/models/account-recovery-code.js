const ensureFactorScope = require('../utils/ensure-factor-scope');

module.exports = ({ sequelize, DataTypes }) => {
  return {
    model: {
      accountId: {
        type: DataTypes.STRING(255),
        allowNull: false,
        comment: '用户 id'
      },
      scope: {
        type: DataTypes.STRING(16),
        allowNull: false,
        defaultValue: 'app',
        comment: '所属级别：app 应用级 / tenant 租户级，两级各自独立'
      },
      codeHash: {
        type: DataTypes.STRING(255),
        allowNull: false,
        comment: '恢复码 HMAC'
      },
      usedAt: {
        type: DataTypes.DATE,
        allowNull: true,
        comment: '使用时间，空表示未使用'
      }
    },
    options: {
      comment: '验证器丢失时的一次性恢复码',
      paranoid: false,
      hooks: { beforeSync: ensureFactorScope({ sequelize, DataTypes }) },
      indexes: [{ fields: ['account_id', 'scope'] }]
    }
  };
};
