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
      credentialId: {
        type: DataTypes.STRING(512),
        allowNull: false,
        comment: 'credential id，base64url'
      },
      publicKey: {
        type: DataTypes.TEXT,
        allowNull: false,
        comment: '公钥，base64url'
      },
      counter: {
        type: DataTypes.INTEGER,
        allowNull: false,
        defaultValue: 0,
        comment: '签名计数器'
      }
    },
    options: {
      comment: '账号的本机 navigator.credentials 凭证，按级别分开登记',
      paranoid: false,
      hooks: { beforeSync: ensureFactorScope({ sequelize, DataTypes }) },
      indexes: [{ fields: ['credential_id'], unique: true }, { fields: ['account_id', 'scope'] }]
    }
  };
};
