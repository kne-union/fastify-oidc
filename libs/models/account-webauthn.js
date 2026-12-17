module.exports = ({ DataTypes }) => {
  return {
    model: {
      accountId: {
        type: DataTypes.STRING(255),
        allowNull: false,
        comment: '用户 id'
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
      comment: '账号的本机 navigator.credentials 凭证，应用级和租户级 MFA 共用',
      paranoid: false,
      indexes: [{ fields: ['credential_id'], unique: true }, { fields: ['account_id'] }]
    }
  };
};
