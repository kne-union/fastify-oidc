module.exports = ({ DataTypes }) => {
  return {
    model: {
      sessionUid: {
        type: DataTypes.STRING(255),
        allowNull: false,
        comment: 'oidc-provider Session uid'
      },
      accountId: {
        type: DataTypes.STRING(255),
        allowNull: false,
        comment: '用户 id'
      },
      method: {
        type: DataTypes.STRING(32),
        allowNull: false,
        comment: '本次应用级 MFA 方式：sms、email、totp、webauthn、recovery'
      },
      verifiedAt: {
        type: DataTypes.DATE,
        allowNull: false,
        comment: '该账号最近一次通过应用级 MFA 的时间'
      }
    },
    options: {
      comment: 'OIDC 会话的应用级 MFA 记录，与租户 session_mfa 分开',
      paranoid: false,
      indexes: [{ fields: ['session_uid'], unique: true }]
    }
  };
};
