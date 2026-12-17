module.exports = ({ DataTypes }) => {
  return {
    model: {
      interactionUid: {
        type: DataTypes.STRING(255),
        allowNull: false,
        comment: '应用级 MFA 的交互 uid，与租户短信挑战分开'
      },
      accountId: {
        type: DataTypes.STRING(255),
        allowNull: false,
        comment: '用户 id'
      },
      method: {
        type: DataTypes.STRING(32),
        allowNull: false,
        comment: 'sms 或 email'
      },
      codeHash: {
        type: DataTypes.STRING(255),
        allowNull: false,
        comment: '验证码 HMAC，不存明文'
      },
      attempts: {
        type: DataTypes.INTEGER,
        allowNull: false,
        defaultValue: 0,
        comment: '已错误次数'
      },
      status: {
        type: DataTypes.STRING(16),
        allowNull: false,
        defaultValue: 'pending',
        comment: 'pending、verified、locked'
      },
      sentAt: {
        type: DataTypes.DATE,
        allowNull: false,
        comment: '最近一次发送时间'
      },
      expiresAt: {
        type: DataTypes.DATE,
        allowNull: false,
        comment: '验证码过期时间'
      }
    },
    options: {
      comment: '应用级 MFA 短信或邮箱验证码',
      paranoid: false,
      indexes: [{ fields: ['interaction_uid'], unique: true }, { fields: ['expires_at'] }]
    }
  };
};
