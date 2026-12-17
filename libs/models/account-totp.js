module.exports = ({ DataTypes }) => {
  return {
    model: {
      accountId: {
        type: DataTypes.STRING(255),
        allowNull: false,
        comment: '用户 id'
      },
      secret: {
        type: DataTypes.TEXT,
        allowNull: true,
        comment: '已确认的 TOTP 密钥，AES-GCM 密文'
      },
      pendingSecret: {
        type: DataTypes.TEXT,
        allowNull: true,
        comment: '待确认的 TOTP 密钥，确认前不影响已启用的验证器'
      },
      confirmedAt: {
        type: DataTypes.DATE,
        allowNull: true,
        comment: '确认启用的时间'
      },
      lastStep: {
        type: DataTypes.STRING(32),
        allowNull: true,
        comment: '最近一次接受的 30 秒时间步，防止同一个动态码再用'
      },
      attempts: {
        type: DataTypes.INTEGER,
        allowNull: false,
        defaultValue: 0,
        comment: '连续错误次数'
      },
      lockedUntil: {
        type: DataTypes.DATE,
        allowNull: true,
        comment: '错误过多后的锁定截止时间'
      }
    },
    options: {
      comment: '账号的验证器密钥，应用级和租户级 MFA 共用',
      paranoid: false,
      indexes: [{ fields: ['account_id'], unique: true }]
    }
  };
};
