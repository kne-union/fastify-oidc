module.exports = ({ DataTypes }) => {
  return {
    model: {
      accountId: {
        type: DataTypes.STRING(255),
        allowNull: false,
        comment: '用户 id'
      },
      purpose: {
        type: DataTypes.STRING(32),
        allowNull: false,
        comment: 'registration、authentication 或 recovery-reveal'
      },
      challenge: {
        type: DataTypes.STRING(255),
        allowNull: false,
        comment: '一次性 challenge，base64url'
      },
      expiresAt: {
        type: DataTypes.DATE,
        allowNull: false,
        comment: '过期时间'
      }
    },
    options: {
      comment: 'WebAuthn challenge，用过即废',
      paranoid: false,
      indexes: [{ fields: ['account_id', 'purpose'], unique: true }, { fields: ['expires_at'] }]
    }
  };
};
