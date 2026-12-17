module.exports = ({ DataTypes }) => {
  return {
    model: {
      accountId: {
        type: DataTypes.STRING(255),
        allowNull: false,
        comment: '用户 id'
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
      indexes: [{ fields: ['account_id'] }]
    }
  };
};
