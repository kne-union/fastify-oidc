// 已有的验证因子表在加 scope 之前建好，sync 不会补列，却会按新索引建 (account_id, scope)，缺列会直接启动失败
// 在 beforeSync 里补上 scope 列（存量数据记为应用级），并去掉旧的 account_id 单列唯一索引
const ensureFactorScope =
  ({ sequelize, DataTypes, dropUniqueOn }) =>
  async options => {
    const queryInterface = sequelize.getQueryInterface();
    const { tableName } = options;
    if (!(await queryInterface.tableExists(tableName))) {
      return;
    }
    const columns = await queryInterface.describeTable(tableName);
    if (!columns.scope) {
      await queryInterface.addColumn(tableName, 'scope', { type: DataTypes.STRING(16), allowNull: false, defaultValue: 'app' });
    }
    if (!dropUniqueOn) {
      return;
    }
    const indexes = await queryInterface.showIndex(tableName);
    for (const index of indexes) {
      const fields = (index.fields || []).map(field => field.attribute);
      if (index.unique && !index.primary && fields.length === 1 && fields[0] === dropUniqueOn) {
        await queryInterface.removeIndex(tableName, index.name);
      }
    }
  };

module.exports = ensureFactorScope;
