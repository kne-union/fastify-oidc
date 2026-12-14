/**
 * OpenAPI 扩展：声明该 operation 永不进入 MCP catalog / allowlist。
 * 由 @kne/fastify-mcp 识别 `x-mcp-deny: true`（亦兼容 mcp.deny）。
 *
 * 注意：本包控制器使用 fastify-plugin，不可用 onRoute 全局打标（会泄漏到宿主其它路由）。
 */
const withMcpDeny = (schema = {}) => Object.assign({}, schema, { 'x-mcp-deny': true });

module.exports = { withMcpDeny };
