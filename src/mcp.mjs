import { ACTIONS, executeAction } from './actions.mjs';
import { hasScope } from './oauth.mjs';

const TOOL_SCOPES = {
  list_tasks: 'tasks:read',
  create_task: 'tasks:write',
  request_review: 'reviews:write',
};

const TOOL_SCHEMAS = {
  list_tasks: { type: 'object', properties: {}, additionalProperties: false },
  create_task: {
    type: 'object',
    properties: { title: { type: 'string' } },
    required: ['title'],
    additionalProperties: false,
  },
  request_review: {
    type: 'object',
    properties: { contactId: { type: 'string' } },
    required: ['contactId'],
    additionalProperties: false,
  },
};

function rpcError(id, code, message, data) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message, ...(data ? { data } : {}) } };
}

function rpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

export function listTools(tokenRecord) {
  return Object.keys(TOOL_SCOPES)
    .filter((name) => hasScope(tokenRecord, TOOL_SCOPES[name]))
    .map((name) => ({
      name,
      description:
        name === 'create_task'
          ? 'Create a task (low risk, auto-executed).'
          : name === 'request_review'
            ? 'Request a Google review from a contact (engaging action: human approval required).'
            : 'List workspace tasks.',
      inputSchema: TOOL_SCHEMAS[name],
    }));
}

export function handleRpc(store, tokenRecord, message) {
  if (Array.isArray(message)) {
    return message.map((item) => handleRpc(store, tokenRecord, item));
  }
  const { id, method, params = {} } = message ?? {};
  if (method === 'initialize') {
    return rpcResult(id ?? null, {
      protocolVersion: typeof params.protocolVersion === 'string' ? params.protocolVersion : '2025-06-18',
      capabilities: { tools: { listChanged: false }, resources: {} },
      serverInfo: { name: 'mcp-oauth21-demo', version: '0.1.0' },
    });
  }
  if (method === 'notifications/initialized') return null;
  if (method === 'ping') return rpcResult(id, {});
  if (method === 'tools/list') return rpcResult(id, { tools: listTools(tokenRecord) });
  if (method === 'tools/call') {
    const name = params.name;
    if (!TOOL_SCOPES[name] || !ACTIONS[name]) return rpcError(id, -32602, 'Unknown tool');
    if (!hasScope(tokenRecord, TOOL_SCOPES[name])) {
      return { __status: 403, body: rpcError(id, -32001, 'Insufficient scope', { required: TOOL_SCOPES[name] }) };
    }
    const args = params.arguments ?? {};
    if (name === 'list_tasks') {
      const result = ACTIONS.list_tasks.handler(store, args);
      return rpcResult(id, {
        content: [{ type: 'text', text: JSON.stringify(result) }],
        structuredContent: result,
        isError: false,
      });
    }
    const idempotencyKey = params._meta?.idempotencyKey ?? params.idempotencyKey;
    const result = executeAction(store, {
      action: name,
      input: args,
      actor: { type: 'oauth_client', id: tokenRecord.clientId },
      workspaceId: tokenRecord.workspaceId,
      idempotencyKey,
    });
    return rpcResult(id, {
      content: [{ type: 'text', text: JSON.stringify(result) }],
      structuredContent: result,
      isError: false,
    });
  }
  return rpcError(id, -32601, 'Method not found');
}
