import { createStore } from './store.mjs';
import {
  authenticate,
  authorizationServerMetadata,
  authorize,
  protectedResourceMetadata,
  registerClient,
  revoke,
  token,
} from './oauth.mjs';
import { approveAction, rejectAction } from './actions.mjs';
import { handleRpc } from './mcp.mjs';

async function readJson(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    return { __invalidJson: true };
  }
}

function send(res, status, body, headers = {}) {
  const payload = body === undefined ? '' : typeof body === 'string' ? body : JSON.stringify(body);
  res.writeHead(status, {
    ...(payload ? { 'Content-Type': 'application/json; charset=utf-8' } : {}),
    ...headers,
  });
  res.end(payload);
}

export function createHandler(store = createStore()) {
  return async function handler(req, res) {
    const url = new URL(req.url, `http://${req.headers.host ?? '127.0.0.1'}`);
    const base = `${url.protocol}//${url.host}`;
    const path = url.pathname;
    const method = req.method ?? 'GET';

    if (method === 'GET' && path === '/health') return send(res, 200, { ok: true });

    if (method === 'GET' && path === '/.well-known/oauth-protected-resource') {
      return send(res, 200, protectedResourceMetadata(base));
    }
    if (method === 'GET' && path === '/.well-known/oauth-authorization-server') {
      return send(res, 200, authorizationServerMetadata(base));
    }

    if (method === 'POST' && path === '/oauth/register') {
      const body = await readJson(req);
      const client = registerClient(store, body);
      return send(res, client.error ? 400 : 201, client);
    }
    if (method === 'POST' && path === '/oauth/authorize') {
      const body = await readJson(req);
      const out = authorize(store, body);
      return send(res, out.error ? (out.error === 'consent_required' ? 403 : 400) : 200, out);
    }
    if (method === 'POST' && path === '/oauth/token') {
      const body = await readJson(req);
      const out = token(store, body);
      return send(res, out.error ? 400 : 200, out);
    }
    if (method === 'POST' && path === '/oauth/revoke') {
      const body = await readJson(req);
      return send(res, 200, revoke(store, body));
    }

    if (method === 'POST' && path === '/api/v1/mcp') {
      const auth = authenticate(store, req.headers.authorization);
      if (!auth.ok) {
        return send(
          res,
          401,
          { jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Unauthorized', data: { reason: auth.reason } } },
          {
            'WWW-Authenticate': `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource"`,
          },
        );
      }
      const body = await readJson(req);
      if (body.__invalidJson) return send(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      const result = handleRpc(store, auth.token, body);
      if (result && !Array.isArray(result) && result.__status) {
        return send(res, result.__status, result.body);
      }
      if (result === null) return send(res, 202, '');
      return send(res, 200, result);
    }

    const approveMatch = path.match(/^\/action-requests\/([^/]+)\/(approve|reject)$/);
    if (method === 'POST' && approveMatch) {
      if (req.headers['x-admin'] !== 'true') return send(res, 403, { error: 'admin_required' });
      const [, requestId, decision] = approveMatch;
      if (decision === 'approve') return send(res, 200, approveAction(store, requestId, 'admin'));
      const body = await readJson(req);
      return send(res, 200, rejectAction(store, requestId, 'admin', body.reason));
    }

    return send(res, 404, { error: 'not_found' });
  };
}
