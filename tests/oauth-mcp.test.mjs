import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import { createHandler } from '../src/app.mjs';
import { createStore } from '../src/store.mjs';

const sha = (value) => crypto.createHash('sha256').update(value).digest('base64url');

async function start() {
  const store = createStore();
  const server = http.createServer(createHandler(store));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  return { store, server, base };
}

async function req(base, path, { method = 'GET', body, headers = {} } = {}) {
  const response = await fetch(base + path, {
    method,
    headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await response.text();
  let parsed = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = text;
  }
  return { status: response.status, body: parsed, headers: response.headers };
}

async function issueToken(base, scope = 'tasks:read tasks:write reviews:write') {
  const reg = await req(base, '/oauth/register', {
    method: 'POST',
    body: { client_name: 'test-client', redirect_uris: ['http://localhost/cb'] },
  });
  assert.equal(reg.status, 201);
  const clientId = reg.body.client_id;
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = sha(verifier);
  const authorize = await req(base, '/oauth/authorize', {
    method: 'POST',
    body: {
      client_id: clientId,
      redirect_uri: 'http://localhost/cb',
      scope,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      approved: true,
    },
  });
  assert.equal(authorize.status, 200);
  const token = await req(base, '/oauth/token', {
    method: 'POST',
    body: {
      grant_type: 'authorization_code',
      code: authorize.body.code,
      client_id: clientId,
      redirect_uri: 'http://localhost/cb',
      code_verifier: verifier,
    },
  });
  assert.equal(token.status, 200);
  return { clientId, verifier, tokens: token.body };
}

test('metadata + health endpoints', async () => {
  const { server, base } = await start();
  try {
    const health = await req(base, '/health');
    assert.equal(health.status, 200);
    assert.equal(health.body.ok, true);

    const pr = await req(base, '/.well-known/oauth-protected-resource');
    assert.equal(pr.status, 200);
    assert.equal(pr.body.resource, `${base}/api/v1/mcp`);
    assert.deepEqual(pr.body.authorization_servers, [base]);

    const as = await req(base, '/.well-known/oauth-authorization-server');
    assert.equal(as.status, 200);
    assert.equal(as.body.token_endpoint, `${base}/oauth/token`);
    assert.deepEqual(as.body.code_challenge_methods_supported, ['S256']);
    assert.equal(as.body.token_endpoint_auth_methods_supported[0], 'none');
  } finally {
    server.close();
  }
});

test('OAuth 2.1 flow: DCR, consent, PKCE, code replay, refresh rotation, revocation', async () => {
  const { server, base } = await start();
  try {
    const reg = await req(base, '/oauth/register', {
      method: 'POST',
      body: { client_name: 'local-client', redirect_uris: ['http://localhost/cb'] },
    });
    assert.equal(reg.status, 201);
    const clientId = reg.body.client_id;

    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = sha(verifier);
    const baseAuth = {
      client_id: clientId,
      redirect_uri: 'http://localhost/cb',
      scope: 'tasks:read tasks:write',
      code_challenge: challenge,
      code_challenge_method: 'S256',
    };

    const noConsent = await req(base, '/oauth/authorize', { method: 'POST', body: baseAuth });
    assert.equal(noConsent.status, 403);
    assert.equal(noConsent.body.error, 'consent_required');

    const auth = await req(base, '/oauth/authorize', {
      method: 'POST',
      body: { ...baseAuth, approved: true },
    });
    assert.equal(auth.status, 200);
    const code = auth.body.code;

    const badVerifier = await req(base, '/oauth/token', {
      method: 'POST',
      body: {
        grant_type: 'authorization_code',
        code,
        client_id: clientId,
        redirect_uri: 'http://localhost/cb',
        code_verifier: 'wrong-verifier',
      },
    });
    assert.equal(badVerifier.status, 400);
    assert.equal(badVerifier.body.error, 'invalid_grant');

    const token = await req(base, '/oauth/token', {
      method: 'POST',
      body: {
        grant_type: 'authorization_code',
        code,
        client_id: clientId,
        redirect_uri: 'http://localhost/cb',
        code_verifier: verifier,
      },
    });
    assert.equal(token.status, 200);
    assert.equal(token.body.token_type, 'Bearer');
    assert.equal(token.body.expires_in, 3600);
    const { access_token: accessToken, refresh_token: refreshToken } = token.body;

    const replay = await req(base, '/oauth/token', {
      method: 'POST',
      body: {
        grant_type: 'authorization_code',
        code,
        client_id: clientId,
        redirect_uri: 'http://localhost/cb',
        code_verifier: verifier,
      },
    });
    assert.equal(replay.status, 400);

    const refreshed = await req(base, '/oauth/token', {
      method: 'POST',
      body: { grant_type: 'refresh_token', refresh_token: refreshToken },
    });
    assert.equal(refreshed.status, 200);
    assert.notEqual(refreshed.body.access_token, accessToken);
    assert.notEqual(refreshed.body.refresh_token, refreshToken);

    const oldRefresh = await req(base, '/oauth/token', {
      method: 'POST',
      body: { grant_type: 'refresh_token', refresh_token: refreshToken },
    });
    assert.equal(oldRefresh.status, 400);

    const revoked = await req(base, '/oauth/revoke', {
      method: 'POST',
      body: { token: refreshed.body.access_token },
    });
    assert.equal(revoked.status, 200);
    assert.equal(revoked.body.revoked, true);

    const afterRevoke = await req(base, '/api/v1/mcp', {
      method: 'POST',
      headers: { authorization: `Bearer ${refreshed.body.access_token}` },
      body: { jsonrpc: '2.0', id: 1, method: 'tools/list' },
    });
    assert.equal(afterRevoke.status, 401);
    assert.match(afterRevoke.headers.get('www-authenticate') ?? '', /resource_metadata/);
  } finally {
    server.close();
  }
});

test('MCP auth, scope filtering, governed actions and idempotency', async () => {
  const { server, base } = await start();
  try {
    const unauth = await req(base, '/api/v1/mcp', {
      method: 'POST',
      body: { jsonrpc: '2.0', id: 1, method: 'tools/list' },
    });
    assert.equal(unauth.status, 401);
    assert.match(unauth.headers.get('www-authenticate') ?? '', /resource_metadata/);

    const { tokens } = await issueToken(base, 'tasks:read tasks:write reviews:write');
    const authHeaders = { authorization: `Bearer ${tokens.access_token}` };

    const init = await req(base, '/api/v1/mcp', {
      method: 'POST',
      headers: authHeaders,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } },
    });
    assert.equal(init.status, 200);
    assert.equal(init.body.result.serverInfo.name, 'mcp-oauth21-demo');

    const list = await req(base, '/api/v1/mcp', {
      method: 'POST',
      headers: authHeaders,
      body: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    });
    assert.deepEqual(
      list.body.result.tools.map((t) => t.name).sort(),
      ['create_task', 'list_tasks', 'request_review'],
    );

    const create = (id, key) =>
      req(base, '/api/v1/mcp', {
        method: 'POST',
        headers: authHeaders,
        body: {
          jsonrpc: '2.0',
          id,
          method: 'tools/call',
          params: { name: 'create_task', arguments: { title: `Rappeler ${id}` }, _meta: { idempotencyKey: key } },
        },
      });

    const first = await create(3, 'idem-1');
    assert.equal(first.status, 200);
    assert.equal(first.body.result.structuredContent.status, 'executed');
    const second = await create(4, 'idem-1');
    assert.equal(second.body.result.structuredContent.requestId, first.body.result.structuredContent.requestId);
    assert.equal(second.body.result.structuredContent.replayed, true);

    const tasks = await req(base, '/api/v1/mcp', {
      method: 'POST',
      headers: authHeaders,
      body: { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'list_tasks', arguments: {} } },
    });
    assert.equal(tasks.body.result.structuredContent.tasks.length, 1);

    const review = await req(base, '/api/v1/mcp', {
      method: 'POST',
      headers: authHeaders,
      body: {
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: { name: 'request_review', arguments: { contactId: 'c_42' } },
      },
    });
    const pending = review.body.result.structuredContent;
    assert.equal(pending.status, 'pending');

    const forbiddenApprove = await req(base, `/action-requests/${pending.requestId}/approve`, { method: 'POST' });
    assert.equal(forbiddenApprove.status, 403);

    const approved = await req(base, `/action-requests/${pending.requestId}/approve`, {
      method: 'POST',
      headers: { 'x-admin': 'true' },
    });
    assert.equal(approved.status, 200);
    assert.equal(approved.body.status, 'executed');
    assert.equal(approved.body.result.contactId, 'c_42');

    const { tokens: readOnly } = await issueToken(base, 'tasks:read');
    const readOnlyList = await req(base, '/api/v1/mcp', {
      method: 'POST',
      headers: { authorization: `Bearer ${readOnly.access_token}` },
      body: { jsonrpc: '2.0', id: 7, method: 'tools/list' },
    });
    assert.deepEqual(readOnlyList.body.result.tools.map((t) => t.name), ['list_tasks']);

    const forbiddenCall = await req(base, '/api/v1/mcp', {
      method: 'POST',
      headers: { authorization: `Bearer ${readOnly.access_token}` },
      body: {
        jsonrpc: '2.0',
        id: 8,
        method: 'tools/call',
        params: { name: 'create_task', arguments: { title: 'Nope' } },
      },
    });
    assert.equal(forbiddenCall.status, 403);
    assert.equal(forbiddenCall.body.error.code, -32001);
  } finally {
    server.close();
  }
});
