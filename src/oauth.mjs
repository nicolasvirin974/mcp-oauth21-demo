import { randomToken, sha256Base64Url, recordAudit } from './store.mjs';

export const SUPPORTED_SCOPES = ['tasks:read', 'tasks:write', 'reviews:write'];
export const ACCESS_TTL_MS = 60 * 60 * 1000;
export const REFRESH_TTL_MS = 30 * 24 * 60 * 60 * 1000;
export const CODE_TTL_MS = 5 * 60 * 1000;

export function parseScope(scope) {
  return String(scope ?? '')
    .split(/\s+/)
    .filter(Boolean);
}

export function scopeAllowed(scope) {
  const list = typeof scope === 'string' ? parseScope(scope) : scope;
  return list.length > 0 && list.every((s) => SUPPORTED_SCOPES.includes(s));
}

export function protectedResourceMetadata(base) {
  return {
    resource: `${base}/api/v1/mcp`,
    authorization_servers: [base],
    scopes_supported: SUPPORTED_SCOPES,
    bearer_methods_supported: ['header'],
  };
}

export function authorizationServerMetadata(base) {
  return {
    issuer: base,
    authorization_endpoint: `${base}/oauth/authorize`,
    token_endpoint: `${base}/oauth/token`,
    registration_endpoint: `${base}/oauth/register`,
    revocation_endpoint: `${base}/oauth/revoke`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none'],
    scopes_supported: SUPPORTED_SCOPES,
  };
}

export function registerClient(store, body) {
  const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris.filter(Boolean) : [];
  if (redirectUris.length === 0) return { error: 'invalid_redirect_uri' };
  const client = {
    client_id: randomToken('client'),
    client_name: typeof body.client_name === 'string' && body.client_name ? body.client_name : 'public-client',
    redirect_uris: redirectUris,
    token_endpoint_auth_method: 'none',
    grant_types: ['authorization_code', 'refresh_token'],
  };
  store.clients.set(client.client_id, client);
  return client;
}

export function authorize(store, body) {
  const client = store.clients.get(body.client_id);
  if (!client) return { error: 'invalid_client' };
  if (!client.redirect_uris.includes(body.redirect_uri)) return { error: 'invalid_redirect_uri' };
  if (body.code_challenge_method !== 'S256' || typeof body.code_challenge !== 'string' || !body.code_challenge) {
    return { error: 'invalid_request', error_description: 'PKCE S256 required' };
  }
  if (!scopeAllowed(body.scope)) return { error: 'invalid_scope' };
  if (body.approved !== true) return { error: 'consent_required' };

  const code = randomToken('code');
  store.codes.set(code, {
    clientId: client.client_id,
    redirectUri: body.redirect_uri,
    scope: parseScope(body.scope),
    codeChallenge: body.code_challenge,
    workspaceId: typeof body.workspace_id === 'string' && body.workspace_id ? body.workspace_id : 'ws_demo',
    expiresAt: Date.now() + CODE_TTL_MS,
    used: false,
  });
  recordAudit(store, { type: 'oauth.consent', clientId: client.client_id, scope: body.scope });
  return { code, state: body.state ?? null };
}

function issueTokens(store, { clientId, scope, workspaceId }) {
  const accessToken = randomToken('at');
  const refreshToken = randomToken('rt');
  store.access.set(accessToken, {
    clientId,
    scope,
    workspaceId,
    expiresAt: Date.now() + ACCESS_TTL_MS,
    revoked: false,
  });
  store.refresh.set(refreshToken, {
    clientId,
    scope,
    workspaceId,
    expiresAt: Date.now() + REFRESH_TTL_MS,
    used: false,
    revoked: false,
  });
  return {
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: Math.floor(ACCESS_TTL_MS / 1000),
    refresh_token: refreshToken,
    scope: scope.join(' '),
  };
}

export function token(store, body) {
  if (body.grant_type === 'authorization_code') {
    const entry = store.codes.get(body.code);
    if (!entry || entry.used || entry.expiresAt < Date.now()) return { error: 'invalid_grant' };
    if (body.client_id && body.client_id !== entry.clientId) return { error: 'invalid_client' };
    if (body.redirect_uri && body.redirect_uri !== entry.redirectUri) return { error: 'invalid_grant' };
    if (typeof body.code_verifier !== 'string' || !body.code_verifier) return { error: 'invalid_grant' };
    if (sha256Base64Url(body.code_verifier) !== entry.codeChallenge) return { error: 'invalid_grant' };
    entry.used = true;
    return issueTokens(store, { clientId: entry.clientId, scope: entry.scope, workspaceId: entry.workspaceId });
  }

  if (body.grant_type === 'refresh_token') {
    const entry = store.refresh.get(body.refresh_token);
    if (!entry || entry.used || entry.revoked || entry.expiresAt < Date.now()) return { error: 'invalid_grant' };
    entry.used = true;
    const issued = issueTokens(store, { clientId: entry.clientId, scope: entry.scope, workspaceId: entry.workspaceId });
    recordAudit(store, { type: 'oauth.refresh_rotated', clientId: entry.clientId, workspaceId: entry.workspaceId });
    return issued;
  }

  return { error: 'unsupported_grant_type' };
}

export function revoke(store, body) {
  if (body.token && store.access.has(body.token)) {
    store.access.get(body.token).revoked = true;
    recordAudit(store, { type: 'oauth.revoke', kind: 'access' });
    return { revoked: true };
  }
  if (body.token && store.refresh.has(body.token)) {
    store.refresh.get(body.token).revoked = true;
    recordAudit(store, { type: 'oauth.revoke', kind: 'refresh' });
    return { revoked: true };
  }
  return { revoked: false };
}

export function authenticate(store, authorizationHeader) {
  const match = String(authorizationHeader ?? '').match(/^Bearer\s+(.+)$/i);
  if (!match) return { ok: false, reason: 'missing_token' };
  const record = store.access.get(match[1]);
  if (!record || record.revoked) return { ok: false, reason: 'invalid_token' };
  if (record.expiresAt < Date.now()) return { ok: false, reason: 'expired_token' };
  return { ok: true, token: record };
}

export function hasScope(tokenRecord, scope) {
  return Array.isArray(tokenRecord.scope) && tokenRecord.scope.includes(scope);
}
