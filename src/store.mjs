import crypto from 'node:crypto';

export const randomToken = (prefix = 'tok') =>
  `${prefix}_${crypto.randomBytes(24).toString('base64url')}`;

export const sha256Base64Url = (value) =>
  crypto.createHash('sha256').update(String(value)).digest('base64url');

/** In-memory store for the demo. Swap for a database in your own implementation. */
export function createStore() {
  return {
    clients: new Map(),
    codes: new Map(),
    access: new Map(),
    refresh: new Map(),
    audit: [],
    actionRequests: new Map(),
    idempotency: new Map(),
    tasks: [],
    seq: 0,
    nextId(prefix) {
      this.seq += 1;
      return `${prefix}_${this.seq}`;
    },
  };
}

export function recordAudit(store, event) {
  store.audit.push({ at: new Date().toISOString(), ...event });
}
