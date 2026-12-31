import { recordAudit } from './store.mjs';

/**
 * Minimal Action Gateway: every write goes through a declared action.
 * - low risk + auto mode -> executed immediately
 * - engaging action -> pending human approval
 * - idempotency key -> one effect, replay returns the same result
 * - audit trail for every request and approval
 */
export const ACTIONS = {
  list_tasks: {
    ability: 'tasks:read',
    risk: 'read',
    handler: (store) => ({ tasks: store.tasks.map((t) => ({ ...t })) }),
  },
  create_task: {
    ability: 'tasks:write',
    risk: 'low',
    required: ['title'],
    handler: (store, input) => {
      const task = { id: store.nextId('task'), title: String(input.title), status: 'open' };
      store.tasks.push(task);
      return task;
    },
  },
  request_review: {
    ability: 'reviews:write',
    risk: 'engaging',
    required: ['contactId'],
    handler: (_store, input) => ({
      contactId: String(input.contactId),
      status: 'review_requested',
      sent: false,
    }),
  },
};

export function executeAction(store, { action, input = {}, actor, workspaceId, idempotencyKey, approved = false }) {
  const def = ACTIONS[action];
  if (!def) return { status: 'rejected', reason: 'unknown_action' };

  const key = idempotencyKey ? `${workspaceId}:${idempotencyKey}` : null;
  if (key && store.idempotency.has(key)) {
    const previous = store.idempotency.get(key);
    recordAudit(store, { type: 'action.replayed', action, requestId: previous.requestId, actor, workspaceId });
    return { ...previous, replayed: true };
  }

  for (const field of def.required ?? []) {
    if (input[field] === undefined || input[field] === null || input[field] === '') {
      return { status: 'rejected', reason: `missing_${field}` };
    }
  }

  const requestId = store.nextId('ar');
  const needsApproval = def.risk === 'engaging' && !approved;
  const status = needsApproval ? 'pending' : def.risk === 'read' ? 'executed' : 'executed';

  let result = null;
  if (!needsApproval) result = def.handler(store, input);

  const request = {
    id: requestId,
    action,
    input,
    actor,
    workspaceId,
    status,
    idempotencyKey: idempotencyKey ?? null,
    result: null,
  };
  store.actionRequests.set(requestId, request);

  const response = { requestId, status, result };
  if (needsApproval) result = null;
  else request.result = result;

  if (key) store.idempotency.set(key, response);
  recordAudit(store, { type: 'action.requested', action, requestId, status, actor, workspaceId });
  return response;
}

export function approveAction(store, requestId, actor = 'admin') {
  const request = store.actionRequests.get(requestId);
  if (!request) return { status: 'rejected', reason: 'not_found' };
  if (request.status !== 'pending') return { status: 'rejected', reason: 'not_pending' };

  const def = ACTIONS[request.action];
  request.status = 'executed';
  request.result = def.handler(store, request.input);
  request.approvedBy = actor;
  recordAudit(store, { type: 'action.approved', action: request.action, requestId, actor, workspaceId: request.workspaceId });
  return { status: 'executed', requestId, result: request.result };
}

export function rejectAction(store, requestId, actor = 'admin', reason = 'rejected') {
  const request = store.actionRequests.get(requestId);
  if (!request) return { status: 'rejected', reason: 'not_found' };
  if (request.status !== 'pending') return { status: 'rejected', reason: 'not_pending' };
  request.status = 'rejected';
  request.rejectedBy = actor;
  request.reason = reason;
  recordAudit(store, { type: 'action.rejected', action: request.action, requestId, actor, reason, workspaceId: request.workspaceId });
  return { status: 'rejected', requestId, reason };
}
