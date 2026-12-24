// Test fixture for rule: mcp-batch-resolve-missing-per-item-scope-filter
//
// JavaScript half of caller-argument-is-not-scope.py: a batch filtered by a
// scope key the caller sent is not filtered by the caller's own scope.

function batchScopedBy_args(ids, args) {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  const notes = ids.map(id => store.getNote(id));
  return notes.filter(n => n.orgId === args.orgId);
}

function batchScopedBy_arguments(ids) {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  const notes = ids.map(id => store.getNote(id));
  return notes.filter(n => n.orgId === arguments.orgId);
}

function batchScopedBy_params(ids, params) {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  const notes = ids.map(id => store.getNote(id));
  return notes.filter(n => n.orgId === params.orgId);
}

function batchScopedBy_input(ids, input) {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  const notes = ids.map(id => store.getNote(id));
  return notes.filter(n => n.orgId === input.orgId);
}

function batchScopedBy_payload(ids, payload) {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  const notes = ids.map(id => store.getNote(id));
  return notes.filter(n => n.orgId === payload.orgId);
}

function batchScopedBy_req_body(ids, req) {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  const notes = ids.map(id => store.getNote(id));
  return notes.filter(n => n.orgId === req.body.orgId);
}

function batchScopedBy_request_query(ids, request) {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  const notes = ids.map(id => store.getNote(id));
  return notes.filter(n => n.orgId === request.query.orgId);
}

function batchScopedByRequestUser(ids, req) {
  // ok: mcp-batch-resolve-missing-per-item-scope-filter
  const notes = ids.map(id => store.getNote(id));
  return notes.filter(n => n.orgId === req.user.orgId);
}
