// Test fixture for rule: mcp-wildcard-sentinel-scope-bypass
//
// The ternary form. It is reported only when the wide branch holds a wide read,
// the same call the `if` form asks for.

// VULN: the wide read is a store method, inside another call.
async function exportWrapped({ orgId, session }) {
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return orgId === "all" ? ok(await store.findAllNotes()) : ok(await store.listNotesByOrg(session.orgId));
}

// VULN: the wide read is a plain function.
async function exportPlain({ orgId, session }) {
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return orgId === "*" ? getAllNotes() : listNotesByOrg(session.orgId);
}

// VULN: the other names a wide read goes by.
function exportSelectAll({ orgId, session }) {
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return orgId === "*" ? db.selectAllNotes() : db.listNotesByOrg(session.orgId);
}
function exportGetAllSnake({ orgId, session }) {
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return orgId === "*" ? db.get_all_notes() : db.listNotesByOrg(session.orgId);
}
function exportFindAllSnake({ orgId, session }) {
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return orgId === "*" ? db.find_all_notes() : db.listNotesByOrg(session.orgId);
}
function exportSelectAllSnake({ orgId, session }) {
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return orgId === "*" ? db.select_all_notes() : db.listNotesByOrg(session.orgId);
}
function exportStatement({ orgId, session }) {
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return orgId === "*" ? allNotesStatement.all() : db.listNotesByOrg(session.orgId);
}

// OK: picks a shorter list, reads nothing.
function selectedProjects(projectScope, grants) {
  // ok: mcp-wildcard-sentinel-scope-bypass
  return projectScope === "all" ? [] : grants;
}

// OK: another narrow read.
function trend(scope, rows) {
  // ok: mcp-wildcard-sentinel-scope-bypass
  return scope === "all" ? summarize(rows) : summarizeOne(rows, scope);
}

// MISSED: the wildcard drops the tenant key from the filter. On its own line it
// looks the same as a page that turns "all" into "no filter chosen".
async function exportByFilter({ orgId }) {
  // ok: mcp-wildcard-sentinel-scope-bypass
  return store.findNotes(orgId === "all" ? {} : { orgId });
}

// MISSED: the same with undefined.
async function exportByUndefined({ orgId }) {
  // ok: mcp-wildcard-sentinel-scope-bypass
  return store.findNotes({ orgId: orgId === "*" ? undefined : orgId });
}
