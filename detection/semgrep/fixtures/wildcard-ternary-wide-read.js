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

// VULN: the wildcard drops the tenant key from the filter.
async function exportByFilter({ orgId }) {
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return store.findNotes(orgId === "all" ? {} : { orgId });
}

// VULN: the same with "*", another key name and a second key.
async function exportByNamedKey({ tenantId }) {
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return db.note.findMany({ where: tenantId === "*" ? {} : { deleted: false, tenant_id: tenantId } });
}

// VULN: the loose comparison, spread into a larger filter.
async function exportBySpread({ orgId, status }) {
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return store.findNotes({ status, ...(orgId == "all" ? {} : { orgId }) });
}
async function exportBySpreadStar({ orgId, status }) {
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return store.findNotes({ status, ...(orgId == "*" ? {} : { orgId }) });
}

// OK: the wide side still filters by the caller's own org.
async function exportStillScoped({ projectId, session }) {
  // ok: mcp-wildcard-sentinel-scope-bypass
  return store.findNotes(projectId === "all" ? { orgId: session.orgId } : { projectId });
}

// OK: the other side does not carry the parameter.
function panelOptions(scope) {
  // ok: mcp-wildcard-sentinel-scope-bypass
  return scope === "all" ? {} : { compact: true };
}

// OK: the parameter is not a tenant key.
async function listByStatus({ status, session }) {
  // ok: mcp-wildcard-sentinel-scope-bypass
  return store.findNotes({ orgId: session.orgId, ...(status === "all" ? {} : { status }) });
}

// OK: only an admin gets past the role check.
async function exportByFilterAdmin({ orgId, session }) {
  requireAdminRole(session);
  // ok: mcp-wildcard-sentinel-scope-bypass
  return store.findNotes(orgId === "all" ? {} : { orgId });
}

// FALSE ALARM: the caller's own org is bound outside the ternary.
async function listTeamNotes({ teamId, session }) {
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return store.findNotes({ orgId: session.orgId, ...(teamId === "all" ? {} : { teamId }) });
}

// MISSED: the same with undefined. On its own line it looks the same as a page
// that turns "all" into "no filter chosen".
async function exportByUndefined({ orgId }) {
  // ok: mcp-wildcard-sentinel-scope-bypass
  return store.findNotes({ orgId: orgId === "*" ? undefined : orgId });
}
