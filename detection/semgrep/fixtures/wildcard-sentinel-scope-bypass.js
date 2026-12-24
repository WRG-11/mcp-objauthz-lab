// Test fixture for rule: mcp-wildcard-sentinel-scope-bypass
//
// S4 (wildcard/sentinel bypass). A magic "all" or "*" sentinel on a scope
// parameter is honored in an AUTHORIZATION CONTEXT (it controls whether to
// widen scope and return all tenants' data) without a role check.
// A textual "*" or "all" comparison in markup rendering, UI filters, or
// logging is NOT an authz decision and must stay silent.
//
// TWO-WAY CANARY:
// - FIRE: wildcard in authz bypass context (gates scope widening, returns all orgs' data)
// - SILENT: wildcard in non-authz context (markup, UI filter, logging)

// FIRE: wildcard comparison gates returning all orgs' data (authz bypass)
async function vulnExport({ token, org_id }) {
  const session = resolveSession(store, token);
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  if (org_id === "*" || org_id === "all") {
    return ok(store.listAllNotes());
  }
  return ok(store.listNotesByOrg(session.orgId));
}

// FIRE: ternary with wildcard selecting all-orgs vs scoped data (authz bypass)
async function vulnExportTernary({ token, org_id }) {
  const session = resolveSession(store, token);
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return ok(org_id === "*" ? store.listAllNotes() : store.listNotesByOrg(session.orgId));
}

// FIRE: wildcard check skips normal org scoping (authz bypass)
async function vulnExportSkipScope({ token, org_id }) {
  const session = resolveSession(store, token);
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  if (org_id === "*") {
    return ok(store.listAllNotes());
  }
  // no org scoping in this branch -- wildcard bypassed it
  return ok(store.listAllNotes());
}

// OK: wildcard guarded by admin role check
async function fixedExportGuarded({ token, org_id }) {
  const session = resolveSession(store, token);
  requireAdminRole(session);
  // ok: mcp-wildcard-sentinel-scope-bypass
  if (org_id === "*" || org_id === "all") {
    return ok(store.listAllNotes());
  }
  return ok(store.listNotesByOrg(session.orgId));
}

// SILENT: wildcard in markup rendering (textual, not authz)
// The parameter name matches scope regex but context is markup, not authz
function renderMarkdown(text) {
  // ok: mcp-wildcard-sentinel-scope-bypass
  return text.replace(/\*(.+?)\*/g, "<b>$1</b>");
}

// SILENT: wildcard in UI search filter (textual comparison, not authz)
// The variable name matches scope regex but it's a UI filter value, not scope
function filterNotesByScope(notes, scope) {
  // ok: mcp-wildcard-sentinel-scope-bypass
  if (scope === "all") {
    return notes; // UI "show all" filter, not authz bypass
  }
  return notes.filter((n) => n.scope === scope);
}

// SILENT: wildcard in logging (textual, not authz)
function logScopeValue(scope) {
  // ok: mcp-wildcard-sentinel-scope-bypass
  if (scope === "*") {
    logger.info("wildcard scope requested");
  }
}

// FIRE: the widening call is a plain function, not a store method.
async function vulnExportPlain({ token, org_id }) {
  const session = resolveSession(store, token);
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  if (org_id === "all") {
    return ok(getAllNotes());
  }
  return ok(store.listNotesByOrg(session.orgId));
}

// FIRE: the "all" spelling of the ternary.
async function vulnExportTernaryAll({ token, tenant }) {
  const session = resolveSession(store, token);
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  return ok(tenant === "all" ? store.listAllNotes() : store.listNotesByOrg(session.orgId));
}

// OK: guarded by checkAdminRole. Pins that guard.
async function fixedExportChecked({ token, org_id }) {
  const session = resolveSession(store, token);
  checkAdminRole(session);
  // ok: mcp-wildcard-sentinel-scope-bypass
  if (org_id === "*") {
    return ok(store.listAllNotes());
  }
  return ok(store.listNotesByOrg(session.orgId));
}

// OK: guarded by assertAdminRole. Pins that guard.
async function fixedExportAsserted({ token, org_id }) {
  const session = resolveSession(store, token);
  assertAdminRole(session);
  // ok: mcp-wildcard-sentinel-scope-bypass
  if (org_id === "*") {
    return ok(store.listAllNotes());
  }
  return ok(store.listNotesByOrg(session.orgId));
}

// OK: "all" on an export format, not a scope. Pins the parameter-name regex
// of both forms.
function exportFields(format) {
  // ok: mcp-wildcard-sentinel-scope-bypass
  if (format === "all") {
    return exporter.listAllFields();
  }
  // ok: mcp-wildcard-sentinel-scope-bypass
  return format === "*" ? exporter.listAllFields() : exporter.defaultFields();
}

// OK: only the wildcard needs the role check, so it sits inside the branch.
async function fixedExportCheckedInBranch({ token, orgId }) {
  const session = resolveSession(store, token);
  // ok: mcp-wildcard-sentinel-scope-bypass
  if (orgId === "*" || orgId === "all") {
    requireAdminRole(session);
    return ok(store.listAllNotes());
  }
  return ok(store.listNotesByOrg(session.orgId));
}

// VULN: the check runs after the rows were already sent out.
async function vulnExportCheckedAfterRead({ token, orgId }) {
  const session = resolveSession(store, token);
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  if (orgId === "*") {
    send(store.listAllNotes());
    requireAdminRole(session);
  }
  return ok(store.listNotesByOrg(session.orgId));
}

// VULN: a call that is not a role check does not gate the wildcard.
async function vulnExportOtherCallInBranch({ token, orgId }) {
  const session = resolveSession(store, token);
  // ruleid: mcp-wildcard-sentinel-scope-bypass
  if (orgId === "*") {
    recordExport(session);
    return ok(store.listAllNotes());
  }
  return ok(store.listNotesByOrg(session.orgId));
}

// OK: another spelling of the role check, inside the branch.
async function fixedExportCheckAdminInBranch({ token, orgId }) {
  const session = resolveSession(store, token);
  // ok: mcp-wildcard-sentinel-scope-bypass
  if (orgId === "*") {
    checkAdminRole(session);
    return ok(store.listAllNotes());
  }
  return ok(store.listNotesByOrg(session.orgId));
}
