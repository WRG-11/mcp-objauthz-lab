// Test fixture for rules: mcp-client-supplied-scope-overrides-session,
// mcp-token-scope-claim-overrides-session, mcp-write-parent-from-client-argument,
// mcp-resource-uri-variable-used-as-scope
//
// One case for each part of these rules that no other fixture needs. A name bound
// to the session is compared with a name that only looks like one.

function vulnOrgOrAnyName(args, session, me) {
  const org_id = pick(args);
  // ruleid: mcp-client-supplied-scope-overrides-session
  return store.list(org_id || me.orgId);
}

function vulnOrgNullishAnyName(args, session, me) {
  const org_id = pick(args);
  // ruleid: mcp-client-supplied-scope-overrides-session
  return store.list(org_id ?? me.orgId);
}

function okOrgFromConfiguration(args, session, me) {
  // ok: mcp-client-supplied-scope-overrides-session
  return store.list(args.org_id || config.orgId);
}

function okOrgDefaultFromConfiguration(args, session, me) {
  // ok: mcp-client-supplied-scope-overrides-session
  const { org_id = config.orgId } = args;
  return store.list(org_id);
}

function vulnScopeOrAnyName(args, session, me) {
  const scope = pick(args);
  // ruleid: mcp-token-scope-claim-overrides-session
  return store.list(scope || me.scope);
}

function vulnScopeNullishAnyName(args, session, me) {
  const scope = pick(args);
  // ruleid: mcp-token-scope-claim-overrides-session
  return store.list(scope ?? me.scope);
}

function okScopeFromConfiguration(args, session, me) {
  // ok: mcp-token-scope-claim-overrides-session
  return store.list(args.scope || config.scope);
}

function okScopeDefaultFromConfiguration(args, session, me) {
  // ok: mcp-token-scope-claim-overrides-session
  const { scope = config.scope } = args;
  return store.list(scope);
}

function okScopeAfterTheCheck(args, session, me) {
  requireOrgAccess(session, args);
  // ok: mcp-token-scope-claim-overrides-session
  return store.list(args.scope || session.scope);
}

function vulnParentFromARequestedOrg(args, session, me) {
  const org = session.requestedOrg;
  // ruleid: mcp-write-parent-from-client-argument
  return store.createNote({ orgId: org, title: args.title });
}

function vulnParentFromTheBody(args, session, me) {
  const { orgId } = parseBody(args);
  // ruleid: mcp-write-parent-from-client-argument
  return store.createNote({ orgId: orgId, title: args.title });
}

function okParentFromTheSession(args, session, me) {
  const { orgId } = getSession(args.token);
  // ok: mcp-write-parent-from-client-argument
  return store.createNote({ orgId: orgId, title: args.title });
}

server.registerResource("notes", template, async (uri, { orgId }) => {
  // ok: mcp-resource-uri-variable-used-as-scope
  metrics.count({ orgId: orgId });
});

server.registerResource("notes", template, async (uri, { vars }) => {
  const org = vars.orgId;
  // ruleid: mcp-resource-uri-variable-used-as-scope
  return store.findNotes({ orgId: org });
});

server.registerResource("notes", template, async (uri, { session }) => {
  const org = session.requestedOrg;
  // ruleid: mcp-resource-uri-variable-used-as-scope
  return store.findNotes({ orgId: org });
});
