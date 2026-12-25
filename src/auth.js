// Authentication + authorization helpers.
//
// AUTHENTICATION (who are you?) is server-trusted: a bearer token resolves to a
// fixed { user, org } session. The caller does NOT get to assert its own org —
// it only presents a token. (In a real MCP server this identity would come from
// the transport / OAuth layer; here we pass a per-call token to keep the lab a
// single process and to make the authz logic explicit. See README.)
//
// AUTHORIZATION (may you touch THIS object?) is the interesting part and the
// subject of the lab: requireOrgAccess() enforces that an object belongs to the
// caller's org, and requireAdminRole() enforces the cross-tenant escape hatch.
// The bugs are the tools that skip, bypass or short-circuit one of those
// checks — except S7, which uses neither: its authorization IS the tenant
// key inside a scoped query, and the bug is leaving that key out. S14 and
// S15 ask a different question, "may this KEY do this?", which requireScope()
// answers. S16 comes before all of them: nobody asked who is calling.
// See src/tools.js.

/** Raised when a token is unknown / the session cannot be established. */
export class AuthnError extends Error {}

/** Raised when the session may not access the requested object. */
export class AuthzError extends Error {}

/** Raised when the requested object id does not exist. */
export class NotFoundError extends Error {}

const READ_SCOPES = ["notes:read", "collections:read", "integrations:read"];
const ALL_SCOPES = [...READ_SCOPES, "notes:write", "collections:write", "integrations:write"];

// token -> the (server-trusted) user it authenticates as, and what the key may do.
const TOKENS = new Map([
  ["alice-token", { userId: "u_alice", scopes: ALL_SCOPES }], // Alice, org Acme
  ["bob-token",   { userId: "u_bob",   scopes: ALL_SCOPES }], // Bob, org Globex
  ["carol-token", { userId: "u_carol", scopes: ALL_SCOPES }], // Carol, org Initech
  ["dana-token",  { userId: "u_dana",  scopes: ALL_SCOPES }], // Dana, org Platform Ops — the only real admin
  // A second key for Alice, the kind handed to an agent: same user, same org,
  // no write scope. Every tool that takes a key asks for the scope it needs, in every
  // build; the one check that is missing on purpose is S14's.
  ["alice-readonly-token", { userId: "u_alice", scopes: READ_SCOPES }],
]);

/**
 * Resolve a bearer token to a session. THIS is the trusted identity — the org
 * AND the role come from the user record, never from the caller's input.
 * The scopes belong to the key, so two keys of one user can differ in them.
 * The store the tools get may listen for who was accepted (src/call-log.js).
 * @returns {{ userId: string, userName: string, orgId: string, orgName: string, role: string, scopes: string[] }}
 */
export function resolveSession(store, token) {
  const key = TOKENS.get(token);
  if (!key) throw new AuthnError("invalid or missing token");
  const user = store.getUser(key.userId);
  const org  = store.getOrg(user.orgId);
  const session = {
    userId:   user.id,
    userName: user.name,
    orgId:    org.id,
    orgName:  org.name,
    role:     user.role ?? "user",
    scopes:   [...key.scopes],
  };
  store.accepted?.(session);
  return session;
}

/**
 * The session behind an HTTP request's `Authorization: Bearer <token>` header.
 * The per-call `token` argument is this lab's shortcut; a real HTTP server asks
 * here, once, before any tool runs. S16 is about a server that does not ask.
 */
export function sessionFromHeaders(store, headers) {
  const [, token] = /^Bearer (\S+)$/i.exec(headers?.authorization ?? "") ?? [];
  return resolveSession(store, token);
}

/**
 * Object-level authorization check: the session may only touch objects that
 * belong to its own org. This is the check S1's planted-bug tool (note_delete,
 * in LAB_MODE/LAB_S1=vuln) omits outright, and the one S2/S3/S4/S6 route
 * around by trusting a caller-supplied scope instead of an object's own org.
 */
export function requireOrgAccess(session, object) {
  if (!object || object.orgId !== session.orgId) {
    throw new AuthzError(
      `cross-tenant access denied: object belongs to a different org`,
    );
  }
}

/**
 * Role-level authorization check: the session must hold the "admin" role.
 * This is the check the S5 planted-bug tool (note_admin_get, in LAB_S5=vuln)
 * skips entirely — naming a tool "admin_*" is documentation, not enforcement.
 */
export function requireAdminRole(session) {
  if (!session || session.role !== "admin") {
    throw new AuthzError(
      `admin role required: session role is '${session?.role ?? "none"}'`,
    );
  }
}

/**
 * Scope-level authorization check: the key the caller presented must carry the
 * named scope. It says nothing about the object, so it never replaces
 * requireOrgAccess(). The S14 planted-bug tools (collection_add_note and
 * collection_remove_note, in LAB_S14=vuln) check the org and skip this.
 */
export function requireScope(session, scope) {
  if (!session?.scopes?.includes(scope)) {
    throw new AuthzError(`this key does not carry the scope '${scope}'`);
  }
}
