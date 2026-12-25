// Test fixture for rule: mcp-client-supplied-scope-overrides-session
//
// The spellings real handlers use for the override. The lab's own tools spell
// it only as `toggle && x ? x : session.y`, and the rule was fitted to that.

async function plainTernary({ token, org_id }) {
  const session = resolveSession(token);
  // ruleid: mcp-client-supplied-scope-overrides-session
  return ok(store.list(org_id ? org_id : session.orgId));
}

async function toggledTernary({ token, org_id, admin }) {
  const session = resolveSession(token);
  // ruleid: mcp-client-supplied-scope-overrides-session
  return ok(store.list(admin && org_id ? org_id : session.orgId));
}

async function argsOr(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-client-supplied-scope-overrides-session
  return ok(store.list(args.org_id || session.orgId));
}

async function argsNullish(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-client-supplied-scope-overrides-session
  return ok(store.list(args.org_id ?? session.orgId));
}

async function argsTernary(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-client-supplied-scope-overrides-session
  return ok(store.list(args.org_id ? args.org_id : session.orgId));
}

async function argsBracket(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-client-supplied-scope-overrides-session
  return ok(store.list(args["org_id"] ?? session.orgId));
}

async function requestArguments(request) {
  const session = resolveSession(request.token);
  // ruleid: mcp-client-supplied-scope-overrides-session
  return ok(store.list(request.params.arguments.org_id ?? session.orgId));
}

async function destructuredDefault(input) {
  const session = resolveSession(input.token);
  // ruleid: mcp-client-supplied-scope-overrides-session
  const { org_id = session.orgId } = input;
  return ok(store.list(org_id));
}

async function sessionOnly(args) {
  const session = resolveSession(args.token);
  // ok: mcp-client-supplied-scope-overrides-session
  return ok(store.list(session.orgId));
}

// Another argument may fall back to a session value: it selects no tenant.
async function otherArgument(args) {
  const session = resolveSession(args.token);
  // ok: mcp-client-supplied-scope-overrides-session
  return ok(store.list(session.orgId, args.locale || session.locale));
}

async function otherDefault(input) {
  const session = resolveSession(input.token);
  // ok: mcp-client-supplied-scope-overrides-session
  const { locale = session.locale } = input;
  return ok(store.list(session.orgId, locale));
}

// A client library's own default, not a request argument over a session.
class Client {
  list(options) {
    // ok: mcp-client-supplied-scope-overrides-session
    return this.get(options.projectId ?? this.defaultProject);
  }
}
