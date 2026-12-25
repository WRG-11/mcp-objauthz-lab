// Test fixture for rule: mcp-token-scope-claim-overrides-session
//
// The spellings real handlers use for the override. The lab's own tools spell
// it only as `toggle && x ? x : session.y`, and the rule was fitted to that.

async function plainTernary({ token, scope }) {
  const session = resolveSession(token);
  // ruleid: mcp-token-scope-claim-overrides-session
  return ok(store.list(scope ? scope : session.orgId));
}

async function toggledTernary({ token, scope, admin }) {
  const session = resolveSession(token);
  // ruleid: mcp-token-scope-claim-overrides-session
  return ok(store.list(admin && scope ? scope : session.orgId));
}

async function argsOr(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-token-scope-claim-overrides-session
  return ok(store.list(args.scope || session.orgId));
}

async function argsNullish(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-token-scope-claim-overrides-session
  return ok(store.list(args.scope ?? session.orgId));
}

async function argsTernary(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-token-scope-claim-overrides-session
  return ok(store.list(args.scope ? args.scope : session.orgId));
}

async function argsBracket(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-token-scope-claim-overrides-session
  return ok(store.list(args["scope"] ?? session.orgId));
}

async function requestArguments(request) {
  const session = resolveSession(request.token);
  // ruleid: mcp-token-scope-claim-overrides-session
  return ok(store.list(request.params.arguments.scope ?? session.orgId));
}

async function destructuredDefault(input) {
  const session = resolveSession(input.token);
  // ruleid: mcp-token-scope-claim-overrides-session
  const { scope = session.orgId } = input;
  return ok(store.list(scope));
}

async function sessionOnly(args) {
  const session = resolveSession(args.token);
  // ok: mcp-token-scope-claim-overrides-session
  return ok(store.list(session.orgId));
}

// Another argument may fall back to a session value: it selects no tenant.
async function otherArgument(args) {
  const session = resolveSession(args.token);
  // ok: mcp-token-scope-claim-overrides-session
  return ok(store.list(session.orgId, args.locale || session.locale));
}

async function otherDefault(input) {
  const session = resolveSession(input.token);
  // ok: mcp-token-scope-claim-overrides-session
  const { locale = session.locale } = input;
  return ok(store.list(session.orgId, locale));
}
