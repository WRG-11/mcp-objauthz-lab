# Test fixture for rule: mcp-token-scope-claim-overrides-session
#
# The spellings real handlers use for the override. The lab's own tools spell
# it only as `toggle && x ? x : session.y`, and the rule was fitted to that.


async def plain_or(scope, session, store):
    # ruleid: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(scope or session.org_id)


async def args_attribute(args, session, store):
    # ruleid: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(args.scope or session.org_id)


async def args_subscript(args, session, store):
    # ruleid: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(args["scope"] or session.org_id)


async def args_get(args, session, store):
    # ruleid: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(args.get("scope") or session.org_id)


async def args_get_default(args, session, store):
    # ruleid: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(args.get("scope", session.org_id))


async def ternary(scope, session, store):
    # ruleid: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(scope if scope else session.org_id)


async def ternary_not_none(args, session, store):
    # ruleid: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(args.scope if args.scope is not None else session.org_id)


async def ternary_reversed(scope, session, store):
    # ruleid: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(session.org_id if scope is None else scope)


async def session_only(args, session, store):
    # ok: mcp-token-scope-claim-overrides-session-py-ternary, mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(session.org_id)


# Another argument may fall back to a session value: it selects no tenant.
async def other_argument(args, session, store):
    # ok: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(session.org_id, args.get("locale") or session.locale)


async def other_ternary(args, session, store):
    # ok: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(session.org_id, args.locale if args.locale else session.locale)
