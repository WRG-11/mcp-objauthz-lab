# Test fixture for rule: mcp-client-supplied-scope-overrides-session
#
# The spellings real handlers use for the override. The lab's own tools spell
# it only as `toggle && x ? x : session.y`, and the rule was fitted to that.


async def plain_or(org_id, session, store):
    # ruleid: mcp-client-supplied-scope-overrides-session
    return store.list(org_id or session.org_id)


async def args_attribute(args, session, store):
    # ruleid: mcp-client-supplied-scope-overrides-session
    return store.list(args.org_id or session.org_id)


async def args_subscript(args, session, store):
    # ruleid: mcp-client-supplied-scope-overrides-session
    return store.list(args["org_id"] or session.org_id)


async def args_get(args, session, store):
    # ruleid: mcp-client-supplied-scope-overrides-session
    return store.list(args.get("org_id") or session.org_id)


async def args_get_default(args, session, store):
    # ruleid: mcp-client-supplied-scope-overrides-session
    return store.list(args.get("org_id", session.org_id))


async def ternary(org_id, session, store):
    # ruleid: mcp-client-supplied-scope-overrides-session-py-ternary
    return store.list(org_id if org_id else session.org_id)


async def ternary_not_none(args, session, store):
    # ruleid: mcp-client-supplied-scope-overrides-session-py-ternary
    return store.list(args.org_id if args.org_id is not None else session.org_id)


async def ternary_reversed(org_id, session, store):
    # ruleid: mcp-client-supplied-scope-overrides-session-py-ternary
    return store.list(session.org_id if org_id is None else org_id)


async def session_only(args, session, store):
    # ok: mcp-client-supplied-scope-overrides-session, mcp-client-supplied-scope-overrides-session-py-ternary
    return store.list(session.org_id)


# Another argument may fall back to a session value: it selects no tenant.
async def other_argument(args, session, store):
    # ok: mcp-client-supplied-scope-overrides-session
    return store.list(session.org_id, args.get("locale") or session.locale)


async def other_ternary(args, session, store):
    # ok: mcp-client-supplied-scope-overrides-session-py-ternary
    return store.list(session.org_id, args.locale if args.locale else session.locale)
