# Test fixture for rules: mcp-client-supplied-scope-overrides-session, mcp-client-supplied-scope-overrides-session-py-ternary,
# mcp-token-scope-claim-overrides-session-py-ternary, mcp-write-parent-from-client-argument-py,
# mcp-resource-uri-variable-used-as-scope-py
#
# One case for each part of these rules that no other fixture needs.

def vuln_org_any_name(args, session, me):
    org_id = pick(args)
    # ruleid: mcp-client-supplied-scope-overrides-session-py-ternary
    return store.list(org_id if org_id else me.org_id)

def vuln_org_not_none_any_name(args, session, me):
    org_id = pick(args)
    # ruleid: mcp-client-supplied-scope-overrides-session-py-ternary
    return store.list(org_id if org_id is not None else me.org_id)

def vuln_org_attribute(args, session, me):
    # ruleid: mcp-client-supplied-scope-overrides-session-py-ternary
    return store.list(args.org_id if args.org_id else session.org_id)

def vuln_org_reversed(args, session, me):
    # ruleid: mcp-client-supplied-scope-overrides-session-py-ternary
    return store.list(session.org_id if not args.org_id else args.org_id)

def ok_org_from_configuration(args, session, me):
    # ok: mcp-client-supplied-scope-overrides-session-py-ternary
    return store.list(args.org_id if args.org_id else config.org_id)

def vuln_scope_any_name(args, session, me):
    scope = pick(args)
    # ruleid: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(scope if scope else me.scope)

def vuln_scope_not_none_any_name(args, session, me):
    scope = pick(args)
    # ruleid: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(scope if scope is not None else me.scope)

def vuln_scope_attribute(args, session, me):
    # ruleid: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(args.scope if args.scope else session.scope)

def vuln_scope_reversed(args, session, me):
    # ruleid: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(session.scope if not args.scope else args.scope)

def ok_scope_from_configuration(args, session, me):
    # ok: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(args.scope if args.scope else config.scope)

def ok_org_default_from_configuration(args, session, me):
    # ok: mcp-client-supplied-scope-overrides-session
    return store.list(args.get("org_id", config.org_id))

def ok_scope_default_from_configuration(args, session, me):
    # ok: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(args.get("scope", config.scope))

def ok_scope_after_the_check(args, session, me):
    require_org_access(session, args)
    # ok: mcp-token-scope-claim-overrides-session-py-ternary
    return store.list(args.scope if args.scope else session.scope)

def vuln_parent_from_a_requested_org(args, session, me):
    org = session.requested_org
    # ruleid: mcp-write-parent-from-client-argument-py
    return store.create_note(org_id=org, title=args.title)

@mcp.resource("notes://{org_id}")
def vuln_org_from_the_uri(vars):
    org = vars.org_id
    # ruleid: mcp-resource-uri-variable-used-as-scope-py
    return store.find_notes(org_id=org)

@mcp.resource("notes://recent")
def vuln_requested_org(session):
    org = session.requested_org
    # ruleid: mcp-resource-uri-variable-used-as-scope-py
    return store.find_notes(org_id=org)
