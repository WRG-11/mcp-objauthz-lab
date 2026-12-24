# Test fixture for rule: mcp-wildcard-sentinel-scope-bypass
#
# `==` is JavaScript's secondary equality operator but Python's ONLY one, so
# this rule needed a name filter before it could target Python. Measured on a
# real 215-file Python MCP server: two findings, both a tokenizer comparing
# `ch == "*"`, both false.
#
# The rule REQUIRES the wildcard comparison to be in an AUTHORIZATION BYPASS
# CONTEXT (it gates scope widening, returns all tenants' data). A textual "*"
# or "all" comparison in markup rendering, UI filters, tokenizers, or logging
# is NOT an authz decision and must stay silent.
#
# TWO-WAY CANARY:
# - FIRE: wildcard in authz bypass context (gates scope widening, returns all orgs' data)
# - SILENT: wildcard in non-authz context (markup, UI filter, tokenizer, logging)


async def vuln_export(store, token, org_id):
    session = resolve_session(store, token)
    # ruleid: mcp-wildcard-sentinel-scope-bypass
    if org_id == "*" or org_id == "all":
        return ok(store.list_all_notes())
    return ok(store.list_notes_by_org(session.org_id))


async def vuln_export_ternary(store, token, org_id):
    session = resolve_session(store, token)
    # ruleid: mcp-wildcard-sentinel-scope-bypass
    return ok(store.list_all_notes() if org_id == "*" else store.list_notes_by_org(session.org_id))


async def fixed_export(store, token, org_id):
    session = resolve_session(store, token)
    require_admin_role(session)
    # ok: mcp-wildcard-sentinel-scope-bypass
    if org_id == "*" or org_id == "all":
        return ok(store.list_all_notes())
    return ok(store.list_notes_by_org(session.org_id))


def tokenize_javascript(text):
    """Not a scope decision -- a character-level scanner over foreign source."""
    depth = 0
    for i, ch in enumerate(text):
        # ok: mcp-wildcard-sentinel-scope-bypass
        if ch == "*":
            depth += 1
    return depth


def matches_glob(pattern, name):
    """A literal glob comparison on something that is not an authorization scope."""
    # ok: mcp-wildcard-sentinel-scope-bypass
    if pattern == "all":
        return True
    return pattern == name


def render_markdown(text):
    """Markup rendering -- wildcard is textual syntax, not authz scope."""
    # ok: mcp-wildcard-sentinel-scope-bypass
    return text.replace(r"\*(.+?)\*", "<b>\\1</b>")


def filter_notes_by_scope(notes, scope):
    """UI search filter -- 'all' is a display filter, not an authz bypass."""
    # ok: mcp-wildcard-sentinel-scope-bypass
    if scope == "all":
        return notes
    return [n for n in notes if n.scope == scope]


def log_scope_value(scope):
    """Logging -- wildcard comparison for audit, not authz decision."""
    # ok: mcp-wildcard-sentinel-scope-bypass
    if scope == "*":
        logger.info("wildcard scope requested")


async def vuln_export_ternary_all(store, token, tenant):
    session = resolve_session(store, token)
    # ruleid: mcp-wildcard-sentinel-scope-bypass
    return ok(store.list_all_notes() if tenant == "all" else store.list_notes_by_org(session.org_id))


async def fixed_export_checked(store, token, org_id):
    session = resolve_session(store, token)
    check_admin_role(session)
    # ok: mcp-wildcard-sentinel-scope-bypass
    if org_id == "*":
        return ok(store.list_all_notes())
    return ok(store.list_notes_by_org(session.org_id))


async def fixed_export_asserted(store, token, org_id):
    session = resolve_session(store, token)
    assert_admin_role(session)
    # ok: mcp-wildcard-sentinel-scope-bypass
    if org_id == "*":
        return ok(store.list_all_notes())
    return ok(store.list_notes_by_org(session.org_id))


async def vuln_export_star(store, token, org_id):
    session = resolve_session(store, token)
    # ruleid: mcp-wildcard-sentinel-scope-bypass
    if org_id == "*":
        return ok(store.list_all_notes())
    return ok(store.list_notes_by_org(session.org_id))


async def vuln_export_all(store, token, tenant):
    session = resolve_session(store, token)
    # ruleid: mcp-wildcard-sentinel-scope-bypass
    if tenant == "all":
        return ok(store.list_all_notes())
    return ok(store.list_notes_by_org(session.org_id))


async def fixed_export_checked_in_branch(store, token, org_id):
    """Only the wildcard needs the role check, so it may sit inside the branch."""
    session = resolve_session(store, token)
    # ok: mcp-wildcard-sentinel-scope-bypass
    if org_id == "*" or org_id == "all":
        require_admin_role(session)
        return ok(store.list_all_notes())
    return ok(store.list_notes_by_org(session.org_id))


async def fixed_export_checked_in_branch_bare_call(token, org_id):
    session = resolve_session(token)
    # ok: mcp-wildcard-sentinel-scope-bypass
    if org_id == "*":
        assert_admin_role(session)
        rows = list_all(limit=50)
        return ok(rows)
    return ok(list_notes_by_org(session.org_id))


async def vuln_export_checked_after_read(store, token, org_id):
    """The check runs after the rows were already sent out."""
    session = resolve_session(store, token)
    # ruleid: mcp-wildcard-sentinel-scope-bypass
    if org_id == "*":
        send(store.list_all_notes())
        require_admin_role(session)
    return ok(store.list_notes_by_org(session.org_id))


async def vuln_export_other_call_in_branch(store, token, org_id):
    """A call that is not a role check does not gate the wildcard."""
    session = resolve_session(store, token)
    # ruleid: mcp-wildcard-sentinel-scope-bypass
    if org_id == "*":
        record_export(session)
        return ok(store.list_all_notes())
    return ok(store.list_notes_by_org(session.org_id))


async def vuln_export_checked_on_one_path(store, token, org_id, dry_run):
    """The check is skipped whenever dry_run is false."""
    session = resolve_session(store, token)
    # ruleid: mcp-wildcard-sentinel-scope-bypass
    if org_id == "*":
        if dry_run:
            require_admin_role(session)
        return ok(store.list_all_notes())
    return ok(store.list_notes_by_org(session.org_id))


async def missed_export_by_filter(store, org_id):
    """MISSED: the wildcard drops the tenant key from a dict filter."""
    # ok: mcp-wildcard-sentinel-scope-bypass
    return store.find_notes({} if org_id == "all" else {"org_id": org_id})
