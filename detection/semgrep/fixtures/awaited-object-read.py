# Test fixture for rule: mcp-missing-object-authz-check
#
# The Python twin of awaited-object-read.js. FastMCP turns whatever the tool
# returns into the response, so the usual spelling is a bare `return note`.


async def vuln_awaited_helper(token, id):
    session = await resolve_session(token)
    note = await store.get_note(id)
    # ruleid: mcp-missing-object-authz-check
    return ok(note)


async def vuln_awaited_delete(token, id):
    session = await resolve_session(token)
    note = await store.get_note(id)
    # ruleid: mcp-missing-object-authz-check
    await store.delete_note(note.id)


@mcp.tool()
async def vuln_bare_return(token, id):
    session = await resolve_session(token)
    note = await store.get_note(id)
    # ruleid: mcp-missing-object-authz-check
    return note


@mcp.tool
def vuln_bare_return_sync(token, id):
    session = resolve_session(token)
    note = store.get_note(id)
    # ruleid: mcp-missing-object-authz-check
    return json.dumps(note)


@mcp.tool()
async def vuln_method_return(token, id):
    session = await resolve_session(token)
    note = await store.get_note(id)
    # ruleid: mcp-missing-object-authz-check
    return note.to_dict()


@mcp.tool()
async def vuln_shape_check(token, id):
    session = await resolve_session(token)
    note = await store.get_note(id)
    if not is_valid(note):
        raise ValueError("broken record")
    # ruleid: mcp-missing-object-authz-check
    return note


@mcp.tool()
async def fixed_guard(token, id):
    session = await resolve_session(token)
    note = await store.get_note(id)
    await require_org_access(session, note)
    # ok: mcp-missing-object-authz-check
    return note


@mcp.tool()
async def fixed_inline(token, id):
    session = await resolve_session(token)
    note = await store.get_note(id)
    if note is None or note.org_id != session.org_id:
        raise NotFoundError()
    # ok: mcp-missing-object-authz-check
    return note


@mcp.tool()
async def fixed_can_access(token, id):
    session = await resolve_session(token)
    note = await store.get_note(id)
    if note is None or not can_access(session, note):
        raise NotFoundError()
    # ok: mcp-missing-object-authz-check
    return note


@mcp.tool()
async def fixed_scoped_filter(token, id):
    session = await resolve_session(token)
    note = await store.find_note({"id": id, "org_id": session.org_id})
    # ok: mcp-missing-object-authz-check
    return note


@mcp.tool()
async def own_record(token):
    session = await resolve_session(token)
    user = await store.get_user(session.user_id)
    # ok: mcp-missing-object-authz-check
    return user


# No session in this process: a wrapper around someone else's API.
@mcp.tool()
async def api_wrapper(id):
    client = await create_client()
    issue = await client.get_issue(id)
    # ok: mcp-missing-object-authz-check
    return issue


# Not a tool, but it resolves the caller itself and hands the object over
# without a check, so it is reported like one.
async def load_note(token, id):
    session = await resolve_session(token)
    note = await store.get_note(id)
    # ruleid: mcp-missing-object-authz-check
    return note


@mcp.tool()
async def vuln_filter_from_args(args):
    session = await resolve_session(args.token)
    note = await store.find_note({"id": args.id, "org_id": args.org_id})
    # ruleid: mcp-missing-object-authz-check
    return note


# The usual "who is calling" dependency: the id comes from verified claims.
async def current_user(token):
    claims = verify_token(token)
    user_id = claims.get("sub")
    user = await users.get_user(user_id)
    # ok: mcp-missing-object-authz-check
    return user


# A database or HTTP session is not a caller.
@mcp.tool()
async def database_session(id):
    session = SessionLocal()
    note = session.get_note(id)
    # ok: mcp-missing-object-authz-check
    return note
