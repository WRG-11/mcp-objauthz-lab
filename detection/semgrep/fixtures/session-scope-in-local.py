# Test fixture for rules: mcp-write-parent-from-client-argument-py,
# mcp-resource-uri-variable-used-as-scope-py
#
# The Python twin of session-scope-in-local.js.


async def fixed_create_from_local(token, org_id, title):
    session = await resolve_session(token)
    target_org_id = session.org_id
    # ok: mcp-write-parent-from-client-argument-py
    return await store.create_note(org_id=target_org_id, title=title)


async def vuln_create_from_local(token, org_id, title):
    session = await resolve_session(token)
    target_org_id = org_id
    # ruleid: mcp-write-parent-from-client-argument-py
    return await store.create_note(org_id=target_org_id, title=title)


async def vuln_create_reassigned(token, org_id, title):
    session = await resolve_session(token)
    target_org_id = session.org_id
    if org_id:
        target_org_id = org_id
    # ruleid: mcp-write-parent-from-client-argument-py
    return await store.create_note(org_id=target_org_id, title=title)


async def vuln_create_from_args_object(token, args, title):
    session = await resolve_session(token)
    target_org_id = args.org_id
    # ruleid: mcp-write-parent-from-client-argument-py
    return await store.create_note(org_id=target_org_id, title=title)


@mcp.resource("note://{token}/{org_id}/{note_id}")
async def fixed_note(token, org_id, note_id):
    session = await resolve_session(token)
    scope = session.org_id
    # ok: mcp-resource-uri-variable-used-as-scope-py
    return await store.find_note(id=note_id, org_id=scope)


@mcp.resource("note://{token}/{org_id}/{note_id}")
async def vuln_note(token, org_id, note_id):
    session = await resolve_session(token)
    scope = org_id
    # ruleid: mcp-resource-uri-variable-used-as-scope-py
    return await store.find_note(id=note_id, org_id=scope)


@mcp.resource("note://{token}/{org_id}/{note_id}")
async def vuln_note_reassigned(token, org_id, note_id):
    session = await resolve_session(token)
    scope = session.org_id
    if org_id:
        scope = org_id
    # ruleid: mcp-resource-uri-variable-used-as-scope-py
    return await store.find_note(id=note_id, org_id=scope)
