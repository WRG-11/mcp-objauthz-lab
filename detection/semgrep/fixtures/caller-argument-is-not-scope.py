# Test fixture for rules: mcp-missing-object-authz-check, mcp-batch-resolve-missing-per-item-scope-filter-py
#
# A comparison with a scope key that the caller sent is not an authorization
# check: whoever names the victim's org passes it. One case per spelling of the
# caller's side the rules know. The same shapes compared with the session are
# the silent half of the canary.


def delete_scoped_by_args(store, note_id, args):
    note = store.get_note(note_id)
    if note.org_id != args.org_id:
        raise NotFound(note_id)
    # ruleid: mcp-missing-object-authz-check
    store.delete_note(note.id)
    return ok(note_id)


def batch_scoped_by_args(ids, args):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == args.org_id]


def batch_scoped_by_args_local(ids, args):
    org_id = args.org_id
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == org_id]


def delete_scoped_by_arguments(store, note_id, arguments):
    note = store.get_note(note_id)
    if note.org_id != arguments.org_id:
        raise NotFound(note_id)
    # ruleid: mcp-missing-object-authz-check
    store.delete_note(note.id)
    return ok(note_id)


def batch_scoped_by_arguments(ids, arguments):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == arguments.org_id]


def batch_scoped_by_arguments_local(ids, arguments):
    org_id = arguments.org_id
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == org_id]


def delete_scoped_by_params(store, note_id, params):
    note = store.get_note(note_id)
    if note.org_id != params.org_id:
        raise NotFound(note_id)
    # ruleid: mcp-missing-object-authz-check
    store.delete_note(note.id)
    return ok(note_id)


def batch_scoped_by_params(ids, params):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == params.org_id]


def batch_scoped_by_params_local(ids, params):
    org_id = params.org_id
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == org_id]


def delete_scoped_by_input(store, note_id, input):
    note = store.get_note(note_id)
    if note.org_id != input.org_id:
        raise NotFound(note_id)
    # ruleid: mcp-missing-object-authz-check
    store.delete_note(note.id)
    return ok(note_id)


def batch_scoped_by_input(ids, input):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == input.org_id]


def batch_scoped_by_input_local(ids, input):
    org_id = input.org_id
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == org_id]


def delete_scoped_by_payload(store, note_id, payload):
    note = store.get_note(note_id)
    if note.org_id != payload.org_id:
        raise NotFound(note_id)
    # ruleid: mcp-missing-object-authz-check
    store.delete_note(note.id)
    return ok(note_id)


def batch_scoped_by_payload(ids, payload):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == payload.org_id]


def batch_scoped_by_payload_local(ids, payload):
    org_id = payload.org_id
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == org_id]


def delete_scoped_by_req_body(store, note_id, req):
    note = store.get_note(note_id)
    if note.org_id != req.body.org_id:
        raise NotFound(note_id)
    # ruleid: mcp-missing-object-authz-check
    store.delete_note(note.id)
    return ok(note_id)


def batch_scoped_by_req_body(ids, req):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == req.body.org_id]


def batch_scoped_by_req_body_local(ids, req):
    org_id = req.body.org_id
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == org_id]


def delete_scoped_by_request_query(store, note_id, request):
    note = store.get_note(note_id)
    if note.org_id != request.query.org_id:
        raise NotFound(note_id)
    # ruleid: mcp-missing-object-authz-check
    store.delete_note(note.id)
    return ok(note_id)


def batch_scoped_by_request_query(ids, request):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == request.query.org_id]


def batch_scoped_by_request_query_local(ids, request):
    org_id = request.query.org_id
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == org_id]


def delete_scoped_by_session(store, note_id, session):
    note = store.get_note(note_id)
    if note.org_id != session.org_id:
        raise NotFound(note_id)
    # ok: mcp-missing-object-authz-check
    store.delete_note(note.id)
    return ok(note_id)


def batch_scoped_by_request_user(ids, request):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == request.user.org_id]


def batch_scoped_by_request_user_local(ids, request):
    org_id = request.user.org_id
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == org_id]


def delete_scoped_by_request_user(store, note_id, request):
    note = store.get_note(note_id)
    if note.org_id != request.user.org_id:
        raise NotFound(note_id)
    # ok: mcp-missing-object-authz-check
    store.delete_note(note.id)
    return ok(note_id)
