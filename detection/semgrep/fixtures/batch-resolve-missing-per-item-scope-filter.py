# Test fixture for rule: mcp-batch-resolve-missing-per-item-scope-filter-py
#
# S12 (batch/bulk endpoint BOLA). Python spelling: list comprehension
# resolving multiple ids without per-item scope filter.

from notes import get_note_title

def batch_resolve_vuln(ids):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [store.get_note(f) for f in ids]

def batch_resolve_safe(ids, session):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    resolved = [store.get_note(f) for f in ids]
    return [n for n in resolved if n.org_id == session.org_id]

def batch_resolve_with_filter(ids, session):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    resolved = [store.get_note(f) for f in ids]
    return [n for n in resolved if n.org_id == session.org_id]

def batch_resolve_assigned_unfiltered(ids):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    resolved = [store.get_note(f) for f in ids]
    return resolved

def batch_resolve_nested_filter(ids, session):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [n for n in [store.get_note(f) for f in ids] if n.org_id == session.org_id]

def batch_resolve_typed(ids: list[str]):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [store.get_note(i) for i in ids]

async def batch_resolve_args_field(args):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [store.get_note(i) for i in args.ids]

def batch_resolve_server_derived(session):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    ids = store.list_note_ids(session.org_id)
    return [store.get_note(i) for i in ids]

def batch_titles_via_imported_function(ids):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [get_note_title(i) for i in ids]

def batch_resolve_session_field(token):
    session = resolve_session(store, token)
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [store.get_note(i) for i in session.pinned_note_ids]

def batch_resolve_drop_missing(ids):
    """The later filter only drops missing rows; it compares nothing with the caller."""
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n is not None]

def batch_resolve_drop_missing_nested(ids):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [n for n in [store.get_note(i) for i in ids] if n]

def batch_resolve_drop_archived(ids):
    """Compares a field, but with a constant."""
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.status == "active"]

def batch_resolve_caller_named_org(ids, args):
    """The org it filters by is the caller's own argument."""
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == args.org_id]

def batch_resolve_org_parameter(ids, org_id):
    """A bare org_id parameter is the caller's word too."""
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == org_id]

def batch_resolve_drop_missing_and_scope(ids, session):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n is not None and n.org_id == session.org_id]

def batch_resolve_scope_serialized(ids, session):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n.to_dict() for n in notes if session.org_id == n.org_id]

def batch_resolve_scope_dict_rows(ids, session):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n["org_id"] == session["org_id"]]

def batch_resolve_scope_mixed_rows(ids, session):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n["org_id"] == session.org_id]

def batch_resolve_scope_local(ids, token):
    org_id = resolve_session(token).org_id
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == org_id]

def batch_resolve_scope_mixed_rows_reversed(ids, session):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if session.org_id == n["org_id"]]

def batch_resolve_dict_rows_caller_named_org(ids, args):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n["org_id"] == args.org_id]

def batch_resolve_wrong_key(ids, session):
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == session.user_id]

def batch_resolve_scope_dict_rows_reversed(ids, session):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if session["org_id"] == n["org_id"]]

def batch_resolve_scope_local_reversed(ids, token):
    org_id = resolve_session(token).org_id
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if org_id == n.org_id]

def batch_resolve_local_from_arguments(ids, args):
    org_id = args.org_id
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    notes = [store.get_note(i) for i in ids]
    return [n for n in notes if n.org_id == org_id]

def batch_resolve_nested_reversed(ids, session):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [n for n in [store.get_note(i) for i in ids] if session.org_id == n.org_id]

def batch_resolve_nested_dict(ids, session):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [n for n in [store.get_note(i) for i in ids] if n["org_id"] == session["org_id"]]

def batch_resolve_nested_dict_reversed(ids, session):
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [n for n in [store.get_note(i) for i in ids] if session["org_id"] == n["org_id"]]
