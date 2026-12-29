# Test fixture for rule: mcp-in-memory-store-without-caller-check-py
#
# The server keeps its records in a module-level dict that starts empty and is
# filled while it runs. A tool takes the key from the client.
from collections import OrderedDict, defaultdict
from weakref import WeakValueDictionary

from fastmcp import FastMCP
from pantry.login import current_user, require_ownership

app = FastMCP("kitchen")

ORDERS: dict = {}
DRAFTS = {}
BASKETS = defaultdict(list)
RECEIPTS = OrderedDict()
TABLES = dict()
GUESTS = WeakValueDictionary()
SPECIALS = {}
ORDER_OWNERS: dict[str, str] = {}
OPEN_ORDER: dict[str, str] = {}
UNITS = {"g": "gram", "ml": "millilitre"}
MENU_CACHE = {}


@app.tool()
def vuln_read(order_id: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]


@app.tool()
async def vuln_cancel(order_id: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    ORDERS[order_id]["state"] = "cancelled"
    return "cancelled"


@app.tool()
def vuln_rename(draft_id: str, title: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    DRAFTS[draft_id].title = title
    return "renamed"


@app.tool()
def vuln_delete(draft_id: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    del DRAFTS[draft_id]
    return "deleted"


@app.tool
def vuln_get(draft_id: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    draft = DRAFTS.get(draft_id)
    return draft.text


@app.tool()
def vuln_pop(basket_id):
    # ruleid: mcp-in-memory-store-without-caller-check-py
    return BASKETS.pop(basket_id)


# It says whether the record is there, not whose it is.
@app.tool()
def vuln_only_exists(order_id: str) -> str:
    if order_id not in ORDERS:
        raise KeyError("no such order")
    # ruleid: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]


# The record is compared with another argument of the same call.
@app.tool()
def vuln_argument_decides(order_id: str, user_id: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["owner"] != user_id:
        raise PermissionError("not yours")
    return order["lines"]


# The caller is known and only written to the log.
@app.tool()
def vuln_only_logged(order_id: str) -> str:
    user = current_user()
    # ruleid: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["owner"] != user.id:
        log.warning("order read by someone else")
    return order["lines"]


@app.tool()
def vuln_all(owner: str) -> str:
    if owner == "all":
        # ruleid: mcp-in-memory-store-without-caller-check-py
        return ", ".join(ORDERS[o] for o in sorted(ORDERS))
    return ORDERS[current_user().id]


@app.tool()
def vuln_all_values(user_scope: str):
    if user_scope == "*":
        # ruleid: mcp-in-memory-store-without-caller-check-py
        return list(ORDERS.values())
    return []


@app.tool()
def fixed_owner_field(order_id: str) -> str:
    user = current_user()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if user is None or order["owner"] != user.id:
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def fixed_owner_attribute(draft_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    draft = DRAFTS.get(draft_id)
    if draft is None or current_user().id != draft.owner_id:
        return "not found"
    return draft.text


# Who owns what is kept in a dict of its own.
@app.tool()
def fixed_owner_table(order_id: str) -> str:
    user = current_user()
    if ORDER_OWNERS[order_id] != user.id:
        raise PermissionError("not yours")
    # ok: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]


@app.tool()
def fixed_open_order(order_id: str) -> str:
    if OPEN_ORDER[current_user().id] != order_id:
        raise PermissionError("not yours")
    # ok: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]


@app.tool()
def fixed_named_guard(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    require_ownership(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_asks_helper(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if not can_access(current_user(), order):
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def fixed_key_holds_caller(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    return ORDERS[(current_user().id, order_id)]["lines"]


@app.tool()
def fixed_all_refused(owner: str) -> str:
    if owner == "all":
        raise PermissionError("one owner at a time")
    # ok: mcp-in-memory-store-without-caller-check-py
    return ORDERS[current_user().id]


@app.tool()
def fixed_all_for_admin(owner: str) -> str:
    if owner == "all":
        require_admin_role(current_user())
        # ok: mcp-in-memory-store-without-caller-check-py
        return ", ".join(ORDERS[o] for o in sorted(ORDERS))
    return ORDERS[current_user().id]


# A table written into the source is the same for everybody.
@app.tool()
def ok_constant_table(unit_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    return UNITS[unit_id]


@app.tool()
def ok_cache(menu_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    return MENU_CACHE.get(menu_id)


# Not a tool: its caller may have checked already.
def ok_helper(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]


@app.tool()
def ok_local_dict(order_id: str) -> str:
    totals = {}
    # ok: mcp-in-memory-store-without-caller-check-py
    return totals.get(order_id)


# The caller's session under a name of its own, resolved by a call.
@app.tool()
def fixed_session(order_id: str) -> str:
    session = resolve_session()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["owner"] != session.user_id:
        raise PermissionError("not yours")
    return order["lines"]


# `session` is the record the client named here, not the caller.
@app.tool()
def vuln_record_named_session(session_id: str, user_id: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    session = DRAFTS.get(session_id)
    if session.user_id != user_id:
        raise PermissionError("not yours")
    return session.text


@app.tool()
def fixed_caller_id_in_local(order_id: str) -> str:
    me = current_user().id
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["owner"] != me:
        raise PermissionError("not yours")
    return order["lines"]


# The caller's role says what they may do, not which order is theirs.
@app.tool()
def vuln_role_only(order_id: str) -> str:
    user = current_user()
    if user.role != "cook":
        raise PermissionError("cooks only")
    # ruleid: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]


@app.tool()
def fixed_all_filtered(owner: str):
    user = current_user()
    if owner == "all":
        # ok: mcp-in-memory-store-without-caller-check-py
        return [o for o in ORDERS.values() if o["owner"] == user.id]
    return []


@app.tool()
def ok_new_record(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    ORDERS[order_id] = {"lines": []}
    return "opened"


@app.tool()
def fixed_member_helper(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if not is_kitchen_member(current_user(), order):
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def vuln_member_answer_dropped(order_id: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    is_kitchen_member(current_user(), order)
    return order["lines"]


# A context variable that holds the tenant itself.
@app.tool()
def fixed_tenant_variable(order_id: str) -> str:
    kitchen = current_tenant.get()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["tenant_id"] != kitchen:
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def vuln_tenant_variable_unused(order_id: str, kitchen: str) -> str:
    log.info("tenant %s", current_tenant.get())
    # ruleid: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["tenant_id"] != kitchen:
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def vuln_ordered_dict(receipt_id: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    return RECEIPTS[receipt_id]


@app.tool()
def vuln_dict_call(table_id: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    return TABLES[table_id]


@app.tool()
def vuln_weak_dict(guest_id: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    return GUESTS[guest_id]


@app.tool()
def vuln_all_items(owner: str) -> str:
    if owner == "all":
        # ruleid: mcp-in-memory-store-without-caller-check-py
        return dict(ORDERS.items())
    return "one owner at a time"


@app.tool()
def vuln_all_plain_loop(owner: str) -> str:
    if owner == "all":
        # ruleid: mcp-in-memory-store-without-caller-check-py
        return [ORDERS[o] for o in ORDERS]
    return "one owner at a time"


@app.tool()
def vuln_all_copied_loop(owner: str) -> str:
    if owner == "all":
        # ruleid: mcp-in-memory-store-without-caller-check-py
        return ", ".join(ORDERS[o] for o in list(ORDERS))
    return "one owner at a time"


@app.tool()
def fixed_all_filtered_caller_first(owner: str) -> str:
    if owner == "all":
        # ok: mcp-in-memory-store-without-caller-check-py
        return ", ".join(o["lines"] for o in ORDERS.values() if current_user().id == o["owner"])
    return "one owner at a time"


@app.tool()
def vuln_all_filtered_by_state(owner: str) -> str:
    if owner == "all":
        # ruleid: mcp-in-memory-store-without-caller-check-py
        return ", ".join(o["lines"] for o in ORDERS.values() if o["state"] == "open")
    return "one owner at a time"


@app.tool()
def fixed_all_through_helper(owner: str) -> str:
    if owner == "all":
        # ok: mcp-in-memory-store-without-caller-check-py
        return ", ".join(o["lines"] for o in visible_to(current_user(), ORDERS))
    return "one owner at a time"


# Only `all` and `*` ask for every record.
@app.tool()
def ok_number_of_orders(owner: str) -> str:
    if owner == "how many":
        # ok: mcp-in-memory-store-without-caller-check-py
        return str(len(ORDERS.values()))
    return "one owner at a time"


# A course is not a person or a tenant: the specials are for every guest.
@app.tool()
def ok_all_courses(course: str) -> str:
    if course == "all":
        # ok: mcp-in-memory-store-without-caller-check-py
        return ", ".join(SPECIALS.values())
    return "one course at a time"


# The key is not the id of a record.
@app.tool()
def ok_by_weekday(weekday: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    return SPECIALS[weekday]


# A generator in its own parentheses is another node than `join(o for o in ...)`.
@app.tool()
def vuln_all_generator_sorted(owner: str) -> str:
    if owner == "all":
        # ruleid: mcp-in-memory-store-without-caller-check-py
        return ", ".join((ORDERS[o] for o in sorted(ORDERS)))
    return "one owner at a time"


@app.tool()
def vuln_all_generator_copied(owner: str) -> str:
    if owner == "all":
        # ruleid: mcp-in-memory-store-without-caller-check-py
        return ", ".join((ORDERS[o] for o in list(ORDERS)))
    return "one owner at a time"


@app.tool()
def vuln_all_generator_plain(owner: str) -> str:
    if owner == "all":
        # ruleid: mcp-in-memory-store-without-caller-check-py
        return ", ".join((ORDERS[o] for o in ORDERS))
    return "one owner at a time"


@app.tool()
def fixed_all_generator_filtered(owner: str) -> str:
    if owner == "all":
        # ok: mcp-in-memory-store-without-caller-check-py
        return ", ".join((o["lines"] for o in ORDERS.values() if o["owner"] == current_user().id))
    return "one owner at a time"


@app.tool()
def fixed_all_generator_filtered_caller_first(owner: str) -> str:
    if owner == "all":
        # ok: mcp-in-memory-store-without-caller-check-py
        return ", ".join((o["lines"] for o in ORDERS.values() if current_user().id == o["owner"]))
    return "one owner at a time"
