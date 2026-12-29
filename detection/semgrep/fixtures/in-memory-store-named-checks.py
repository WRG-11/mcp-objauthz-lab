# Test fixture for rule: mcp-in-memory-store-without-caller-check-py
#
# Every check the rule knows by name, called plainly and through its module, and
# the helpers that answer whether the caller may.
from fastmcp import FastMCP
from pantry import guards
from pantry.login import current_user

app = FastMCP("kitchen")

ORDERS: dict = {}


@app.tool()
def fixed_require_org_access(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    require_org_access(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_require_org_access_in_module(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    guards.require_org_access(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_require_ownership(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    require_ownership(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_require_ownership_in_module(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    guards.require_ownership(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_require_access(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    require_access(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_require_access_in_module(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    guards.require_access(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_check_access(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    check_access(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_check_access_in_module(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    guards.check_access(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_check_ownership(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    check_ownership(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_check_ownership_in_module(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    guards.check_ownership(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_assert_owner(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    assert_owner(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_assert_owner_in_module(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    guards.assert_owner(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_require_admin_role(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    require_admin_role(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_require_admin_role_in_module(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    guards.require_admin_role(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_check_admin_role(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    check_admin_role(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_check_admin_role_in_module(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    guards.check_admin_role(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_assert_admin_role(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    assert_admin_role(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_assert_admin_role_in_module(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    guards.assert_admin_role(current_user(), order)
    return order["lines"]


@app.tool()
def fixed_asks_with_id_raises(order_id: str) -> str:
    if not can_read(current_user(), order_id):
        raise PermissionError("not yours")
    # ok: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]


@app.tool()
def fixed_asks_with_id_returns(order_id: str) -> str:
    if not can_read(current_user(), order_id):
        return "not found"
    # ok: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]


@app.tool()
def fixed_asks_with_lookup_raises(order_id: str) -> str:
    if not can_read(current_user(), ORDERS[order_id]):
        raise PermissionError("not yours")
    # ok: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]


@app.tool()
def fixed_asks_with_lookup_returns(order_id: str) -> str:
    if not can_read(current_user(), ORDERS[order_id]):
        return "not found"
    # ok: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]


@app.tool()
def fixed_asks_with_record_raises(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if not can_read(current_user(), order):
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def fixed_asks_with_record_returns(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if not can_read(current_user(), order):
        return "not found"
    return order["lines"]


# The helper looks at the id, not at the caller's right to it.
@app.tool()
def vuln_asks_about_format(order_id: str) -> str:
    if not is_well_formed(order_id):
        raise ValueError("bad id")
    # ruleid: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]
