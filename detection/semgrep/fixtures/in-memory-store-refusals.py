# Test fixture for rule: mcp-in-memory-store-without-caller-check-py
#
# Every way the rule reads a comparison with the caller: the record or the caller
# on the left, the caller called in place or kept in a local, and a refusal that
# raises or returns.
from fastmcp import FastMCP
from pantry.login import current_tenant, current_user

app = FastMCP("kitchen")

ORDERS: dict = {}


@app.tool()
def fixed_record_first_raises(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["owner"] != current_user().id:
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def fixed_record_first_returns(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["owner"] != current_user().id:
        return "not found"
    return order["lines"]


@app.tool()
def fixed_caller_first_raises(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if current_user().id != order["owner"]:
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def fixed_caller_first_returns(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if current_user().id != order["owner"]:
        return "not found"
    return order["lines"]


@app.tool()
def fixed_caller_in_local_raises(order_id: str) -> str:
    user = current_user()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["owner"] != user.id:
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def fixed_caller_in_local_returns(order_id: str) -> str:
    user = current_user()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["owner"] != user.id:
        return "not found"
    return order["lines"]


@app.tool()
def fixed_caller_in_local_first_raises(order_id: str) -> str:
    user = current_user()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if user.id != order["owner"]:
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def fixed_caller_in_local_first_returns(order_id: str) -> str:
    user = current_user()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if user.id != order["owner"]:
        return "not found"
    return order["lines"]


@app.tool()
def fixed_login_in_local_raises(order_id: str) -> str:
    who = current_user()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["login"] != who.login:
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def fixed_login_in_local_returns(order_id: str) -> str:
    who = current_user()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["login"] != who.login:
        return "not found"
    return order["lines"]


@app.tool()
def fixed_login_in_local_first_raises(order_id: str) -> str:
    who = current_user()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if who.login != order["login"]:
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def fixed_login_in_local_first_returns(order_id: str) -> str:
    who = current_user()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if who.login != order["login"]:
        return "not found"
    return order["lines"]


@app.tool()
def fixed_id_in_local_raises(order_id: str) -> str:
    mine = current_user().id
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["owner"] != mine:
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def fixed_id_in_local_returns(order_id: str) -> str:
    mine = current_user().id
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["owner"] != mine:
        return "not found"
    return order["lines"]


@app.tool()
def fixed_id_in_local_first_raises(order_id: str) -> str:
    mine = current_user().id
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if mine != order["owner"]:
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def fixed_id_in_local_first_returns(order_id: str) -> str:
    mine = current_user().id
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if mine != order["owner"]:
        return "not found"
    return order["lines"]


@app.tool()
def fixed_tenant_variable_raises(order_id: str) -> str:
    kitchen = current_tenant.get()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["kitchen"] != kitchen:
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def fixed_tenant_variable_returns(order_id: str) -> str:
    kitchen = current_tenant.get()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["kitchen"] != kitchen:
        return "not found"
    return order["lines"]


@app.tool()
def fixed_tenant_variable_first_raises(order_id: str) -> str:
    kitchen = current_tenant.get()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if kitchen != order["kitchen"]:
        raise PermissionError("not yours")
    return order["lines"]


@app.tool()
def fixed_tenant_variable_first_returns(order_id: str) -> str:
    kitchen = current_tenant.get()
    # ok: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if kitchen != order["kitchen"]:
        return "not found"
    return order["lines"]


# The compared value comes from an argument, not from the caller.
@app.tool()
def vuln_value_from_argument(order_id: str, city: str) -> str:
    kitchen = kitchen_of(city)
    # ruleid: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["kitchen"] != kitchen:
        raise PermissionError("not here")
    return order["lines"]


# A language says nothing about whose order it is.
@app.tool()
def vuln_other_field_of_caller(order_id: str) -> str:
    who = current_user()
    # ruleid: mcp-in-memory-store-without-caller-check-py
    order = ORDERS[order_id]
    if order["language"] != who.language:
        raise ValueError("wrong language")
    return order["lines"]
