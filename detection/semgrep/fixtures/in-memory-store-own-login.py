# Test fixture for rule: mcp-in-memory-store-without-caller-check-py
#
# The way to tell the caller is a function of the same file.
from fastmcp import FastMCP


def get_current_user():
    return sessions.lookup(request_token())


app = FastMCP("kitchen")

ORDERS: dict = {}


@app.tool()
def vuln_own_login(order_id: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]
