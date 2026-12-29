# Test fixture for rule: mcp-in-memory-store-without-caller-check-py
#
# A stdio server that knows no caller has one user, and every record is theirs.
from fastmcp import FastMCP

app = FastMCP("kitchen", instructions="Ask for an order by its id.")

ORDERS: dict = {}


@app.tool()
def ok_one_user(order_id: str) -> str:
    # ok: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]


if __name__ == "__main__":
    app.run(transport="stdio")
