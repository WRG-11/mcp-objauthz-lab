# Test fixture for rule: mcp-in-memory-store-without-caller-check-py
#
# The same server over HTTP: more than one client reaches the same dict.
from fastmcp import FastMCP

app = FastMCP("kitchen")

ORDERS: dict = {}


@app.tool()
def vuln_shared_dict(order_id: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]


if __name__ == "__main__":
    app.run(transport="streamable-http")
