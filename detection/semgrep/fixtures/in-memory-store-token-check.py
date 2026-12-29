# Test fixture for rule: mcp-in-memory-store-without-caller-check-py
#
# The server checks a token, so its callers are not all the same person.
from fastmcp import FastMCP

app = FastMCP("kitchen", auth=pantry_tokens)

ORDERS: dict = {}


@app.tool()
def vuln_token_check(order_id: str) -> str:
    # ruleid: mcp-in-memory-store-without-caller-check-py
    return ORDERS[order_id]["lines"]
