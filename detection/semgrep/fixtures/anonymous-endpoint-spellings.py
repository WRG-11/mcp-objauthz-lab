# Test fixture for rule: mcp-http-endpoint-without-authentication-py
#
# One case for each part of the rule that anonymous-http-endpoint.py does not need.

def ok_stdio_has_no_port():
    mcp = FastMCP("notes", host="0.0.0.0")
    # ok: mcp-http-endpoint-without-authentication-py
    mcp.run(transport="stdio")

def ok_authorization_server():
    mcp = FastMCP("notes", auth_server_provider=provider)
    # ok: mcp-http-endpoint-without-authentication-py
    mcp.run(transport="http", host="0.0.0.0")

def vuln_middleware_that_only_measures():
    mcp = FastMCP("notes")
    mcp.add_middleware(TimingMiddleware())
    # ruleid: mcp-http-endpoint-without-authentication-py
    mcp.run(transport="http", host="0.0.0.0")
