# Test fixture for rule: mcp-http-endpoint-without-authentication-py
#
# S16 in FastMCP: the server is served over HTTP on every interface, and the
# constructor was given nothing that authenticates a caller.


def vuln_all_interfaces():
    mcp = FastMCP("notes")
    # ruleid: mcp-http-endpoint-without-authentication-py
    mcp.run(transport="http", host="0.0.0.0", port=8080)


def vuln_streamable_http_configurable_host(args):
    mcp = FastMCP("notes", version="1.0")
    register(mcp)
    # ruleid: mcp-http-endpoint-without-authentication-py
    mcp.run(transport="streamable-http", host=args.host, port=args.port)


def vuln_host_in_constructor():
    mcp = FastMCP("notes", host="0.0.0.0")
    # ruleid: mcp-http-endpoint-without-authentication-py
    mcp.run(transport="sse")


def ok_auth_provider():
    mcp = FastMCP("notes", auth=JWTVerifier(jwks_uri=JWKS, audience=SELF))
    # ok: mcp-http-endpoint-without-authentication-py
    mcp.run(transport="http", host="0.0.0.0", port=8080)


def ok_token_verifier():
    mcp = FastMCP("notes", token_verifier=verifier, host="0.0.0.0")
    # ok: mcp-http-endpoint-without-authentication-py
    mcp.run(transport="streamable-http")


def ok_auth_middleware():
    mcp = FastMCP("notes")
    mcp.add_middleware(BearerAuthMiddleware(KEY))
    # ok: mcp-http-endpoint-without-authentication-py
    mcp.run(transport="http", host="0.0.0.0")


def ok_loopback():
    mcp = FastMCP("notes")
    # ok: mcp-http-endpoint-without-authentication-py
    mcp.run(transport="http", host="127.0.0.1", port=8080)


def ok_default_host_is_loopback():
    mcp = FastMCP("notes")
    # ok: mcp-http-endpoint-without-authentication-py
    mcp.run(transport="http")


def ok_stdio():
    mcp = FastMCP("notes")
    # ok: mcp-http-endpoint-without-authentication-py
    mcp.run(transport="stdio")
