# Test fixture for rule: mcp-token-audience-not-checked-py
#
# PyJWT refuses a token that carries an audience when none was given, so the
# flaw needs the check to be switched off. FastMCP's JWTVerifier has no such
# default: without `audience=` it accepts a token issued for any service.


def vuln_check_switched_off(token):
    key = jwks_client.get_signing_key_from_jwt(token)
    # ruleid: mcp-token-audience-not-checked-py
    return jwt.decode(token, key.key, algorithms=["RS256"], options={"verify_aud": False})


def vuln_verifier_without_audience():
    # ruleid: mcp-token-audience-not-checked-py
    return JWTVerifier(jwks_uri=JWKS_URI, issuer=ISSUER)


def ok_audience(token):
    key = jwks_client.get_signing_key_from_jwt(token)
    # ok: mcp-token-audience-not-checked-py
    return jwt.decode(token, key.key, algorithms=["RS256"], audience=SELF)


def ok_library_default(token):
    key = jwks_client.get_signing_key_from_jwt(token)
    # ok: mcp-token-audience-not-checked-py
    return jwt.decode(token, key.key, algorithms=["RS256"], options={"require": ["exp"]})


def ok_compared_afterwards(token):
    key = jwks_client.get_signing_key_from_jwt(token)
    # ok: mcp-token-audience-not-checked-py
    claims = jwt.decode(token, key.key, algorithms=["RS256"], options={"verify_aud": False})
    if claims.get("aud") != SELF:
        raise PermissionError("not for this server")
    return claims


def ok_compared_by_subscript(token):
    key = jwks_client.get_signing_key_from_jwt(token)
    # ok: mcp-token-audience-not-checked-py
    claims = jwt.decode(token, key.key, algorithms=["RS256"], options={"verify_aud": False})
    if SELF not in claims["aud"]:
        raise PermissionError("not for this server")
    return claims


def ok_own_secret(token):
    # ok: mcp-token-audience-not-checked-py
    return jwt.decode(token, SECRET, algorithms=["HS256"], options={"verify_aud": False})


def ok_verifier_with_audience():
    # ok: mcp-token-audience-not-checked-py
    return JWTVerifier(jwks_uri=JWKS_URI, issuer=ISSUER, audience=SELF)
