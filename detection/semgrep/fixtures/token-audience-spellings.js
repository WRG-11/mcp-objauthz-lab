// Test fixture for rule: mcp-token-audience-not-checked
//
// One case for each form the rule names. The file imports nothing, so `jwtVerify`
// and `jose.jwtVerify` stay two forms.

async function vulnBare(token) {
  const keys = createRemoteJWKSet(KEYS_URL);
  // ruleid: mcp-token-audience-not-checked
  return jwtVerify(token, keys);
}

async function vulnBareOptions(token) {
  const keys = createRemoteJWKSet(KEYS_URL);
  // ruleid: mcp-token-audience-not-checked
  return jwtVerify(token, keys, { issuer: ISSUER });
}

async function vulnNamespace(token) {
  const keys = createRemoteJWKSet(KEYS_URL);
  // ruleid: mcp-token-audience-not-checked
  return jose.jwtVerify(token, keys);
}

async function vulnInlineLocalKeys(token) {
  // ruleid: mcp-token-audience-not-checked
  return jwtVerify(token, createLocalJWKSet(KEYS), { issuer: ISSUER });
}

async function okBareAudience(token) {
  const keys = createRemoteJWKSet(KEYS_URL);
  // ok: mcp-token-audience-not-checked
  return jwtVerify(token, keys, { issuer: ISSUER, audience: SELF });
}

async function okNamespaceAudience(token) {
  const keys = createRemoteJWKSet(KEYS_URL);
  // ok: mcp-token-audience-not-checked
  return jose.jwtVerify(token, keys, { issuer: ISSUER, audience: SELF });
}

async function okReadInTheAnswer(token) {
  const keys = createRemoteJWKSet(KEYS_URL);
  // ok: mcp-token-audience-not-checked
  const { payload: claims } = await jwtVerify(token, keys);
  return claims.aud === SELF ? claims : null;
}

async function okRefusedInAnIf(token) {
  const keys = createRemoteJWKSet(KEYS_URL);
  // ok: mcp-token-audience-not-checked
  const { payload: claims } = await jwtVerify(token, keys);
  if (claims.aud !== SELF) throw new Error("not for this server");
  return claims;
}
