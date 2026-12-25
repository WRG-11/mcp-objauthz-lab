// Test fixture for rule: mcp-token-audience-not-checked
//
// S17: the token is genuine and was issued for another service. Only keys that
// come from an identity provider's key set are read: a token signed with the
// server's own secret has no other service to come from.

import { jwtVerify, createRemoteJWKSet, createLocalJWKSet } from "jose";

const JWKS = createRemoteJWKSet(new URL(`${ISSUER}/jwks`));

async function vulnIssuerOnly(token) {
  // ruleid: mcp-token-audience-not-checked
  const { payload } = await jwtVerify(token, JWKS, { issuer: ISSUER });
  return payload;
}

async function vulnNoOptions(token) {
  // ruleid: mcp-token-audience-not-checked
  return (await jwtVerify(token, JWKS)).payload.sub;
}

async function vulnLocalKeySet(token, keys) {
  const providerKeys = createLocalJWKSet(keys);
  // ruleid: mcp-token-audience-not-checked
  const result = await jose.jwtVerify(token, providerKeys, { algorithms: ["RS256"] });
  return result.payload;
}

async function vulnInlineKeySet(token) {
  // ruleid: mcp-token-audience-not-checked
  const { payload } = await jwtVerify(token, createRemoteJWKSet(new URL(KEYS_URL)), { issuer: ISSUER });
  return payload;
}

async function okAudienceOption(token) {
  // ok: mcp-token-audience-not-checked
  const { payload } = await jwtVerify(token, JWKS, { issuer: ISSUER, audience: SELF });
  return payload;
}

async function okAudienceShorthand(token, audience) {
  // ok: mcp-token-audience-not-checked
  const { payload } = await jwtVerify(token, JWKS, { issuer: ISSUER, audience });
  return payload;
}

async function okComparedAfterwards(token) {
  // ok: mcp-token-audience-not-checked
  const { payload } = await jwtVerify(token, JWKS, { issuer: ISSUER });
  if (payload.aud !== SELF) throw new Error("not for this server");
  return payload;
}

async function okComparedAfterwardsOnTheResult(token) {
  // ok: mcp-token-audience-not-checked
  const verified = await jwtVerify(token, JWKS, { issuer: ISSUER });
  if (![verified.payload.aud].flat().includes(SELF)) return null;
  return verified.payload;
}

async function okOwnSecret(token) {
  const secret = new TextEncoder().encode(process.env.SESSION_SECRET);
  // ok: mcp-token-audience-not-checked
  const { payload } = await jwtVerify(token, secret, { algorithms: ["HS256"] });
  return payload;
}

// The options come from elsewhere, so the file does not show what they hold.
async function okOptionsFromElsewhere(token, options) {
  // ok: mcp-token-audience-not-checked
  const { payload } = await jwtVerify(token, JWKS, options);
  return payload;
}
