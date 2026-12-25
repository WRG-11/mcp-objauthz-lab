// The lab's identity provider, played inside the same process (S17).
//
// One provider signs tokens for two services: this notes server and a calendar.
// Every token names the service it was issued for in its `aud` claim. The keys
// are generated at start-up, so a token is worth nothing outside this process.

import { SignJWT, createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify } from "jose";

const ISSUER = "https://id.lab.example";

/** The `aud` value of each service that relies on the provider. */
export const SERVICES = {
  notes: "https://notes.lab.example/mcp",
  calendar: "https://calendar.lab.example",
};

const { publicKey, privateKey } = await generateKeyPair("EdDSA");
const JWKS = createLocalJWKSet({ keys: [await exportJWK(publicKey)] });

/** Sign a token for one user and one service. The last argument is for tests. */
export function issueToken(userId, audience, { issuer = ISSUER, expires = "5 minutes" } = {}) {
  return new SignJWT()
    .setProtectedHeader({ alg: "EdDSA" })
    .setSubject(userId)
    .setIssuer(issuer)
    .setAudience(audience)
    .setExpirationTime(expires)
    .sign(privateKey);
}

/** Check a token as one service. */
export async function verifyToken(token, { audience } = {}) {
  if (!audience) {
    // ← S17 PLANTED BUG: genuine, unexpired, from the right issuer. For whom?
    const { payload } = await jwtVerify(token, JWKS, { issuer: ISSUER });
    return payload;
  }
  const { payload } = await jwtVerify(token, JWKS, { issuer: ISSUER, audience }); // ← THE FIX
  return payload;
}
