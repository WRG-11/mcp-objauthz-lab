// S17: a token that is genuine, unexpired, signed by the right issuer, and was
// issued for another service.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createStore } from "../src/store.js";
import { registerTools } from "../src/tools.js";
import { issueToken, verifyToken, SERVICES } from "../src/identity.js";

const allFixed = Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`s${i + 1}`, "fixed"]));

function lab(s17) {
  const handlers = new Map();
  const store = createStore();
  registerTools(
    { registerTool: (name, _config, handler) => handlers.set(name, handler), registerResource() {} },
    store,
    { ...allFixed, s17 },
  );
  return async (name, args) => {
    const res = await handlers.get(name)(args, {});
    return { denied: Boolean(res.isError), body: JSON.parse(res.content[0].text) };
  };
}

const signIn = async (call, token, service) =>
  (await call("identity_sign_in", { token, service })).body.access_token;

test("S17 vuln: a token issued for the calendar opens the notes", async () => {
  const call = lab("vuln");
  const res = await call("note_list_signed", { access_token: await signIn(call, "alice-token", "calendar") });
  assert.equal(res.denied, false);
  assert.deepEqual([...new Set(res.body.map((n) => n.orgId))], ["org_acme"]);
});

test("S17 fixed: the calendar's token is refused, the notes token works", async () => {
  const call = lab("fixed");
  const replay = await call("note_list_signed", { access_token: await signIn(call, "alice-token", "calendar") });
  assert.equal(replay.denied, true);
  assert.match(replay.body.error, /AuthnError/);
  const own = await call("note_list_signed", { access_token: await signIn(call, "bob-token", "notes") });
  assert.deepEqual([...new Set(own.body.map((n) => n.orgId))], ["org_globex"]);
});

test("both builds refuse a token that is not genuine", async () => {
  for (const mode of ["vuln", "fixed"]) {
    const call = lab(mode);
    const good = await signIn(call, "alice-token", "notes");
    const [head, , signature] = good.split(".");
    const forged = Buffer.from(JSON.stringify({ sub: "u_dana", aud: SERVICES.notes })).toString("base64url");
    for (const access_token of ["", "alice-token", `${head}.${forged}.${signature}`]) {
      assert.equal((await call("note_list_signed", { access_token })).denied, true, `${mode}: ${access_token.slice(0, 12)}`);
    }
  }
});

test("both builds refuse a foreign issuer and an expired token", async () => {
  const options = { audience: SERVICES.notes };
  await assert.doesNotReject(async () => verifyToken(await issueToken("u_alice", SERVICES.notes), options));
  await assert.rejects(async () => verifyToken(await issueToken("u_alice", SERVICES.notes, { issuer: "https://other.example" }), options));
  await assert.rejects(async () => verifyToken(await issueToken("u_alice", SERVICES.notes, { expires: "-1 minute" }), options));
  await assert.rejects(async () => verifyToken(await issueToken("u_alice", SERVICES.notes, { issuer: "https://other.example" })));
  await assert.rejects(async () => verifyToken(await issueToken("u_alice", SERVICES.notes, { expires: "-1 minute" })));
});

test("the identity provider asks for a known caller", async () => {
  assert.equal((await lab("fixed")("identity_sign_in", { token: "nobody", service: "notes" })).denied, true);
});
