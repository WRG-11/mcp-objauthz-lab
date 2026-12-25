// S14 and S15: a key with a narrow scope, and a stored secret that is read back.
//
// The PoC runs the two four-row tables end to end. These tests call the same
// handlers without a transport, so they can also cover what the tables leave
// out: collection_remove_note, a note from another tenant, and what the store
// holds after a refused call.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createStore } from "../src/store.js";
import { registerTools } from "../src/tools.js";
import { resolveSession, requireScope, AuthzError } from "../src/auth.js";

const WRITE = "alice-token"; // Alice, org Acme, may write
const NARROW = "alice-readonly-token"; // the same Alice, read scopes only
const BOB = "bob-token"; // org Globex

const ACME = "c_acme_1";
const GLOBEX = "c_globex_1";
const SEED_KEY = "lab-not-a-real-key-acme";

/** Every scenario fixed except the ones named in `vuln`. */
function lab(...vuln) {
  const modes = Object.fromEntries(
    Array.from({ length: 18 }, (_, i) => [`s${i + 1}`, vuln.includes(`s${i + 1}`) ? "vuln" : "fixed"]),
  );
  const handlers = new Map();
  const store = createStore();
  registerTools(
    { registerTool: (name, _config, handler) => handlers.set(name, handler), registerResource() {} },
    store,
    modes,
  );
  const call = async (name, args) => {
    const res = await handlers.get(name)(args, {});
    return { denied: Boolean(res.isError), text: res.content[0].text };
  };
  return { call, store };
}

// ── requireScope() and the sessions ────────────────────────────────────────

test("requireScope: passes a held scope, refuses a missing one", () => {
  const store = createStore();
  assert.doesNotThrow(() => requireScope(resolveSession(store, WRITE), "collections:write"));
  assert.throws(() => requireScope(resolveSession(store, NARROW), "collections:write"), AuthzError);
  assert.throws(() => requireScope(undefined, "collections:write"), AuthzError);
});

test("the narrow key is the same user in the same org, with fewer scopes", () => {
  const store = createStore();
  const { scopes: wide, ...full } = resolveSession(store, WRITE);
  const { scopes: narrow, ...limited } = resolveSession(store, NARROW);
  assert.deepEqual(limited, full);
  assert.ok(narrow.every((s) => wide.includes(s)));
  assert.ok(!narrow.some((s) => s.endsWith(":write")));
});

test("the four original tokens keep every scope", () => {
  const store = createStore();
  for (const token of ["alice-token", "bob-token", "carol-token", "dana-token"]) {
    const { scopes } = resolveSession(store, token);
    assert.ok(scopes.includes("collections:write") && scopes.includes("integrations:write"), token);
  }
});

// No key lacks a read scope, so a dropped read check changes no reply. Read the
// source instead: each one has to name the scope it needs.
test("every collection and integration tool names the scope it needs", () => {
  const source = readFileSync(new URL("../src/tools.js", import.meta.url), "utf8");
  const blocks = new Map(
    source.split("server.registerTool(").slice(1).map((block) => [block.match(/"(\w+)"/)[1], block]),
  );
  const needs = {
    collection_get: "collections:read",
    collection_update: "collections:write",
    collection_add_note: "collections:write",
    collection_remove_note: "collections:write",
    integration_get: "integrations:read",
    integration_set_key: "integrations:write",
  };
  const scoped = [...blocks.keys()].filter((name) => /^(collection|integration)_/.test(name));
  assert.deepEqual(scoped.sort(), Object.keys(needs).sort());
  for (const [name, scope] of Object.entries(needs)) {
    assert.ok(blocks.get(name).includes(`requireScope(session, "${scope}")`), name);
  }
});

// ── S14 ────────────────────────────────────────────────────────────────────

test("S14: collection_update always checks the scope", async () => {
  for (const mode of ["vuln", "fixed"]) {
    const { call, store } = mode === "vuln" ? lab("s14") : lab();
    assert.ok((await call("collection_update", { token: NARROW, id: ACME, title: "changed" })).denied);
    assert.notEqual(store.getCollection(ACME).title, "changed");
    assert.ok(!(await call("collection_update", { token: WRITE, id: ACME, title: "changed" })).denied);
    assert.equal(store.getCollection(ACME).title, "changed");
  }
});

test("S14: the narrow key links and unlinks only in the vulnerable build", async () => {
  for (const mode of ["vuln", "fixed"]) {
    const { call, store } = mode === "vuln" ? lab("s14") : lab();
    const before = [...store.getCollection(ACME).noteIds];
    const add = await call("collection_add_note", { token: NARROW, id: ACME, note_id: "n_acme_2" });
    assert.equal(add.denied, mode === "fixed");
    assert.equal(store.getCollection(ACME).noteIds.includes("n_acme_2"), mode === "vuln");
    const remove = await call("collection_remove_note", { token: NARROW, id: ACME, note_id: before[0] });
    assert.equal(remove.denied, mode === "fixed");
    assert.equal(store.getCollection(ACME).noteIds.includes(before[0]), mode === "fixed");
  }
});

test("S14: the write key links and unlinks", async () => {
  for (const mode of ["vuln", "fixed"]) {
    const { call, store } = mode === "vuln" ? lab("s14") : lab();
    assert.ok(!(await call("collection_add_note", { token: WRITE, id: ACME, note_id: "n_acme_2" })).denied);
    assert.ok(store.getCollection(ACME).noteIds.includes("n_acme_2"));
    assert.ok(!(await call("collection_remove_note", { token: WRITE, id: ACME, note_id: "n_acme_2" })).denied);
    assert.ok(!store.getCollection(ACME).noteIds.includes("n_acme_2"));
  }
});

test("S14: the tenant check holds on every collection tool", async () => {
  for (const mode of ["vuln", "fixed"]) {
    const { call, store } = mode === "vuln" ? lab("s14") : lab();
    const before = structuredClone(store.getCollection(GLOBEX));
    for (const [name, args] of [
      ["collection_get", {}],
      ["collection_update", { title: "changed" }],
      ["collection_add_note", { note_id: "n_acme_1" }],
      ["collection_remove_note", { note_id: before.noteIds[0] }],
    ]) {
      assert.ok((await call(name, { token: WRITE, id: GLOBEX, ...args })).denied, name);
    }
    assert.deepEqual(store.getCollection(GLOBEX), before);
  }
});

test("S14: a note from another tenant cannot be linked", async () => {
  for (const mode of ["vuln", "fixed"]) {
    const { call, store } = mode === "vuln" ? lab("s14") : lab();
    assert.ok((await call("collection_add_note", { token: WRITE, id: ACME, note_id: "n_globex_1" })).denied);
    assert.ok(!store.getCollection(ACME).noteIds.includes("n_globex_1"));
  }
});

test("collection_get works with the narrow key", async () => {
  const { call } = lab();
  assert.ok((await call("collection_get", { token: NARROW, id: ACME })).text.includes(ACME));
});

// ── S15 ────────────────────────────────────────────────────────────────────

test("S15 vuln: a read-only key gets the stored key back in clear text", async () => {
  const { call } = lab("s15");
  const res = await call("integration_get", { token: NARROW, id: "i_acme_1" });
  assert.equal(JSON.parse(res.text).apiKey, SEED_KEY);
});

test("S15 fixed: no key reads the stored key back, whatever its scopes", async () => {
  const { call } = lab();
  for (const token of [NARROW, WRITE]) {
    const res = await call("integration_get", { token, id: "i_acme_1" });
    assert.deepEqual(JSON.parse(res.text), { id: "i_acme_1", provider: "example-llm", apiKeySet: true });
  }
});

test("S15: only a write key replaces the stored key, and the reply omits it", async () => {
  for (const mode of ["vuln", "fixed"]) {
    const { call, store } = mode === "vuln" ? lab("s15") : lab();
    const args = { id: "i_acme_1", api_key: "lab-not-a-real-key-rotated" };
    assert.ok((await call("integration_set_key", { token: NARROW, ...args })).denied);
    assert.equal(store.getIntegration("i_acme_1").apiKey, SEED_KEY);
    const set = await call("integration_set_key", { token: WRITE, ...args });
    assert.ok(!set.denied && !set.text.includes(args.api_key));
    assert.equal(store.getIntegration("i_acme_1").apiKey, args.api_key);
  }
});

test("S15: another tenant's integration is out of reach", async () => {
  for (const mode of ["vuln", "fixed"]) {
    const { call, store } = mode === "vuln" ? lab("s15") : lab();
    assert.ok((await call("integration_get", { token: BOB, id: "i_acme_1" })).denied);
    assert.ok((await call("integration_set_key", { token: BOB, id: "i_acme_1", api_key: "x" })).denied);
    assert.equal(store.getIntegration("i_acme_1").apiKey, SEED_KEY);
  }
});
