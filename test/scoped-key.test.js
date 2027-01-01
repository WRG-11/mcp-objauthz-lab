// Key scopes, S14 and S15: a key with a narrow scope, and a stored secret that is read back.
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
const NOTE_WRITERS = ["note_create", "note_update", "note_delete", "note_create_in_org", "note_create_limited"];

/** Every scenario fixed except the ones named in `vuln`. */
function lab(...vuln) {
  const modes = Object.fromEntries(
    Array.from({ length: 23 }, (_, i) => [`s${i + 1}`, vuln.includes(`s${i + 1}`) ? "vuln" : "fixed"]),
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
  return { call, store, names: [...handlers.keys()] };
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
    assert.ok(["notes:write", "collections:write", "integrations:write"].every((s) => scopes.includes(s)), token);
  }
});

// No key lacks a read scope, so a dropped read check changes no reply. Read the
// source instead: right after it learns who holds the key, each tool asks for a scope.
test("every tool that takes a key names the scope it needs", () => {
  const source = readFileSync(new URL("../src/tools.js", import.meta.url), "utf8").replaceAll("\r\n", "\n");
  const blocks = source.split(/server\.register(?:Tool|Resource)\(/).slice(1);
  const needs = {
    "notes:read": ["note", "note_list", "note_get", "note_search", "note_batch_get", "note_export", "note_admin_get",
      "note_get_by_query", "note_share_prepare", "note_share_redeem", "note_get_scoped", "note_batch_resolve",
      "note_get_by_token_scope", "note_list_session", "support_note_lookup", "archive_list", "note_list_pooled", "note_markdown", "notes_api_get"],
    "notes:write": NOTE_WRITERS,
    "collections:read": ["collection_get"],
    "collections:write": ["collection_update", "collection_add_note", "collection_remove_note"],
    "integrations:read": ["integration_get"],
    "integrations:write": ["integration_set_key"],
    // Who am I; S16's report, which takes no key; a sign-in that hands out no more than
    // reading; S17's list, which takes a signed token instead of a key.
    none: ["whoami", "workspace_report", "identity_sign_in", "note_list_signed"],
  };
  const found = Object.fromEntries(Object.keys(needs).map((scope) => [scope, []]));
  for (const block of blocks) {
    const name = block.match(/"(\w+)"/)[1];
    const asked = [...block.matchAll(/requireScope\((?:session|sessionOwner), "([\w:]+)"\)/g)].map((m) => m[1]);
    assert.ok(asked.length <= 1, name);
    found[asked[0] ?? "none"].push(name);
    if (asked.length === 1 && name !== "note_list_session") {
      assert.match(block, /= resolveSession\(store, token\);\n *(?:if \(modes\.s14 === "fixed"\) )?requireScope\(/, name);
    }
  }
  for (const [scope, names] of Object.entries(needs)) assert.deepEqual(found[scope].sort(), [...names].sort(), scope);
});

// ── the scopes on notes ─────────────────────────────────────────────────────
// Not a scenario: with every toggle fixed, a key without a write scope writes nothing.

/** Arguments that make every tool do its work for Alice. */
const GRANT = Buffer.from(JSON.stringify({ noteId: "n_acme_1" })).toString("base64url");
const ARGS = {
  note_get: { id: "n_acme_1" }, note_create: { title: "t" }, note_update: { id: "n_acme_1", body: "changed" },
  note_delete: { id: "n_acme_1" }, note_search: { q: "" }, note_batch_get: { ids: ["n_acme_1"] },
  note_admin_get: { id: "n_acme_1" }, note_create_in_org: { title: "t" }, note_get_by_query: { id: "n_acme_1" },
  note_share_prepare: { id: "n_acme_1" }, note_share_redeem: { grant: GRANT }, note_create_limited: { title: "t" },
  note_batch_resolve: { ids: ["n_acme_1"] }, collection_get: { id: ACME }, collection_update: { id: ACME, title: "changed" },
  collection_add_note: { id: ACME, note_id: "n_acme_2" }, collection_remove_note: { id: ACME, note_id: "n_acme_1" },
  integration_get: { id: "i_acme_1" }, integration_set_key: { id: "i_acme_1", api_key: "changed" },
  identity_sign_in: { service: "notes" }, support_note_lookup: { id: "n_acme_1" }, note_markdown: { id: "n_acme_1" },
  notes_api_get: { path: "/orgs/org_acme/notes" },
};
const contents = (store) => JSON.stringify([store.listAllNotes(), ["c_acme_1", "c_globex_1"].map(store.getCollection),
  ["i_acme_1", "i_globex_1"].map(store.getIntegration)]);

test("a read-only key changes nothing through any tool, a write key through nine", async () => {
  const names = lab().names;
  assert.ok(names.length > 20);
  for (const [token, expected] of [
    [NARROW, []],
    [WRITE, [...NOTE_WRITERS, "collection_update", "collection_add_note", "collection_remove_note", "integration_set_key"]],
  ]) {
    const wrote = [];
    for (const name of names) {
      const { call, store } = lab();
      const before = contents(store);
      const res = await call(name, { token, ...ARGS[name] });
      if (contents(store) !== before) wrote.push(name);
      if (token === NARROW && NOTE_WRITERS.includes(name)) assert.match(res.text, /does not carry the scope 'notes:write'/, name);
    }
    assert.deepEqual(wrote.sort(), expected.sort());
  }
});

test("the read-only key is refused the note writers in every vulnerable build too", async () => {
  const all = Array.from({ length: 23 }, (_, i) => `s${i + 1}`);
  for (const name of NOTE_WRITERS) {
    const { call, store } = lab(...all);
    const before = contents(store);
    assert.ok((await call(name, { token: NARROW, ...ARGS[name] })).denied, name);
    assert.equal(contents(store), before, name);
  }
});

test("a key without a scope is told so before it learns whether the note exists", async () => {
  const { call } = lab();
  for (const name of ["note_update", "note_delete"]) {
    const [there, missing] = [await call(name, { token: NARROW, id: "n_acme_1", body: "x" }), await call(name, { token: NARROW, id: "n_none", body: "x" })];
    assert.ok(there.denied, name);
    assert.equal(there.text, missing.text, name);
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
