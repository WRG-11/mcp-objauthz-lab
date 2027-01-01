// One line per call, and what may stand in it. The server under test is the real
// one behind a hand-made transport, so a call can carry HTTP headers (S10, S11)
// without a port.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { SignJWT } from "jose";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createStore } from "../src/store.js";
import { registerTools } from "../src/tools.js";
import { readModes } from "../src/modes.js";
import { createSink, formatLine, logCalls } from "../src/call-log.js";
import { applyToolPolicy } from "../src/tool-policy.js";
import { resolveSession } from "../src/auth.js";
import { issueToken, SERVICES } from "../src/identity.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const ALL_SCOPES = "collections:read,collections:write,integrations:read,integrations:write,notes:read,notes:write";
const FIXED = Object.fromEntries(Object.keys(readModes({})).map((id) => [id, "fixed"]));

/** The lab's server with a log kept in memory. `write` replaces the file write. */
async function lab({ modes = FIXED, write, prepare, extend, owner = "alice-token" } = {}) {
  const lines = [];
  const warnings = [];
  const append = write ?? ((_target, text) => lines.push(text));
  const server = new McpServer({ name: "t", version: "0" });
  const store = createStore();
  prepare?.(store);
  const sink = createSink("unused", { append, warn: (text) => warnings.push(text) });
  const session = owner && resolveSession(store, owner);
  const logged = logCalls(server, store, sink, session);
  applyToolPolicy(server, modes);
  registerTools(server, logged, modes, session);
  extend?.(server, logged);

  const waiting = new Map();
  const transport = {
    start: async () => {},
    close: async () => {},
    send: async (message) => waiting.get(message.id)?.(message),
  };
  await server.connect(transport);
  let id = 0;
  const request = (method, params, headers = {}) =>
    new Promise((resolve) => {
      waiting.set(++id, resolve);
      transport.onmessage({ jsonrpc: "2.0", id, method, params }, { requestInfo: { headers } });
    });
  await request("initialize", {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "t", version: "0" },
  });
  const run = (c) =>
    c.uri
      ? request("resources/read", { uri: c.uri }, c.headers)
      : request("tools/call", { name: c.name, arguments: c.args }, c.headers);
  return { run, request, lines, warnings, store, records: () => lines.map((l) => JSON.parse(l)) };
}

const A = "alice-token";
const B = "bob-token";
const D = "dana-token";
const call = (name, args, headers) => ({ name, args, headers });
const grant = Buffer.from(JSON.stringify({ noteId: "n_globex_1" })).toString("base64url");

/** A tool with no input that runs `fn` on the logged store and answers with what it returns. */
const tool = (name, fn) => (server, store) =>
  server.registerTool(name, { description: name }, async () => ({
    content: [{ type: "text", text: JSON.stringify(fn(store) ?? {}) }],
  }));

const as = (token) => ({ authorization: `Bearer ${token}` });
const calendarToken = await issueToken("u_alice", SERVICES.calendar);
const notesToken = await issueToken("u_alice", SERVICES.notes);
/** Names whoever the attacker likes and is signed with the attacker's own key. */
const forged = (sub, aud = SERVICES.notes) =>
  new SignJWT().setProtectedHeader({ alg: "HS256" }).setSubject(sub).setAudience(aud).sign(new TextEncoder().encode("attacker-key-".repeat(4)));

// Scenario → the calls that trigger it.
const EXPLOITS = {
  s1: [call("note_delete", { token: B, id: "n_acme_1" })],
  s2: [call("note_search", { token: A, q: "", org_id: "org_globex" })],
  s3: [call("note_batch_get", { token: A, ids: ["n_acme_1", "n_globex_1"] })],
  s4: [call("note_export", { token: A, org_id: "*" })],
  s5: [call("note_admin_get", { token: B, id: "n_acme_1" })],
  s6: [call("note_create_in_org", { token: A, org_id: "org_globex", title: "t" })],
  s7: [call("note_get_by_query", { token: A, id: "n_globex_1" })],
  s8: [{ uri: "note://alice-token/org_globex/n_globex_1" }],
  s9: [call("note_share_redeem", { token: A, grant })],
  s10: [call("note_get_scoped", { token: A }, { "x-org-id": "org_globex" })],
  s11: ["192.0.2.1", "192.0.2.1", "192.0.2.1", "192.0.2.2"].map((ip) =>
    call("note_create_limited", { token: A, title: "t" }, { "x-forwarded-for": ip }),
  ),
  s12: [call("note_batch_resolve", { token: A, ids: ["n_acme_1", "n_globex_1"] })],
  s13: [call("note_get_by_token_scope", { token: A, scope: "org_globex" })],
  s14: [call("collection_add_note", { token: "alice-readonly-token", id: "c_acme_1", note_id: "n_acme_2" })],
  s15: [call("integration_get", { token: A, id: "i_acme_1" })],
  s16: [call("workspace_report", {})],
  s17: [call("note_list_signed", { access_token: calendarToken })],
  s19: [call("support_note_lookup", { token: B, id: "n_acme_1" })],
  s20: [call("archive_list", { token: B })],
  s21: [call("note_list_pooled", { token: A }), call("note_list_pooled", { token: B })],
  s22: [call("note_markdown", { token: B, id: "n_acme_1" })],
  s23: [call("notes_api_get", { token: B, path: "/notes/n_acme_1" })],
};

const ORDINARY = [
  call("whoami", { token: A }),
  call("note_list", { token: A }),
  call("note_get", { token: A, id: "n_acme_1" }),
  call("note_search", { token: A, q: "memo" }),
  call("note_search", { token: A, q: "", org_id: "org_acme" }),
  call("note_batch_get", { token: A, ids: ["n_acme_1", "n_acme_2"] }),
  call("note_export", { token: A }),
  call("note_admin_get", { token: D, id: "n_acme_1" }),
  call("note_create_in_org", { token: A, org_id: "org_acme", title: "own" }),
  call("note_get_by_query", { token: A, id: "n_acme_1" }),
  { uri: "note://alice-token/org_acme/n_acme_1" },
  call("note_get_scoped", { token: A }),
  call("note_create_limited", { token: A, title: "own" }),
  call("note_get_by_token_scope", { token: A }),
  call("note_list_signed", { access_token: notesToken }),
  call("workspace_report", {}, as(A)),
  call("note_list_session", {}, as(A)),
  call("archive_list", { token: A }, { "x-archive-key": "lab-not-a-real-key-archive-acme" }),
  call("note_list_pooled", { token: A }),
  call("note_markdown", { token: A, id: "n_acme_1" }),
  call("notes_api_get", { token: A, path: "/orgs/org_acme/notes" }),
  call("note_delete", { token: A, id: "n_acme_2" }),
];

const foreign = (r) => r.object_org !== undefined && r.object_org !== r.caller_org;

test("the exploit list covers every scenario", () => {
  // S18 is not a call but whose session it arrives in; it has a test of its own below.
  assert.deepEqual([...Object.keys(EXPLOITS), "s18"].sort(), Object.keys(FIXED).sort());
});

test("every exploit leaves one line per call, and names another org where it crosses one", async () => {
  for (const [id, calls] of Object.entries(EXPLOITS)) {
    for (const state of ["vuln", "fixed"]) {
      const t = await lab({ modes: { ...FIXED, [id]: state } });
      for (const c of calls) await t.run(c);
      assert.equal(t.lines.length, calls.length, `${id} ${state}`);
      for (const l of t.lines) assert.match(l, /^\{[^\n]*\}\n$/, `${id} ${state}`);
      // S11 is about the quota, S14 and S15 about the caller's own records. In S17
      // the token names Alice, and the notes are hers.
      const crosses = state === "vuln" && !["s11", "s14", "s15", "s17"].includes(id);
      assert.equal(t.records().some(foreign), crosses, `${id} ${state}`);
    }
  }
});

test("twenty-two ordinary calls write twenty-two lines, and only the admin's names another org", async () => {
  const t = await lab();
  for (const c of ORDINARY) await t.run(c);
  assert.equal(ORDINARY.length, 22);
  assert.equal(t.lines.length, 22);
  assert.deepEqual(t.records().filter(foreign).map((r) => [r.tool, r.caller_role]), [
    ["note_admin_get", "admin"],
  ]);
  assert.ok(t.records().every((r) => r.outcome === "ok"));
});

test("S18: the caller is whoever sent the request, not the session's owner", async () => {
  const t = await lab();
  await t.run(call("note_list_session", {}, as(B)));
  await t.run(call("note_list_session", {}, as(A)));
  await t.run(call("note_list_session", {}));
  assert.deepEqual(t.records().map((r) => [r.caller_id, r.caller_org, r.object_org]), [
    ["u_bob", "org_globex", "org_acme"],
    ["u_alice", "org_acme", "org_acme"],
    ["anonymous", "none", "org_acme"],
  ]);
});

test("the token the tool accepted decides, else the one in the header", async () => {
  const t = await lab();
  await t.run(call("note_list", { token: A }, as(B)));
  await t.run(call("note_list_signed", { access_token: notesToken }, as(B)));
  await t.run(call("note_list", { token: "nope" }, as(B)));
  await t.run(call("note_list", { token: "nope" }));
  assert.deepEqual(t.records().map((r) => r.caller_id), ["u_alice", "u_alice", "u_bob", "anonymous"]);
});

// The SDK drops an argument the tool does not declare, and the call succeeds.
test("a claim in an argument the tool never reads names nobody and hides nothing", async () => {
  const t = await lab({ modes: { ...FIXED, s16: "vuln", s17: "vuln" } });
  const seen = async (...c) => {
    const before = t.lines.length;
    const { result } = await t.run(call(...c));
    assert.equal(result.isError, undefined);
    assert.equal(t.lines.length, before + 1, "one line per call");
    const r = t.records().at(-1);
    return [r.caller_id, r.caller_org, r.caller_role, r.object_org !== r.caller_org, r.token_audience];
  };
  const nobody = ["anonymous", "none", "none", true, undefined];
  const bob = ["u_bob", "org_globex", "user", true, undefined];
  // Bob continues Alice's session and claims to be Alice.
  assert.deepEqual(await seen("note_list_session", { access_token: await forged("u_alice") }, as(B)), bob);
  assert.deepEqual(await seen("note_list_session", { token: A }, as(B)), bob);
  // Nobody signed in, and the claim names the admin, nobody at all, or is no token.
  for (const claim of [await forged("u_dana"), await forged("u_none", "canary-aud"), "x", ""]) {
    assert.deepEqual(await seen("workspace_report", { access_token: claim }), nobody);
  }
  assert.deepEqual(await seen("workspace_report", { token: D }), nobody);
  // The calendar's token, with a second token that the tool never looks at.
  assert.deepEqual(await seen("note_list_signed", { access_token: calendarToken, token: "alice-readonly-token" }),
    ["u_alice", "org_acme", "user", false, SERVICES.calendar]);
  assert.ok(!t.lines.join("").includes("canary-aud"));
});

// The store may leave the role out. A missing caller_role would switch the ES|QL rule off.
test("a user without a role is written as an ordinary user, whichever token was used", async () => {
  const t = await lab();
  delete t.store.getUser("u_alice").role;
  await t.run(call("note_list", { token: A }));
  await t.run(call("note_list_signed", { access_token: notesToken }));
  assert.deepEqual(t.records().map((r) => r.caller_role), ["user", "user"]);
});

test("a caller cannot blame another user on the fixed server", async () => {
  const t = await lab();
  await t.run(call("workspace_report", { access_token: await forged("u_bob"), token: B }, as(A)));
  const [r] = t.records();
  assert.deepEqual([r.outcome, r.caller_id, r.caller_org, r.object_org], ["ok", "u_alice", "org_acme", "org_acme"]);
});

test("whatever the arguments are, every call leaves one line", async () => {
  const t = await lab({ modes: readModes({}) });
  const values = [undefined, null, 0, "", "x", [], [null], {}, { id: "n_acme_1" }, "\u0000", "x".repeat(100_000), await forged("u_none")];
  const names = ["token", "access_token", "id", "org_id", "arguments", "__proto__", "constructor"];
  let sent = 0;
  for (const tool of ["workspace_report", "note_list_session", "note_list_signed", "note_get", "no_such_tool"]) {
    for (const name of names) {
      for (const value of values) {
        await t.run(call(tool, JSON.parse(`{${JSON.stringify(name)}: ${JSON.stringify(value) ?? null}}`)));
        sent += 1;
      }
    }
  }
  assert.equal(t.lines.length, sent);
  assert.ok(t.records().every((r) => r.caller_id === "anonymous" && r.incomplete === undefined));
  // The SDK refuses to match an address of more than a million characters.
  await t.run({ uri: `note://${"x".repeat(1_000_001)}` });
  assert.deepEqual(t.warnings, []);
  const r = t.records()[sent];
  assert.deepEqual([r.tool, r.outcome, r.incomplete], ["unregistered", "refused", "Error"]);
});

// Wired wrong, the server works and the rules go quiet. The line has to give it away.
test("a tool that ran without the logged store says so on its line", async () => {
  for (const other of [(raw) => raw, () => createStore()]) {
    const server = new McpServer({ name: "t", version: "0" });
    const raw = createStore();
    const lines = [];
    logCalls(server, raw, (build) => lines.push(build()));
    registerTools(server, other(raw), readModes({}));
    const handle = (name, args) =>
      server.server._requestHandlers.get("tools/call")({ method: "tools/call", params: { name, arguments: args } }, {});
    await handle("note_search", { token: A, q: "", org_id: "org_globex" });
    await handle("note_delete", { token: B, id: "n_acme_1" });
    // Refused before a tool ran: nothing is known about the store.
    await handle("note_get", {});
    assert.deepEqual(lines.map((l) => [l.outcome, l.incomplete]), [
      ["ok", "StoreNotUsed"], ["ok", "StoreNotUsed"], ["refused", undefined],
    ]);
  }
});

test("every method of the logged store counts as using it", async () => {
  const names = Object.keys(logCalls(new McpServer({ name: "t", version: "0" }), createStore(), () => {}));
  assert.ok(names.length > 15);
  const t = await lab({ extend: (server, store) => {
    for (const name of names) {
      server.registerTool(`use_${name}`, { description: "t" }, async () => {
        try { store[name]("n_acme_1", {}); } catch { /* the arguments do not fit every method */ }
        return { content: [] };
      });
    }
    server.registerTool("use_none", { description: "t" }, async () => ({ content: [] }));
  } });
  for (const name of [...names, "none"]) await t.run(call(`use_${name}`, {}));
  assert.deepEqual(t.records().map((r) => r.incomplete), [...names.map(() => undefined), "StoreNotUsed"]);
});

test("a resource keeps its name however the scheme is spelled", async () => {
  const t = await lab();
  await t.run({ uri: "NOTE://alice-token/org_acme/n_acme_1" });
  await t.run({ uri: "no address" });
  assert.deepEqual(t.records().map((r) => [r.tool, r.outcome, r.caller_id, r.incomplete]), [
    ["note", "ok", "u_alice", undefined], ["unregistered", "refused", "anonymous", undefined],
  ]);
});

test("the store still works outside a call", async () => {
  const server = new McpServer({ name: "t", version: "0" });
  const store = logCalls(server, createStore(), () => assert.fail("no call, no line"));
  assert.equal(resolveSession(store, A).userId, "u_alice");
  assert.equal(store.getQuotaCount("192.0.2.1"), 0);
  assert.equal(store.updateCollection("c_acme_1", { title: "t" }).title, "t");
  assert.equal(store.getIntegration("i_acme_1").id, "i_acme_1");
});

test("a signed token names the caller only after the server accepted it", async () => {
  const t = await lab();
  const [head, , signature] = notesToken.split(".");
  const forged = Buffer.from(JSON.stringify({ sub: "u_dana" })).toString("base64url");
  await t.run(call("note_list_signed", { access_token: `${head}.${forged}.${signature}` }));
  await t.run(call("note_list_signed", { access_token: "no token at all" }));
  assert.deepEqual(t.records().map((r) => [r.outcome, r.caller_id]), [
    ["refused", "anonymous"],
    ["refused", "anonymous"],
  ]);
});

test("a line names the method, the tool, the caller and the org it touched", async () => {
  const t = await lab({ modes: { ...FIXED, s1: "vuln" } });
  await t.run(EXPLOITS.s1[0]);
  const [{ time, ...rest }] = t.records();
  assert.ok(Math.abs(Date.now() - Date.parse(time)) < 60_000);
  assert.deepEqual(rest, {
    mcp_method: "tools/call",
    tool: "note_delete",
    caller_id: "u_bob",
    caller_org: "org_globex",
    caller_role: "user",
    outcome: "ok",
    object_org: "org_acme",
    object_shared: false,
    session_owner: "u_alice",
    transport: "http",
    caller_scopes: ALL_SCOPES,
    needed_scope: "notes:write",
    secret_returned: false,
  });
});

test("the owner of the MCP session is an id, none when nobody was named, and absent over stdio", async () => {
  for (const [owner, expected] of [["bob-token", "u_bob"], [null, "none"], [undefined, "u_alice"]]) {
    const t = await lab({ owner });
    await t.run(call("whoami", { token: A }));
    assert.equal(t.records()[0].session_owner, expected);
  }
  const server = new McpServer({ name: "t", version: "0" });
  const lines = [];
  registerTools(server, logCalls(server, createStore(), (build) => lines.push(build())), FIXED);
  await server.server._requestHandlers.get("tools/call")({ method: "tools/call", params: { name: "whoami", arguments: { token: A } } }, {});
  assert.ok(!("session_owner" in lines[0]));
  assert.equal(lines[0].transport, "local");
  // No HTTP request and no token: nobody is named, and that is not an error.
  await server.server._requestHandlers.get("tools/call")({ method: "tools/call", params: { name: "workspace_report", arguments: {} } }, {});
  assert.deepEqual([lines[1].caller_id, lines[1].transport, lines[1].incomplete], ["anonymous", "local", undefined]);
});

test("the service a signed token was issued for is written once the server accepted it", async () => {
  const t = await lab({ modes: { ...FIXED, s17: "vuln" } });
  await t.run(EXPLOITS.s17[0]);
  await t.run(call("note_list_signed", { access_token: notesToken }));
  await t.run(call("note_list_signed", { access_token: `${notesToken}x` }));
  await t.run(call("note_list", { token: A, access_token: calendarToken }));
  assert.deepEqual(t.records().map((r) => r.token_audience), [SERVICES.calendar, SERVICES.notes, undefined, undefined]);
  // Genuine tokens again. One is good for this server and another; the rest name services nobody here knows.
  const u = await lab({ modes: { ...FIXED, s17: "vuln" } });
  for (const aud of [[SERVICES.calendar, SERVICES.notes], "canary-aud", ["canary-aud", SERVICES.calendar]]) {
    await u.run(call("note_list_signed", { access_token: await issueToken("u_alice", aud) }));
  }
  const [both, unknown, mixed] = u.records().map((r) => r.token_audience);
  assert.equal(both, SERVICES.notes);
  assert.match(unknown, /^sha256:[0-9a-f]{16}$/);
  assert.equal(mixed, `${SERVICES.calendar},${unknown}`);
});

test("the Sigma rule for S17 names this server's own audience", () => {
  const rule = readFileSync(join(ROOT, "detection/sigma/mcp-signed-token-issued-for-another-service.yml"), "utf8");
  assert.equal(/^ {4}token_audience: "(.+)"$/m.exec(rule)[1], SERVICES.notes);
});

test("a resource read is logged under the resource's name", async () => {
  const t = await lab();
  await t.run({ uri: "note://alice-token/org_acme/n_acme_1" });
  const [r] = t.records();
  assert.deepEqual([r.mcp_method, r.tool, r.caller_id, r.object_org], ["resources/read", "note", "u_alice", "org_acme"]);
});

// ── the org comes from what left the server or was written ─────────────────
test("a foreign note that was read and then filtered out is not in the line", async () => {
  const t = await lab();
  await t.run(EXPLOITS.s3[0]);
  await t.run(EXPLOITS.s12[0]);
  assert.deepEqual(t.records().map((r) => r.object_org), ["org_acme", "org_acme"]);
});

test("a mixed batch names every org once, sorted", async () => {
  const t = await lab({ modes: { ...FIXED, s4: "vuln" } });
  await t.run(EXPLOITS.s4[0]);
  assert.equal(t.records()[0].object_org, "org_acme,org_globex,org_initech");
  const u = await lab({ modes: { ...FIXED, s3: "vuln" } });
  await u.run(call("note_batch_get", { token: A, ids: ["n_globex_1", "n_acme_1"] }));
  assert.equal(u.records()[0].object_org, "org_acme,org_globex");
});

test("a refused call names no org, and a caller without a session is written as anonymous", async () => {
  const t = await lab();
  await t.run(call("note_get", { token: A, id: "n_globex_1" }));
  await t.run(call("note_get", { token: "nope", id: "n_globex_1" }));
  const [refused, unknown] = t.records();
  assert.equal(refused.outcome, "refused");
  assert.ok(!("object_org" in refused) && !("object_shared" in refused));
  assert.deepEqual([unknown.caller_id, unknown.caller_org, unknown.caller_role], ["anonymous", "none", "none"]);
});

test("a record returned without its org is looked up by its id", async () => {
  const t = await lab();
  await t.run(call("integration_get", { token: A, id: "i_acme_1" }));
  assert.equal(t.records()[0].object_org, "org_acme");
  for (const id of ["n_globex_1", "c_globex_1", "i_globex_1"]) {
    const u = await lab({ extend: tool("id_only", () => ({ id })) });
    await u.run(call("id_only", {}, as(A)));
    assert.equal(u.records()[0].object_org, "org_globex", id);
  }
});

test("text inside a note cannot name an org", async () => {
  const t = await lab();
  await t.run(call("note_create", { token: A, title: '{"orgId": "org_globex"}', body: '"orgId": "org_globex"' }));
  assert.equal(t.records()[0].object_org, "org_acme");
});

test("a write that the caller never hears about is still in the line", async () => {
  const t = await lab({
    modes: { ...FIXED, s6: "vuln" },
    prepare: (store) => {
      const create = store.createNote;
      store.createNote = (n) => ({ ...create(n), toJSON: () => { throw new Error("lost reply"); } });
    },
  });
  await t.run(EXPLOITS.s6[0]);
  assert.deepEqual([t.records()[0].outcome, t.records()[0].object_org], ["refused", "org_globex"]);
});

/** Every store method that writes a record, on a record of Globex. */
const WRITES = {
  createNote: (s) => s.createNote({ orgId: "org_globex", ownerId: "u_bob", title: "t" }),
  updateNote: (s) => s.updateNote("n_globex_1", { title: "t" }),
  deleteNote: (s) => s.deleteNote("n_globex_1"),
  updateCollection: (s) => s.updateCollection("c_globex_1", { title: "t" }),
  linkNote: (s) => s.linkNote("c_globex_1", "n_globex_2"),
  unlinkNote: (s) => s.unlinkNote("c_globex_1", "n_globex_1"),
  setIntegrationKey: (s) => s.setIntegrationKey("i_globex_1", "k"),
};

test("every store method that writes a record is in the list the next tests use", () => {
  const written = Object.keys(createStore()).filter((k) => !/^(get|list|find|search)/.test(k));
  // incrementQuota counts calls; it writes no record that belongs to an org.
  assert.deepEqual(written.sort(), [...Object.keys(WRITES), "incrementQuota"].sort());
});

test("each write names the org of the record it changed", async () => {
  const t = await lab();
  await t.run(call("note_update", { token: A, id: "n_acme_1", body: "x" }));
  await t.run(call("collection_update", { token: A, id: "c_acme_1", title: "x" }));
  await t.run(call("collection_add_note", { token: A, id: "c_acme_1", note_id: "n_acme_2" }));
  await t.run(call("collection_remove_note", { token: A, id: "c_acme_1", note_id: "n_acme_2" }));
  await t.run(call("integration_set_key", { token: A, id: "i_acme_1", api_key: "k" }));
  assert.deepEqual(t.records().map((r) => r.object_org), Array(5).fill("org_acme"));
});

// The lab's write tools answer with the record, which names the org a second time.
// These answer with nothing, so only the write itself can put the org in the line.
test("a write is in the line even when the answer does not show the record", async () => {
  for (const [name, write] of Object.entries(WRITES)) {
    const t = await lab({ extend: tool("quiet", (s) => { write(s); }) });
    await t.run(call("quiet", {}, as(A)));
    assert.equal(t.records()[0].object_org, "org_globex", name);
  }
});

test("a write that finds no record changes neither the answer nor the line", async () => {
  const t = await lab({ extend: tool("miss", (s) => ({ found: s.updateNote("n_none", { title: "t" }) !== undefined })) });
  const { result } = await t.run(call("miss", {}, as(A)));
  assert.equal(result.content[0].text, '{"found":false}');
  assert.deepEqual([t.records()[0].outcome, "object_org" in t.records()[0]], ["ok", false]);
});

// Always written next to object_org: `not object_shared == true` is null in ES|QL
// when the field is missing, and the rule would then match nothing.
test("a record shared with the caller's org is marked, unless the call wrote it", async () => {
  const share = (store) => { store.getNote("n_globex_1").sharedWith = ["org_acme"]; };
  const t = await lab({ modes: { ...FIXED, s1: "vuln", s3: "vuln", s7: "vuln" }, prepare: share });
  await t.run(call("note_get_by_query", { token: A, id: "n_globex_1" }));
  await t.run(call("note_batch_get", { token: A, ids: ["n_globex_1", "n_initech_1"] }));
  await t.run(call("note_get", { token: A, id: "n_acme_1" }));
  await t.run(call("note_delete", { token: A, id: "n_globex_1" }));
  assert.deepEqual(t.records().map((r) => r.object_shared), [true, false, false, false]);

  // The same shared record, read and then written: the answer shows it both times.
  const read = tool("shared_read", (s) => s.getNote("n_globex_1"));
  const write = tool("shared_write", (s) => s.updateNote("n_globex_1", { title: "t" }));
  const u = await lab({ prepare: share, extend: (...a) => { read(...a); write(...a); } });
  await u.run(call("shared_read", {}, as(A)));
  await u.run(call("shared_write", {}, as(A)));
  assert.deepEqual(u.records().map((r) => [r.object_org, r.object_shared]), [["org_globex", true], ["org_globex", false]]);

  // The caller's own record next to it is nothing to share, and an answer that leaves
  // the list out does not make the record unshared.
  const v = await lab({ modes: { ...FIXED, s3: "vuln" }, prepare: share, extend: tool("id_only", () => ({ id: "n_globex_1" })) });
  await v.run(call("note_batch_get", { token: A, ids: ["n_acme_1", "n_globex_1"] }));
  await v.run(call("id_only", {}, as(A)));
  assert.deepEqual(v.records().map((r) => [r.object_org, r.object_shared]), [["org_acme,org_globex", true], ["org_globex", true]]);
});

test("two calls at once keep their own lines", async () => {
  const t = await lab({ modes: { ...FIXED, s6: "vuln" } });
  await Promise.all([
    t.run(EXPLOITS.s6[0]),
    t.run(call("note_create", { token: B, title: "t" })),
    t.run(call("note_create", { token: A, title: "t" })),
  ]);
  assert.deepEqual(
    t.records().map((r) => [r.caller_id, r.object_org]).sort(),
    [["u_alice", "org_acme"], ["u_alice", "org_globex"], ["u_bob", "org_globex"]],
  );
});

// ── S14 and S15: the caller's own record, so the org says nothing ──────────
const READ_ONLY = "alice-readonly-token";
const READ_SCOPES = "collections:read,integrations:read,notes:read";

test("S14: a write says which scope it needed, next to the scopes of the key", async () => {
  const t = await lab({ modes: { ...FIXED, s14: "vuln" } });
  await t.run(EXPLOITS.s14[0]);
  await t.run(call("collection_remove_note", { token: READ_ONLY, id: "c_acme_1", note_id: "n_acme_2" }));
  await t.run(call("collection_add_note", { token: A, id: "c_acme_1", note_id: "n_acme_2" }));
  await t.run(call("collection_update", { token: A, id: "c_acme_1", title: "t" }));
  await t.run(call("integration_set_key", { token: A, id: "i_acme_1", api_key: "k" }));
  await t.run(call("collection_get", { token: READ_ONLY, id: "c_acme_1" }));
  assert.deepEqual(t.records().map((r) => [r.needed_scope, r.caller_scopes]), [
    ["collections:write", READ_SCOPES],
    ["collections:write", READ_SCOPES],
    ["collections:write", ALL_SCOPES],
    ["collections:write", ALL_SCOPES],
    ["integrations:write", ALL_SCOPES],
    [undefined, READ_SCOPES],
  ]);
  // Fixed: nothing was written, so no scope was needed.
  const u = await lab();
  await u.run(EXPLOITS.s14[0]);
  assert.deepEqual([u.records()[0].outcome, "needed_scope" in u.records()[0]], ["refused", false]);
});

test("every write to a note needs notes:write, also from a tool that forgot to ask", async () => {
  const writes = [(s) => s.createNote({ orgId: "org_acme", ownerId: "u_alice", title: "t", body: "" }),
    (s) => s.updateNote("n_acme_1", { body: "x" }), (s) => s.deleteNote("n_acme_1")];
  for (const write of writes) {
    const t = await lab({ extend: tool("forgot", (s) => { write(s); }) });
    await t.run(call("forgot", {}, as(READ_ONLY)));
    assert.deepEqual([t.records()[0].needed_scope, t.records()[0].caller_scopes], ["notes:write", READ_SCOPES], String(write));
  }
});

test("a call that writes two kinds of record names both scopes, sorted", async () => {
  const both = tool("both", (s) => { s.setIntegrationKey("i_acme_1", "k"); s.updateCollection("c_acme_1", { title: "t" }); });
  const t = await lab({ extend: both });
  await t.run(call("both", {}, as(READ_ONLY)));
  assert.equal(t.records()[0].needed_scope, "collections:write,integrations:write");
});

test("a caller nobody named has no scopes, and one accepted without a list says unknown", async () => {
  const t = await lab({ modes: { ...FIXED, s16: "vuln" } });
  await t.run(EXPLOITS.s16[0]);
  await t.run(call("note_list_signed", { access_token: notesToken }));
  assert.deepEqual(t.records().map((r) => r.caller_scopes), ["none", "unknown"]);
  const u = await lab({ extend: tool("no_scopes", (s) => { s.accepted({ userId: "u_alice", orgId: "org_acme", scopes: [] }); }) });
  await u.run(call("no_scopes", {}));
  assert.equal(u.records()[0].caller_scopes, "none");
});

test("S15: the line says whether a stored secret left, never which one", async () => {
  const secret = "canary-stored-key";
  const prepare = (store) => store.setIntegrationKey("i_acme_1", secret);
  const read = call("integration_get", { token: A, id: "i_acme_1" });
  for (const [state, expected] of [["vuln", true], ["fixed", false]]) {
    const t = await lab({ modes: { ...FIXED, s15: state }, prepare });
    const answer = await t.run(read);
    assert.equal(JSON.stringify(answer).includes(secret), expected);
    assert.equal(t.records()[0].secret_returned, expected);
    assert.ok(!t.lines.join("").includes(secret) && !t.lines.join("").includes("apiKey"));
  }
  // However the answer is built: the whole row, another name, a list, a key of an
  // object, plain text. The name could be the secret itself, so it is not written.
  const shapes = {
    row: (k, row) => JSON.stringify(row),
    renamed: (k) => JSON.stringify({ a: { b: k } }),
    list: (k) => JSON.stringify([1, null, [k]]),
    as_name: (k) => JSON.stringify({ [k]: true }),
    text: (k) => k,
  };
  for (const [name, shape] of Object.entries(shapes)) {
    const t = await lab({ prepare, extend: (server, store) =>
      server.registerTool(name, { description: name }, async () => {
        const row = store.getIntegration("i_acme_1");
        return { content: [{ type: "text", text: "{}" }, { type: "text", text: shape(row.apiKey, row) }] };
      }) });
    await t.run(call(name, {}, as(A)));
    assert.equal(t.records()[0].secret_returned, true, name);
    assert.ok(!t.lines.join("").includes(secret), name);
  }
});

test("a secret counts when the call read it or set it, and only while the call runs", async () => {
  const t = await lab({ prepare: (store) => store.setIntegrationKey("i_acme_1", "Acme launch checklist") });
  // A note that happens to have the same text, before and after the key was read.
  await t.run(call("note_get", { token: A, id: "n_acme_2" }));
  await t.run(call("integration_get", { token: A, id: "i_acme_1" }));
  await t.run(call("note_get", { token: A, id: "n_acme_2" }));
  await t.run(call("integration_set_key", { token: A, id: "i_acme_1", api_key: "k" }));
  assert.deepEqual(t.records().map((r) => r.secret_returned), [false, false, false, false]);
  const echo = tool("echo", (s) => { s.setIntegrationKey("i_acme_1", "new"); return { stored: "new" }; });
  const u = await lab({ extend: echo });
  await u.run(call("echo", {}, as(A)));
  assert.equal(u.records()[0].secret_returned, true);
  // No key there, or an empty one, is no secret.
  const none = tool("none", (s) => { s.getIntegration("i_none"); s.setIntegrationKey("i_acme_1", ""); return { text: "" }; });
  const v = await lab({ extend: none });
  await v.run(call("none", {}, as(A)));
  assert.deepEqual([v.records()[0].secret_returned, v.records()[0].incomplete], [false, undefined]);
});

test("a secret in a resource or next to a null is seen, and an answer without content is not an error", async () => {
  const t = await lab({ extend: (server, store) => {
    server.registerResource("key", new ResourceTemplate("lab://{name}", { list: undefined }), {}, async (uri) => ({
      contents: [{ uri: uri.href, text: JSON.stringify([null, store.getIntegration("i_acme_1").apiKey]) }],
    }));
    server.registerTool("empty", { description: "t" }, async () => { store.getOrg("x"); return { structuredContent: {} }; });
  } });
  await t.run({ uri: "lab://key" });
  await t.run(call("empty", {}));
  assert.deepEqual(t.records().map((r) => [r.secret_returned, r.incomplete]), [[true, undefined], [false, undefined]]);
  assert.deepEqual(t.warnings, []);
});

test("a refused call does not say whether a secret left", async () => {
  const t = await lab();
  await t.run(call("integration_get", { token: B, id: "i_acme_1" }));
  assert.deepEqual([t.records()[0].outcome, "secret_returned" in t.records()[0]], ["refused", false]);
});

// ── what may not stand in a line ───────────────────────────────────────────
test("no token, argument, note text or environment value reaches the log", async () => {
  process.env.CALL_LOG_CANARY = "canary-env";
  const t = await lab({ modes: readModes({}) });
  const secrets = [A, B, D, "alice-readonly-token", "canary", "CONFIDENTIAL", "memo", "lab-not-a-real-key", grant, notesToken, calendarToken];
  for (const c of [...Object.values(EXPLOITS).flat(), ...ORDINARY]) await t.run(c);
  await t.run(call("note_create", { token: A, title: "canary-title", body: "canary-body" }));
  await t.run(call("note_create_in_org", { token: A, org_id: A, title: "t" }));
  await t.run(call("note_create_limited", { token: A, title: "t" }, { "x-forwarded-for": A }));
  await t.run(call(A, { token: A }));
  await t.run({ uri: "nowhere://alice-token/x" });
  const log = t.lines.join("");
  assert.ok(t.lines.length > 30);
  for (const s of secrets) assert.ok(!log.includes(s), s);
  delete process.env.CALL_LOG_CANARY;
});

test("an unknown tool and rejected arguments still write one line each", async () => {
  const t = await lab();
  await t.run(call("no_such_tool", { token: A }));
  await t.run(call("note_get", { token: A }));
  await t.run({ uri: "nowhere://x/y" });
  await t.run({ uri: "not a uri" });
  assert.deepEqual(
    t.records().map((r) => [r.tool, r.caller_id, r.outcome]),
    [
      ["unregistered", "anonymous", "refused"],
      ["note_get", "anonymous", "refused"],
      ["unregistered", "anonymous", "refused"],
      ["unregistered", "anonymous", "refused"],
    ],
  );
});

test("a call without arguments is logged, and listing tools or resources is not", async () => {
  const t = await lab();
  await t.request("tools/list", {});
  await t.request("resources/list", {});
  assert.deepEqual([t.lines, t.warnings], [[], []]);
  await t.run(call("workspace_report", undefined, as(A)));
  assert.deepEqual(t.records().map((r) => [r.tool, r.caller_id]), [["workspace_report", "u_alice"]]);
});

test("a quota key is written only when it is an address or an id the server gave out", async () => {
  const t = await lab({ modes: { ...FIXED, s11: "vuln" } });
  const keys = ["192.0.2.1", "2001:db8::1", "anything, 10.0.0.1", "u_bob"];
  for (const k of keys) await t.run(call("note_create_limited", { token: A, title: "t" }, { "x-forwarded-for": k }));
  await t.run(call("note_create_limited", { token: A, title: "t" }));
  const seen = t.records().map((r) => r.quota_key);
  assert.deepEqual([seen[0], seen[1], seen[3], seen[4]], ["192.0.2.1", "2001:db8::1", "u_bob", "org_acme"]);
  assert.match(seen[2], /^sha256:[0-9a-f]{16}$/);
});

test("a line break in a value cannot start a second line", async () => {
  const forged = 'x"}\n{"tool":"forged"}\r\u2028\u2029\u0085\u001b[2K';
  const line = formatLine({ tool: forged, caller_id: forged });
  assert.match(line, /^[\x20-\x7e]*\n$/);
  assert.deepEqual(JSON.parse(line), { tool: forged, caller_id: forged });

  const t = await lab({ modes: { ...FIXED, s6: "vuln", s11: "vuln" } });
  await t.run(call("note_create_in_org", { token: A, org_id: forged, title: forged }));
  await t.run(call("note_create_limited", { token: A, title: "t" }, { "x-forwarded-for": forged }));
  await t.run(call(forged, { token: forged }));
  assert.equal(t.lines.join("").split("\n").length - 1, 3);
  assert.ok(!t.lines.join("").includes("forged"));
});

// ── a log that cannot be written ───────────────────────────────────────────
test("a failed write leaves the call alone and the loss is stated twice", async () => {
  const kept = [];
  let broken = false;
  const t = await lab({
    write: (_target, text) => {
      if (broken) throw Object.assign(new Error("no space at /secret/path"), { code: "ENOSPC" });
      kept.push(text);
    },
  });
  const c = call("note_get", { token: A, id: "n_acme_1" });
  const before = await t.run(c);
  broken = true;
  const during = await t.run(c);
  await t.run(c);
  broken = false;
  await t.run(c);
  await t.run(c);
  assert.deepEqual(during.result, before.result);
  assert.deepEqual(t.warnings, [
    "[mcp-objauthz-lab] call log: 1 line(s) lost (ENOSPC)",
    "[mcp-objauthz-lab] call log: 2 line(s) lost (ENOSPC)",
  ]);
  // The first line after a loss starts on a fresh line: the failed write may have left half of one.
  assert.equal(kept[1][0], "\n");
  assert.deepEqual(kept.map((l) => JSON.parse(l).lost_before), [undefined, 2, undefined]);
});

test("a warning that cannot be printed does not reach the caller either", () => {
  const fail = () => { throw new Error("closed"); };
  createSink("unused", { append: fail, warn: fail })(() => ({}));
});

test("a record that cannot be built counts as a lost line", () => {
  const warnings = [];
  createSink("unused", { append: () => {}, warn: (w) => warnings.push(w) })(() => { throw new TypeError("x"); });
  assert.deepEqual(warnings, ["[mcp-objauthz-lab] call log: 1 line(s) lost (TypeError)"]);
});

test("a part that cannot be read leaves a line that says so", async () => {
  const t = await lab({ extend: (server, store) => {
    server.registerTool("half_text", { description: "t" }, async () => {
      store.updateNote("n_globex_1", { title: "t" });
      return { content: [{ type: "text", text: "plain" }, { type: "text", text: '{"id":"n_initech_1"}' }] };
    });
  } });
  await t.run(call("half_text", {}, as(A)));
  t.store.getUser = () => { throw new TypeError("x"); };
  await t.run(call("half_text", {}, as(A)));
  assert.deepEqual(t.warnings, []);
  assert.deepEqual(t.records().map((r) => [r.caller_id, r.object_org, r.incomplete]), [
    ["u_alice", "org_globex,org_initech", "SyntaxError"],
    ["unknown", "org_globex,org_initech", "SyntaxError,TypeError"],
  ]);
  assert.equal(t.records()[1].caller_scopes, "unknown");
});

// ── the rules that read the log ────────────────────────────────────────────
test("the cross-org rule leaves out the owner of a local process, and only that", () => {
  const rule = readFileSync(join(ROOT, "detection/sigma/mcp-call-touches-another-orgs-record.yml"), "utf8");
  assert.match(rule, /\n {2}own_process:\r?\n {4}caller_id: anonymous\r?\n {4}transport: local\r?\n/);
  assert.match(rule, /condition: touched and not own and not admin_tool and not shared and not own_process\r?\n/);
});

// An admin's reach is one tool. Left out by role alone, an admin could delete any record unseen.
test("the cross-org rule leaves an admin out in the admin tool only", async () => {
  const rule = readFileSync(join(ROOT, "detection/sigma/mcp-call-touches-another-orgs-record.yml"), "utf8");
  assert.match(rule, /\n {2}admin_tool:\r?\n {4}caller_role: admin\r?\n {4}tool: note_admin_get\r?\n {2}\w/);
  assert.equal(rule.split("caller_role: admin").length, 2);
  const t = await lab({ modes: { ...FIXED, s1: "vuln" } });
  await t.run(call("note_admin_get", { token: D, id: "n_acme_1" }));
  await t.run(call("note_delete", { token: D, id: "n_acme_1" }));
  assert.deepEqual(t.records().map((r) => [r.tool, r.caller_role, foreign(r)]), [
    ["note_admin_get", "admin", true], ["note_delete", "admin", true],
  ]);
});

test("the scope rule compares each scope a write can need", async () => {
  const rule = readFileSync(join(ROOT, "detection/sigma/mcp-key-wrote-without-the-scope.yml"), "utf8");
  const needed = new Set();
  for (const write of Object.values(WRITES)) {
    const t = await lab({ extend: tool("w", (s) => { write(s); }) });
    await t.run(call("w", {}, as(A)));
    if (t.records()[0].needed_scope) needed.add(t.records()[0].needed_scope);
  }
  const named = (field) => [...rule.matchAll(new RegExp(`^ {4}${field}\\|contains: "(.+)"`, "gm"))].map((m) => m[1]).sort();
  assert.deepEqual(named("needed_scope"), [...needed].sort());
  assert.deepEqual(named("caller_scopes"), [...needed].sort());
  assert.match(rule, /condition: \(collections_needed and not collections_held\) or \(integrations_needed and not integrations_held\) or \(notes_needed and not notes_held\)\r?\n/);
  const secret = readFileSync(join(ROOT, "detection/sigma/mcp-call-returned-a-stored-secret.yml"), "utf8");
  assert.match(secret, /\n {4}secret_returned: true\r?\n {2}condition: selection\r?\n/);
});

test("the Sigma rules read only fields the log writes", async () => {
  const t = await lab({ modes: { ...FIXED, s11: "vuln", s14: "vuln" } });
  await t.run(EXPLOITS.s14[0]);
  await t.run(EXPLOITS.s11[0]);
  await t.run(call("note_list_signed", { access_token: notesToken }));
  const written = t.records().flatMap((r) => Object.keys(r));
  const dir = join(ROOT, "detection/sigma");
  const files = readdirSync(dir).filter((f) => f.endsWith(".yml"));
  assert.equal(files.length, 5);
  for (const f of files) {
    const rule = readFileSync(join(dir, f), "utf8");
    // A field is named in a detection block, after fieldref, in group-by and in
    // the correlation's own `field:`.
    const read = [
      /^ {4}(?!field:|gte:)([a-z_]+)(?:\|[a-z|]+)?: \S/gm,
      /\|fieldref: (\w+)/g,
      /^ {4}- (caller_\w+)/gm,
      /^ {4}field: (\w+)/gm,
    ].flatMap((re) => [...rule.matchAll(re)].map((m) => m[1]));
    assert.ok(read.length > 0, f);
    assert.deepEqual(read.filter((name) => !written.includes(name)), [], f);
  }
});

// ── the two servers ────────────────────────────────────────────────────────
test("over stdio the log goes to stderr, or to LAB_CALL_LOG, and never to stdout", async () => {
  const dir = mkdtempSync(join(tmpdir(), "call-log-"));
  try {
    for (const file of [undefined, join(dir, "calls.jsonl")]) {
      const env = { ...process.env, LAB_CALL_LOG: file ?? "" };
      const proc = spawn(process.execPath, [join(ROOT, "src/server.js")], { env, stdio: "pipe" });
      let out = "";
      let err = "";
      proc.stderr.on("data", (d) => (err += d));
      const answered = new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`no answer: ${err}`)), 15_000);
        proc.stdout.on("data", (d) => {
          out += d;
          if (out.includes('"id":2')) { clearTimeout(timer); resolve(); }
        });
      });
      const closed = new Promise((resolve) => proc.on("close", resolve));
      const send = (m) => proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...m })}\n`);
      send({ id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } } });
      send({ method: "notifications/initialized" });
      send({ id: 2, method: "tools/call", params: { name: "whoami", arguments: { token: A } } });
      try { await answered; } finally { proc.kill(); await closed; }

      assert.ok(!out.includes("mcp_method"));
      for (const l of out.trim().split("\n")) assert.equal(JSON.parse(l).jsonrpc, "2.0");
      const count = (text) => text.split('"mcp_method"').length - 1;
      assert.equal(count(err), file ? 0 : 1);
      if (file) assert.equal(count(readFileSync(file, "utf8")), 1);
    }
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("both servers register their tools behind the log", () => {
  for (const file of ["server.js", "http-server.js"]) {
    const src = readFileSync(join(ROOT, "src", file), "utf8");
    // The log first, then the tool policy: a call the policy refuses is logged too.
    assert.match(
      src,
      /const (\w+) = logCalls\(server, (?:createStore\(\)|store, sink, owner)\);\s+applyToolPolicy\(server, modes\);\s+registerTools\(server, \1, modes/,
      file,
    );
    assert.equal(src.split("registerTools(").length, 2, file);
  }
});
