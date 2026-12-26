// S19: a tool that is turned off is missing from the list. Is it also refused?
//
// A real client and server over the SDK's in-memory transport, because the bug sits
// between tools/list and tools/call and not in a tool.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { createStore } from "../src/store.js";
import { registerTools } from "../src/tools.js";
import { applyToolPolicy } from "../src/tool-policy.js";
import { logCalls } from "../src/call-log.js";
import { readModes } from "../src/modes.js";

const OFF = "support_note_lookup";
const FIXED = Object.fromEntries(Object.keys(readModes({})).map((id) => [id, "fixed"]));

async function withLab(s19, fn) {
  const lines = [];
  const server = new McpServer({ name: "t", version: "0" });
  const store = logCalls(server, createStore(), (build) => lines.push(build()));
  const modes = { ...FIXED, s19 };
  applyToolPolicy(server, modes);
  registerTools(server, store, modes);
  const [ours, theirs] = InMemoryTransport.createLinkedPair();
  await server.connect(theirs);
  const client = new Client({ name: "t", version: "0" });
  await client.connect(ours);
  const call = async (name, args) => {
    const res = await client.callTool({ name, arguments: args });
    return { denied: Boolean(res.isError), text: res.content[0].text };
  };
  try {
    await fn({ call, client, lines, names: (await client.listTools()).tools.map((t) => t.name) });
  } finally {
    await client.close();
  }
}

test("S19: the list hides the turned-off tool in both builds, and only that one", async () => {
  const source = readFileSync(new URL("../src/tools.js", import.meta.url), "utf8");
  const registered = [...source.matchAll(/server\.registerTool\(\s*"(\w+)"/g)].map((m) => m[1]);
  assert.ok(registered.includes(OFF));
  for (const s19 of ["vuln", "fixed"]) {
    await withLab(s19, async ({ names }) => {
      assert.deepEqual(names, registered.filter((name) => name !== OFF), s19);
    });
  }
});

// The SDK sends the whole list at once. A server that pages it has a cursor to keep.
test("S19: the rest of the list answer passes through", async () => {
  const handlers = new Map();
  const server = { server: { setRequestHandler: (schema, handler) => handlers.set(schema, handler) } };
  applyToolPolicy(server, { ...FIXED });
  server.server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: OFF }, { name: "note_get" }], nextCursor: "2" }));
  assert.deepEqual(await handlers.get(ListToolsRequestSchema)({}, {}), { tools: [{ name: "note_get" }], nextCursor: "2" });
});

test("S19 vuln: the hidden tool opens another organization's note", async () => {
  await withLab("vuln", async ({ call }) => {
    const res = await call(OFF, { token: "bob-token", id: "n_acme_1" });
    assert.equal(res.denied, false);
    assert.equal(JSON.parse(res.text).orgId, "org_acme");
    assert.equal((await call(OFF, { token: "bob-token", id: "n_none" })).denied, true);
  });
});

test("S19 fixed: the hidden tool answers like a tool that never existed", async () => {
  await withLab("fixed", async ({ call }) => {
    const args = { token: "bob-token", id: "n_acme_1" };
    const hidden = await call(OFF, args);
    const missing = await call("no_such_tool", args);
    assert.deepEqual([hidden.denied, missing.denied], [true, true]);
    assert.equal(hidden.text.replace(OFF, "X"), missing.text.replace("no_such_tool", "X"));
  });
});

test("S19 fixed: a tool that is on still works, and nobody gets the hidden one, admin included", async () => {
  await withLab("fixed", async ({ call }) => {
    assert.equal((await call("note_get", { token: "bob-token", id: "n_globex_1" })).denied, false);
    assert.equal((await call(OFF, { token: "dana-token", id: "n_acme_1" })).denied, true);
  });
});

test("S19: the refused call still leaves a line that names the tool", async () => {
  await withLab("fixed", async ({ call, lines }) => {
    await call(OFF, { token: "bob-token", id: "n_acme_1" });
    assert.deepEqual(lines.map((l) => [l.tool, l.outcome, l.object_org]), [[OFF, "refused", undefined]]);
  });
});
