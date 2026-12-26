// S21: the server keeps one client. Whose identity does it carry?

import { test } from "node:test";
import assert from "node:assert/strict";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createStore } from "../src/store.js";
import { registerTools } from "../src/tools.js";
import { logCalls } from "../src/call-log.js";
import { readModes } from "../src/modes.js";

const FIXED = Object.fromEntries(Object.keys(readModes({})).map((id) => [id, "fixed"]));

/** `open()` adds one more MCP server on the same store, as src/http-server.js does per session. */
function lab(s21) {
  const store = createStore();
  return () => {
    const handlers = new Map();
    registerTools(
      { registerTool: (name, _config, handler) => handlers.set(name, handler), registerResource() {} },
      logCalls(new McpServer({ name: "t", version: "0" }), store, () => {}),
      { ...FIXED, s21 },
    );
    return async (token) => {
      const res = await handlers.get("note_list_pooled")({ token }, {});
      return res.isError ? "refused" : [...new Set(JSON.parse(res.content[0].text).map((note) => note.orgId))].join();
    };
  };
}

test("S21 vuln: whoever comes first decides whose notes everybody gets", async () => {
  for (const [first, second, org] of [
    ["alice-token", "bob-token", "org_acme"],
    ["bob-token", "alice-token", "org_globex"],
  ]) {
    const list = lab("vuln")();
    assert.deepEqual([await list(first), await list(second), await list(first)], [org, org, org]);
  }
});

test("S21 vuln: the client is shared between MCP sessions too", async () => {
  const open = lab("vuln");
  const [alice, bob] = [open(), open()];
  await alice("alice-token");
  assert.equal(await bob("bob-token"), "org_acme");
});

test("S21 fixed: every caller gets their own notes, in any order and at the same time", async () => {
  const open = lab("fixed");
  const [one, two] = [open(), open()];
  assert.deepEqual(
    await Promise.all([one("alice-token"), one("bob-token"), two("carol-token"), two("alice-token")]),
    ["org_acme", "org_globex", "org_initech", "org_acme"],
  );
});

test("S21: a request without a valid token neither gets the client nor opens it", async () => {
  const list = lab("vuln")();
  assert.equal(await list("nobody"), "refused");
  assert.equal(await list("bob-token"), "org_globex");
  assert.equal(await list("nobody"), "refused");
});

test("S21: another process starts with a client of its own", async () => {
  await lab("vuln")()("alice-token");
  assert.equal(await lab("vuln")()("bob-token"), "org_globex");
});
