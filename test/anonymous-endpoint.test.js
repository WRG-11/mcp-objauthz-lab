// S16: an HTTP endpoint that never asks who is calling, and a tool that works
// with the server's own access.
//
// The handler tests need no transport. The endpoint tests send plain HTTP,
// because the refusal has to happen before the MCP layer sees the request.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createStore } from "../src/store.js";
import { registerTools } from "../src/tools.js";
import { sessionFromHeaders, AuthnError } from "../src/auth.js";

const HTTP_SERVER = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "http-server.js");
const allFixed = Object.fromEntries(Array.from({ length: 16 }, (_, i) => [`s${i + 1}`, "fixed"]));

function report(s16, headers) {
  const handlers = new Map();
  const store = createStore();
  registerTools(
    { registerTool: (name, _config, handler) => handlers.set(name, handler), registerResource() {} },
    store,
    { ...allFixed, s16 },
  );
  return handlers.get("workspace_report")({}, headers && { requestInfo: { headers } });
}

const orgsIn = (res) => JSON.parse(res.content[0].text).map((row) => row.orgId).sort();

test("sessionFromHeaders: resolves a bearer token, refuses everything else", () => {
  const store = createStore();
  assert.equal(sessionFromHeaders(store, { authorization: "Bearer bob-token" }).userId, "u_bob");
  assert.equal(sessionFromHeaders(store, { authorization: "bearer bob-token" }).userId, "u_bob");
  for (const headers of [undefined, {}, { authorization: "" }, { authorization: "bob-token" },
    { authorization: "Basic bob-token" }, { authorization: "Bearer " }, { authorization: "Bearer nobody" },
    { authorization: "Bearer bob-token extra" }]) {
    assert.throws(() => sessionFromHeaders(store, headers), AuthnError, JSON.stringify(headers));
  }
});

test("S16 vuln: the report covers every tenant and asks for no caller", async () => {
  assert.deepEqual(orgsIn(await report("vuln", {})), ["org_acme", "org_globex", "org_initech"]);
});

test("S16 fixed: the report covers the caller's own organization", async () => {
  assert.deepEqual(orgsIn(await report("fixed", { authorization: "Bearer bob-token" })), ["org_globex"]);
});

test("S16 fixed: without a caller the report is refused, over stdio too", async () => {
  for (const headers of [undefined, {}, { authorization: "Bearer nobody" }]) {
    const res = await report("fixed", headers);
    assert.equal(res.isError, true);
    assert.match(res.content[0].text, /AuthnError/);
  }
});

const INITIALIZE = JSON.stringify({
  jsonrpc: "2.0", id: 1, method: "initialize",
  params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } },
});

async function statuses(port, s16, attempts) {
  const proc = spawn(process.execPath, [HTTP_SERVER], {
    env: { ...process.env, LAB_S16: s16, HOST: "127.0.0.1", PORT: String(port) },
    stdio: ["ignore", "ignore", "pipe"],
  });
  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("HTTP server did not start")), 30_000);
      proc.stderr.on("data", (chunk) => {
        if (String(chunk).includes("up on")) { clearTimeout(timer); resolve(); }
      });
      proc.once("exit", (code) => reject(new Error(`HTTP server exited early: ${code}`)));
    });
    const seen = [];
    for (const { method = "POST", authorization } of attempts) {
      const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method,
        headers: {
          "content-type": "application/json", accept: "application/json, text/event-stream",
          ...(authorization && { authorization }),
        },
        ...(method === "POST" && { body: INITIALIZE }),
      });
      seen.push(res.status);
      if (res.status === 401) assert.match(res.headers.get("www-authenticate") ?? "", /^Bearer/);
      await res.body?.cancel();
    }
    return seen;
  } finally {
    proc.kill();
  }
}

test("S16 fixed: the endpoint refuses an unknown caller before the MCP layer", async () => {
  assert.deepEqual(
    await statuses(31116, "fixed", [
      {}, { authorization: "Bearer nobody" }, { method: "GET" }, { method: "DELETE" },
      { authorization: "Bearer bob-token" },
    ]),
    [401, 401, 401, 401, 200],
  );
});

test("S16 vuln: the endpoint serves a request that names no caller", async () => {
  assert.deepEqual(await statuses(31117, "vuln", [{}]), [200]);
});
