// S18: an MCP session is an object with an owner, found by its id alone.
//
// Plain HTTP, because the question is asked before any tool runs: may this
// caller continue the session that the header names?

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HTTP_SERVER = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "http-server.js");

async function withServer(port, env, fn) {
  const proc = spawn(process.execPath, [HTTP_SERVER], {
    env: { ...process.env, ...env, HOST: "127.0.0.1", PORT: String(port) },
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
    return await fn(async (token, { session, method = "POST", message } = {}) => {
      const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method,
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          ...(token && { authorization: `Bearer ${token}` }),
          ...(session && { "mcp-session-id": session, "mcp-protocol-version": "2025-06-18" }),
        },
        ...(method === "POST" && { body: JSON.stringify({ jsonrpc: "2.0", ...message }) }),
      });
      const text = method === "GET" ? "" : await res.text();
      if (method === "GET") await res.body?.cancel();
      return { status: res.status, session: res.headers.get("mcp-session-id"), text };
    });
  } finally {
    proc.kill();
  }
}

const INITIALIZE = {
  id: 1, method: "initialize",
  params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } },
};
const LIST = { id: 2, method: "tools/call", params: { name: "note_list_session", arguments: {} } };

const open = async (send, token) => (await send(token, { message: INITIALIZE })).session;

test("S18 vuln: Bob continues Alice's session and reads her organization", async () => {
  await withServer(31118, { LAB_S16: "fixed", LAB_S18: "vuln" }, async (send) => {
    const session = await open(send, "alice-token");
    const res = await send("bob-token", { session, message: LIST });
    assert.equal(res.status, 200);
    assert.match(res.text, /org_acme/);
    assert.doesNotMatch(res.text, /org_globex/);
  });
});

test("S18 fixed: only the user who opened a session continues it", async () => {
  await withServer(31119, { LAB_S16: "fixed", LAB_S18: "fixed" }, async (send) => {
    const session = await open(send, "alice-token");
    const foreign = await send("bob-token", { session, message: LIST });
    const missing = await send("bob-token", { session: "no-such-session", message: LIST });
    assert.equal(foreign.status, 404);
    assert.deepEqual([foreign.status, foreign.text], [missing.status, missing.text], "a foreign session looks like a missing one");
    assert.equal((await send("bob-token", { session, method: "GET" })).status, 404);
    assert.equal((await send("bob-token", { session, method: "DELETE" })).status, 404);

    // Alice's second key is the same user, and Bob keeps a separate session.
    for (const [token, own, org] of [["alice-token", session, /org_acme/], ["alice-readonly-token", session, /org_acme/],
      ["bob-token", await open(send, "bob-token"), /org_globex/]]) {
      const res = await send(token, { session: own, message: LIST });
      assert.equal(res.status, 200, token);
      assert.match(res.text, org);
    }
  });
});

test("S18 fixed: a session opened with a token is not continued without one", async () => {
  await withServer(31120, { LAB_S16: "vuln", LAB_S18: "fixed" }, async (send) => {
    const session = await open(send, "alice-token");
    assert.equal((await send(undefined, { session, message: LIST })).status, 404);
    // The endpoint is anonymous here (S16), so an anonymous session has no owner to read for.
    const anonymous = await open(send, undefined);
    const res = await send(undefined, { session: anonymous, message: LIST });
    assert.equal(res.status, 200);
    assert.match(res.text, /AuthnError/);
  });
});

test("a closed session is gone, and a request without one must initialize", async () => {
  for (const [port, s18] of [[31121, "fixed"], [31123, "vuln"]]) {
    await withServer(port, { LAB_S16: "fixed", LAB_S18: s18 }, async (send) => {
      const session = await open(send, "alice-token");
      assert.equal((await send("alice-token", { session, method: "DELETE" })).status, 200);
      // The text tells this server's own answer from the SDK's 404 for a closed transport.
      for (const gone of [session, "no-such-session"]) {
        const res = await send("alice-token", { session: gone, message: LIST });
        assert.deepEqual([res.status, res.text], [404, "session not found"], `${s18} ${gone}`);
      }
      assert.equal((await send("alice-token", { message: LIST })).status, 400);
    });
  }
});

test("the call log of a continued session names the caller of the request", async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-owner-"));
  const log = join(dir, "calls.jsonl");
  try {
    await withServer(31122, { LAB_S16: "fixed", LAB_S18: "vuln", LAB_CALL_LOG: log }, async (send) => {
      const session = await open(send, "alice-token");
      await send("bob-token", { session, message: LIST });
      await send("alice-token", { session, message: LIST });
    });
    const lines = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.deepEqual(lines.map((l) => [l.caller_org, l.object_org]), [["org_globex", "org_acme"], ["org_acme", "org_acme"]]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
