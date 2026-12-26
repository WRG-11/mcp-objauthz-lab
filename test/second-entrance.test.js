// S22: one operation, a REST route and an MCP tool in front of it. The route asks whose
// note it is. Does the tool?

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createStore } from "../src/store.js";
import { registerTools } from "../src/tools.js";
import { handleMarkdownRoute } from "../src/note-markdown.js";
import { resolveSession } from "../src/auth.js";
import { readModes } from "../src/modes.js";

const HTTP_SERVER = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "http-server.js");
const FIXED = Object.fromEntries(Object.keys(readModes({})).map((id) => [id, "fixed"]));
const BUILDS = ["vuln", "fixed"];

async function viaTool(s22, token, id) {
  const handlers = new Map();
  registerTools(
    { registerTool: (name, _config, handler) => handlers.set(name, handler), registerResource() {} },
    createStore(),
    { ...FIXED, s22 },
  );
  const res = await handlers.get("note_markdown")({ token, id }, {});
  return { denied: Boolean(res.isError), text: res.content[0].text };
}

/** The route without a port. `caller` is a session, or null when nobody was named. */
function viaRoute(s22, caller, { method = "GET", url = "/api/notes/n_acme_1/markdown", store = createStore() } = {}) {
  const out = { status: undefined, headers: undefined, body: undefined, drained: false };
  const res = {
    writeHead(status, headers) { Object.assign(out, { status, headers }); return this; },
    end(text) { out.body = JSON.parse(text); },
  };
  out.handled = handleMarkdownRoute({ method, url, resume() { out.drained = true; } }, res, store, { ...FIXED, s22 }, caller);
  return out;
}
const session = (token) => resolveSession(createStore(), token);

test("S22: the route refuses another organization's note in both builds", () => {
  for (const s22 of BUILDS) {
    assert.equal(viaRoute(s22, session("bob-token")).status, 404, s22);
    const own = viaRoute(s22, session("alice-token"));
    assert.deepEqual([own.status, own.body.orgId], [200, "org_acme"], s22);
    assert.match(own.body.markdown, /^# Acme acquisition memo\n\n/, s22);
  }
});

test("S22 vuln: the tool hands out what the route refuses", async () => {
  const res = await viaTool("vuln", "bob-token", "n_acme_1");
  assert.equal(res.denied, false);
  assert.equal(JSON.parse(res.text).orgId, "org_acme");
});

test("S22 fixed: the tool refuses it too, and a foreign note looks like a missing one", async () => {
  const foreign = await viaTool("fixed", "bob-token", "n_acme_1");
  assert.equal(foreign.denied, true);
  assert.equal(foreign.text, (await viaTool("fixed", "bob-token", "n_none")).text);
});

test("S22: the caller's own note comes back through the tool, a missing one does not", async () => {
  for (const s22 of BUILDS) {
    assert.equal(JSON.parse((await viaTool(s22, "bob-token", "n_globex_1")).text).orgId, "org_globex", s22);
    assert.equal((await viaTool(s22, "bob-token", "n_none")).denied, true, s22);
  }
});

test("S22: the route asks for a caller, a scope and GET, and leaves every other path alone", () => {
  const alice = session("alice-token");
  for (const s22 of BUILDS) {
    const nobody = viaRoute(s22, null);
    assert.deepEqual([nobody.status, nobody.headers["www-authenticate"], nobody.drained], [401, "Bearer", true], s22);
    assert.equal(viaRoute(s22, { ...alice, scopes: [] }).status, 403, s22);
    const wrongMethod = viaRoute(s22, alice, { method: "DELETE" });
    assert.deepEqual([wrongMethod.status, wrongMethod.headers.allow], [405, "GET"], s22);
    for (const url of ["/mcp", "/", "/api/notes/n_acme_1", "/api/notes/n_acme_1/markdown/x",
      "/x/api/notes/n_acme_1/markdown", "/api/notes/x/n_acme_1/markdown"]) {
      const res = viaRoute(s22, alice, { url });
      assert.deepEqual([res.handled, res.status, res.drained], [false, undefined, false], url);
    }
    const broken = { getNote() { throw new Error("store is down"); } };
    assert.throws(() => viaRoute(s22, alice, { store: broken }), /store is down/, s22);
  }
});

test("S22: the HTTP server serves the route, also where S16 lets anybody in", async () => {
  const proc = spawn(process.execPath, [HTTP_SERVER], {
    env: { ...process.env, LAB_S16: "vuln", LAB_S22: "vuln", HOST: "127.0.0.1", PORT: "31124" },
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
    const status = async (headers) => {
      const res = await fetch("http://127.0.0.1:31124/api/notes/n_acme_1/markdown", { headers });
      await res.text();
      return res.status;
    };
    assert.equal(await status({}), 401);
    assert.equal(await status({ authorization: "Bearer bob-token" }), 404);
    assert.equal(await status({ authorization: "Bearer alice-token" }), 200);
  } finally {
    proc.kill();
  }
});
