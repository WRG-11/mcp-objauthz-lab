// The HTTP server answers only for its own names, and only to its own pages.
//
// A web page can point its own domain at 127.0.0.1 (DNS rebinding) and then talk to
// a local server as if it were its own. The browser still sends the page's domain in
// Host and Origin. These tests use node:http, because fetch() sets both itself.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { request } from "node:http";
import { connect } from "node:net";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { hostCheck } from "../src/host-check.js";

const HTTP_SERVER = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "http-server.js");
const INITIALIZE = JSON.stringify({
  jsonrpc: "2.0", id: 1, method: "initialize",
  params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } },
});

/** Start the server on a free port, run `use(port)`, stop it. */
async function serve(env, use) {
  const clean = { ...process.env };
  for (const name of ["ALLOWED_HOSTS", "LAB_MODE"]) delete clean[name];
  const proc = spawn(process.execPath, [HTTP_SERVER], {
    env: { ...clean, HOST: "127.0.0.1", PORT: "0", LAB_S16: "vuln", ...env },
    stdio: ["ignore", "ignore", "pipe"],
  });
  try {
    const port = await new Promise((resolve, reject) => {
      let text = "";
      const timer = setTimeout(() => reject(new Error(`HTTP server did not start: ${text}`)), 30_000);
      proc.stderr.on("data", (chunk) => {
        text += chunk;
        const up = /up on \S*:(\d+) /.exec(text);
        if (up) { clearTimeout(timer); resolve(Number(up[1])); }
      });
      proc.once("exit", (code) => reject(new Error(`HTTP server exited early: ${code} ${text}`)));
    });
    assert.notEqual(port, 0, "the server names the port it really listens on");
    return await use(port);
  } finally {
    proc.kill();
  }
}

/** One initialize request with the given Host and Origin. */
const send = (port, { host = `127.0.0.1:${port}`, origin, method = "POST", token } = {}) =>
  new Promise((resolve, reject) => {
    const req = request({
      host: "127.0.0.1", port, method, path: "/mcp",
      headers: {
        host, "content-type": "application/json", accept: "application/json, text/event-stream",
        ...(origin !== undefined && { origin }),
        ...(token && { authorization: `Bearer ${token}` }),
      },
    }, (res) => {
      resolve({ status: res.statusCode, session: res.headers["mcp-session-id"] });
      res.destroy();
    });
    req.on("error", reject);
    req.end(method === "POST" ? INITIALIZE : undefined);
  });

const statuses = async (port, list) => {
  const seen = [];
  for (const one of list) seen.push((await send(port, one)).status);
  return seen;
};

test("a request for a foreign Host is refused, and opens no session", async () => {
  await serve({}, async (port) => {
    for (const host of [`rebind.example:${port}`, "rebind.example", `localhost.rebind.example:${port}`,
      `127.0.0.1.rebind.example:${port}`, `0.0.0.0:${port}`, `rebind.example@127.0.0.1:${port}`, `127.0.0.1:${port}/x`]) {
      const { status, session } = await send(port, { host });
      assert.deepEqual([status, session], [403, undefined], host);
    }
    assert.deepEqual(await statuses(port, ["GET", "DELETE"].map((method) => ({ method, host: "rebind.example" }))), [403, 403]);
  });
});

test("a request from a foreign Origin is refused, even with the right Host", async () => {
  await serve({}, async (port) => {
    for (const origin of ["https://rebind.example", `http://rebind.example:${port}`, "null", "", "no origin",
      `http://127.0.0.1:${port + 1}`, `http://localhost:${port}`]) {
      const { status, session } = await send(port, { origin });
      assert.deepEqual([status, session], [403, undefined], origin);
    }
  });
});

test("the server's own names work, with its own Origin or none", async () => {
  await serve({}, async (port) => {
    const names = [`127.0.0.1:${port}`, `localhost:${port}`, `LOCALHOST:${port}`, `[::1]:${port}`, "localhost"];
    assert.deepEqual(await statuses(port, names.map((host) => ({ host }))), names.map(() => 200));
    assert.deepEqual(await statuses(port, names.map((host) => ({ host, origin: `http://${host}` }))), names.map(() => 200));
  });
});

test("the refusal comes before the body arrives and before the caller is looked at", async () => {
  await serve({ LAB_S16: "fixed" }, async (port) => {
    assert.deepEqual(await statuses(port, [{ host: "rebind.example" }, {}, { token: "bob-token" }, { host: "rebind.example", token: "bob-token" }]),
      [403, 401, 200, 403]);
    // The headers promise a body that never comes. A server that read it first would wait.
    const answer = await new Promise((resolve, reject) => {
      const socket = connect(port, "127.0.0.1", () =>
        socket.write("POST /mcp HTTP/1.1\r\nHost: rebind.example\r\nContent-Length: 100\r\n\r\n"));
      const timer = setTimeout(() => { socket.destroy(); reject(new Error("no answer before the body")); }, 5_000);
      socket.once("data", (data) => { clearTimeout(timer); socket.destroy(); resolve(String(data)); });
      socket.once("error", reject);
    });
    assert.match(answer, /^HTTP\/1\.1 403 /);
  });
});

test("HTTP/1.0 without a Host header is refused", async () => {
  await serve({}, async (port) => {
    const answer = await new Promise((resolve, reject) => {
      const socket = connect(port, "127.0.0.1", () => socket.write("GET /mcp HTTP/1.0\r\n\r\n"));
      socket.once("data", (data) => { socket.destroy(); resolve(String(data)); });
      socket.once("error", reject);
    });
    assert.match(answer, /^HTTP\/1\.\d 403 /);
  });
});

// Asked of the function: a test that really listened on every interface would put a
// vulnerable server on the network, and a firewall prompt on the screen.
test("on all interfaces, as in a container, loopback names work and others have to be listed", () => {
  const seen = (check, list) => list.map(([host, origin]) => check({ host, ...(origin && { origin }) }));
  for (const bound of ["0.0.0.0", "::"]) {
    assert.deepEqual(seen(hostCheck(bound), [["localhost:3010"], ["localhost:8080"], ["127.0.0.1:3010"], ["[::1]:3010"], ["0.0.0.0:3010"], ["[::]:3010"], ["lab:3010"]]),
      [true, true, true, true, false, false, false], bound);
    assert.deepEqual(seen(hostCheck(bound, "lab, Notes.Example ,192.0.2.7,"), [["lab:3010"], ["notes.example"], ["192.0.2.7:80"], ["localhost"],
      ["notes.example", "https://notes.example"], ["notes.example", "https://rebind.example"], ["rebind.example"], [""], [undefined]]),
      [true, true, true, true, true, false, false, false, false], bound);
  }
  assert.deepEqual(seen(hostCheck("fd00::7"), [["[fd00::7]:3010"], ["[fd00::8]:3010"], ["localhost"]]), [true, false, true]);
  assert.deepEqual(seen(hostCheck("Lab.Internal"), [["lab.internal"], ["lab"]]), [true, false]);
});

test("the server passes HOST and ALLOWED_HOSTS to the check", async () => {
  await serve({ ALLOWED_HOSTS: "lab" }, async (port) => {
    assert.deepEqual(await statuses(port, [{ host: `lab:${port}` }, { host: "rebind.example" }]), [200, 403]);
  });
});

// The lab is vulnerable by default. HOST=0.0.0.0 in a developer's shell must not reach
// a server that a test or the PoC starts.
test("every test and the PoC start the HTTP server on a loopback address", () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), "..");
  const files = [...readdirSync(join(root, "test")).filter((f) => f.endsWith(".js")).map((f) => `test/${f}`), "poc/exploit.js"];
  let starts = 0;
  for (const file of files) {
    const text = readFileSync(join(root, file), "utf8");
    if (!text.includes('"http-server.js"')) continue;
    for (const [, env] of text.matchAll(/spawn\(process\.execPath, \[(?:HTTP_SERVER|SERVER_HTTP)\], \{\s*env: \{([^\n]*)\},\r?\n/g)) {
      starts += 1;
      assert.match(env, /\bHOST: "127\.0\.0\.1"/, file);
    }
    for (const [, address] of text.matchAll(/\bHOST: "([^"]*)"/g)) assert.match(address, /^127\./, file);
  }
  assert.equal(starts, 7);
});

test("the address in HOST is one of the server's names", async () => {
  await serve({ HOST: "127.0.0.2" }, async (port) => {
    const status = await new Promise((resolve, reject) => {
      const req = request({ host: "127.0.0.2", port, method: "POST", path: "/mcp",
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream" } },
      (res) => { resolve(res.statusCode); res.destroy(); });
      req.on("error", reject);
      req.end(INITIALIZE);
    });
    assert.equal(status, 200);
  });
});
