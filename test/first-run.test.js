// The commands a newcomer copies must give a first result.
//
// They are read from the Markdown and then run, so a command that is wrong on the page
// fails here. Not covered: `claude mcp add` itself. The part after `--` is what the
// client starts, and that part runs with the SDK client in its place.
//
// The container half needs Docker and runs in its own CI job: LAB_TEST_DOCKER=1 builds
// the image first, LAB_TEST_DOCKER=prebuilt uses the one that is there.

import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createServer } from "node:net";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { readModes } from "../src/modes.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel) => readFileSync(join(root, rel), "utf8").replaceAll("\r\n", "\n");
const LAUNCHER = join(root, "challenge.js");
const ids = Object.keys(readModes({}));

/** Every command line in the bash blocks of a page. */
const commands = (page) =>
  [...read(page).matchAll(/^```bash\n([\s\S]*?)^```/gm)].flatMap((m) => m[1].split("\n")).filter(Boolean);
const words = (line) => line.replaceAll('"', "").replaceAll("$PWD", root).split(/\s+/);
/** What `claude mcp add <name> -- <command>` hands to the client, for each such line. */
const clientCommands = (page) =>
  commands(page).filter((l) => /^claude mcp add .* -- /.test(l)).map((l) => words(l.split(" -- ")[1]));

/** Start a server that speaks HTTP or stdio and return its first line on stderr. */
async function startupLine(args, env = {}) {
  const proc = spawn(process.execPath, [LAUNCHER, ...args], {
    env: { ...process.env, PORT: "0", ...env },
    stdio: ["pipe", "ignore", "pipe"],
  });
  try {
    return await new Promise((resolve, reject) => {
      let seen = "";
      proc.stderr.on("data", (d) => {
        seen += d;
        if (seen.includes("\n")) resolve(seen.split("\n")[0]);
      });
      proc.on("exit", (code) => reject(new Error(`exit ${code}: ${seen}`)));
    });
  } finally {
    proc.kill();
  }
}
const open = (line) => [...line.matchAll(/\b(S\d+)=vuln/g)].map((m) => m[1].toLowerCase());
const listed = (line) => [...line.matchAll(/\b(S\d+)=(?:vuln|fixed)/g)].map((m) => m[1].toLowerCase());

async function withClient(transport, fn) {
  const client = new Client({ name: "first-run", version: "0" });
  await client.connect(transport);
  try {
    return await fn(async (name, args) => {
      const res = await client.callTool({ name, arguments: args });
      return { denied: Boolean(res.isError), text: res.content[0].text };
    });
  } finally {
    await client.close();
  }
}

/** S2 gives Alice another tenant's notes, and S1, a neighbour, stays closed. */
async function solvesS2([command, ...args]) {
  await withClient(new StdioClientTransport({ command, args, stderr: "ignore" }), async (call) => {
    const own = await call("note_search", { token: "alice-token", q: "" });
    assert.match(own.text, /org_acme/);
    assert.doesNotMatch(own.text, /org_globex/);
    const other = await call("note_search", { token: "alice-token", q: "", org_id: "org_globex" });
    assert.match(other.text, /org_globex/);
    assert.ok((await call("note_delete", { token: "bob-token", id: "n_acme_1" })).denied, "S1 is open too");
  });
}

/** S10, with the headers of the HTTP example in challenges/README.md. */
async function solvesS10(url) {
  const [line] = commands("challenges/README.md").filter((l) => l.startsWith("claude mcp add --transport http"));
  const headers = Object.fromEntries([...line.matchAll(/--header "([^:]+): ([^"]+)"/g)].map((m) => [m[1], m[2]]));
  assert.ok("X-Example" in headers, "the example no longer has a place for the challenge's header");
  delete headers["X-Example"];
  const notes = (extra) =>
    withClient(new StreamableHTTPClientTransport(url, { requestInit: { headers: { ...headers, ...extra } } }), (call) =>
      call("note_get_scoped", { token: "alice-token" }));
  assert.doesNotMatch((await notes({})).text, /org_globex/);
  assert.match((await notes({ "X-Org-Id": "org_globex" })).text, /org_globex/);
}

test("challenge.js leaves exactly the chosen scenario open, for every scenario", { timeout: 120000 }, async () => {
  assert.ok(ids.length >= 22);
  for (const id of ids) {
    // The other variables are set the wrong way round on purpose: the launcher decides.
    const noise = Object.fromEntries(ids.map((o) => [`LAB_${o.toUpperCase()}`, o === id ? "fixed" : "vuln"]));
    const line = await startupLine([id], noise);
    assert.deepEqual(listed(line), ids, line);
    assert.deepEqual(open(line), [id], line);
  }
});

test("challenge.js --fixed closes the chosen scenario too, on both transports", async () => {
  for (const id of ["s2", "s10"]) {
    const line = await startupLine([id, "--fixed"], { LAB_MODE: "vuln" });
    assert.deepEqual(listed(line), ids, line);
    assert.deepEqual(open(line), [], line);
  }
});

test("challenge.js picks HTTP for the scenarios that the PoC runs over HTTP", async () => {
  // The PoC is the other place that has to know. S11 passes its variable in `env`.
  const poc = read("poc/exploit.js");
  const http = new Set([...poc.matchAll(/withHttpServer\(\{([^}]*)\}/g)].flatMap((m) => [...m[1].matchAll(/LAB_(S\d+): (?:"vuln"|build)/g)].map((x) => x[1].toLowerCase())));
  http.add("s11");
  assert.equal(http.size, 6, `the PoC runs ${[...http]} over HTTP`);
  for (const id of ids) {
    assert.equal((await startupLine([id])).startsWith("[mcp-objauthz-lab:http]"), http.has(id), id);
  }
});

test("challenge.js refuses what it does not know, and says how to call it", () => {
  for (const args of [[], ["s0"], ["s24"], ["2"], ["constructor"], ["s2", "--fix"], ["s2", "--fixed", "s3"]]) {
    const run = spawnSync(process.execPath, [LAUNCHER, ...args], { encoding: "utf8", input: "", timeout: 30000 });
    assert.equal(run.status, 2, args.join(" "));
    assert.match(run.stderr, /usage: node challenge\.js <s1\.\.s23> \[--fixed\]/);
    assert.equal(run.stdout, "");
  }
});

test("every challenge page starts its own scenario", () => {
  for (const id of ids) {
    // S3 still has the long line; docs-consistency.test.js holds that form.
    if (id === "s3" && !read("challenges/s3.md").includes("challenge.js")) continue;
    const lines = commands(`challenges/${id}.md`).filter((l) => l.startsWith("node challenge.js"));
    assert.deepEqual(lines.map((l) => l.split(/\s+#/)[0]), [`node challenge.js ${id}`], id);
  }
});

test("the client commands in the Markdown reach the server and solve S2", async () => {
  const local = ["README.md", "challenges/README.md"].flatMap(clientCommands).filter(([c]) => c === "node");
  assert.equal(local.length, 2, "expected one Claude Code command in each README");
  const [, json] = read("challenges/README.md").match(/^```json\n([\s\S]*?)^```/m);
  const { command, args } = JSON.parse(json).mcpServers["objauthz-lab"];
  const config = [command, ...args.map((a) => a.replace("/absolute/path/to/mcp-objauthz-lab", root))];
  for (const cmd of [...local, config]) await solvesS2(cmd);
});

test("the example call in challenges/README returns Alice's own notes", async () => {
  const [, tool, token] = read("challenges/README.md").match(/^> Call `(\w+)` with token `([\w-]+)` and `q` set to an empty string/m);
  const transport = new StdioClientTransport({ command: process.execPath, args: [LAUNCHER, "s2"], stderr: "ignore" });
  const res = await withClient(transport, (call) => call(tool, { token, q: "" }));
  assert.match(res.text, /org_acme/);
});

test("the HTTP example in challenges/README connects and solves S10", { timeout: 60000 }, async () => {
  const proc = spawn(process.execPath, [LAUNCHER, "s10"], { env: { ...process.env, PORT: "0" }, stdio: ["ignore", "ignore", "pipe"] });
  try {
    const url = await new Promise((resolve, reject) => {
      let seen = "";
      proc.stderr.on("data", (d) => {
        seen += d;
        const m = seen.match(/ up on (\S+:\d+) /);
        if (m) resolve(new URL(`http://${m[1]}/mcp`));
      });
      proc.on("exit", (code) => reject(new Error(`exit ${code}: ${seen}`)));
    });
    await solvesS10(url);
  } finally {
    proc.kill();
  }
});

test("every HTTP challenge page names the token its endpoint asks for", () => {
  // S16 is the scenario where nobody is asked.
  for (const id of ["s10", "s11", "s18", "s20", "s22"]) {
    assert.match(read(`challenges/${id}.md`), /authorization: Bearer /i, id);
  }
});

test("the PoC runs while a challenge holds port 3010", { timeout: 120000 }, async () => {
  const holder = createServer();
  // An error means that something else holds the port, which serves as well.
  await new Promise((resolve) => holder.once("error", resolve).listen(3010, "127.0.0.1", resolve));
  try {
    const run = spawnSync(process.execPath, [join(root, "poc/exploit.js")], { encoding: "utf8" });
    assert.match(run.stdout, /Two-way gate: PASS/, run.stderr);
  } finally {
    holder.close();
  }
});

test("no page publishes the lab's port beyond this machine", () => {
  const lines = ["README.md", "challenges/README.md", "docs/configuration.md"].flatMap(commands).filter((l) => /docker run/.test(l));
  const published = lines.filter((l) => /\s(?:-p|-P|--publish\S*|--network\S*|--net\S*)[\s=]/.test(l));
  assert.ok(published.length >= 1, "no command with a published port seen");
  for (const l of published) assert.match(l, /\s-p 127\.0\.0\.1:\d+:\d+\s/, l);
});

test("the image leaves root, and .dockerignore lets in exactly what the Dockerfile copies", () => {
  const file = read("Dockerfile");
  assert.equal([...file.matchAll(/^USER (\S+)/gm)].at(-1)?.[1], "node");
  const copied = [...file.matchAll(/^COPY (.+) \S+$/gm)].flatMap((m) => m[1].split(" ")).map((p) => p.replace("./", ""));
  const allowed = read(".dockerignore").split("\n").filter((l) => l && !l.startsWith("#"));
  assert.equal(allowed.shift(), "*");
  assert.deepEqual(allowed.map((l) => l.replace("!", "")).sort(), copied.sort());
});

const docker = process.env.LAB_TEST_DOCKER;
test("the container commands in the README build, run the PoC, and serve S2 and S10", { skip: !docker && "set LAB_TEST_DOCKER=1", timeout: 300000 }, async () => {
  const lines = commands("README.md").filter((l) => l.startsWith("docker "));
  assert.equal(lines.length, 3, lines.join("\n"));
  const [build, poc, serve] = lines.map(words);
  const run = ([cmd, ...args]) => execFileSync(cmd, args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
  if (docker !== "prebuilt") run(build);
  assert.match(run(poc), /Two-way gate: PASS/);
  assert.notEqual(run(["docker", "run", "--rm", "--entrypoint", "id", poc.at(-1), "-u"]).trim(), "0");

  const [viaDocker, ...more] = clientCommands("README.md").filter(([c]) => c === "docker");
  assert.equal(more.length, 0);
  await solvesS2(viaDocker);

  const name = `objauthz-first-run-${process.pid}`;
  const proc = spawn("docker", ["run", "--name", name, ...serve.slice(2)], { stdio: ["ignore", "ignore", "pipe"] });
  const ended = new Promise((resolve) => proc.on("exit", resolve));
  try {
    await new Promise((resolve, reject) => {
      proc.stderr.on("data", (d) => String(d).includes("up on") && resolve());
      proc.on("exit", (code) => reject(new Error(`docker run ended with ${code}`)));
    });
    const bound = run(["docker", "port", name]).trim().split("\n");
    assert.deepEqual(bound, ["3010/tcp -> 127.0.0.1:3010"]);
    await solvesS10(new URL("http://127.0.0.1:3010/mcp"));
  } finally {
    spawnSync("docker", ["stop", name]);
  }
  // Docker kills a process that ignores the signal, and that ends with 137.
  assert.equal(await ended, 0, "the container ignored SIGTERM");
});
