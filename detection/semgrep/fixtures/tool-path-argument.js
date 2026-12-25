// Test fixture for rule: mcp-client-path-file-read-js
//
// The path is an argument of an MCP tool, so the caller names it. The first
// version of the rule asked for `path.resolve` in between and was silent on the
// plainest form, where the argument goes straight into the read.

import path from "node:path";
import fs from "node:fs";
import { readFile } from "node:fs/promises";

server.registerTool("attach_direct", config, async ({ file_path }) => {
  // ruleid: mcp-client-path-file-read-js
  const data = await readFile(file_path);
  return upload(data);
});

server.registerTool("attach_variable", config, async ({ token, filePath }, extra) => {
  const target = filePath.trim();
  // ruleid: mcp-client-path-file-read-js
  const data = fs.readFileSync(target, "utf8");
  return upload(data);
});

server.tool("attach_joined", schema, async (args) => {
  const target = path.join(ROOT, args.file_path);
  // ruleid: mcp-client-path-file-read-js
  return upload(await fs.promises.readFile(target));
});

server.registerTool("attach_stream", config, async ({ path: requested }) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(fs.createReadStream(requested));
});

server.registerTool("attach_logged", config, async ({ file_path }) => {
  const target = path.resolve(ROOT, file_path);
  if (!target.startsWith(ROOT + path.sep)) {
    console.warn("outside the root");
  }
  // ruleid: mcp-client-path-file-read-js
  return upload(await readFile(target));
});

server.registerTool("attach_absolute_only", config, async ({ file_path }) => {
  if (!file_path.startsWith("/")) throw new Error("absolute paths only");
  // ruleid: mcp-client-path-file-read-js
  return upload(await readFile(file_path));
});

server.registerTool("attach_confined", config, async ({ file_path }) => {
  const target = path.resolve(ROOT, file_path);
  if (!target.startsWith(ROOT + path.sep)) throw new Error("outside the root");
  // ok: mcp-client-path-file-read-js
  return upload(await readFile(target));
});

server.registerTool("attach_confined_returns", config, async ({ file_path }) => {
  const target = path.resolve(ROOT, file_path);
  if (!target.startsWith(ROOT + path.sep)) {
    return fail("outside the root");
  }
  // ok: mcp-client-path-file-read-js
  return upload(await readFile(target));
});

server.registerTool("attach_relative", config, async ({ file_path }) => {
  const target = path.resolve(ROOT, file_path);
  const rel = path.relative(ROOT, target);
  if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error("outside the root");
  // ok: mcp-client-path-file-read-js
  return upload(await readFile(target));
});

server.registerTool("attach_positive", config, async ({ file_path }) => {
  const target = path.resolve(ROOT, file_path);
  if (target.startsWith(`${ROOT}/`)) {
    // ok: mcp-client-path-file-read-js
    return upload(await readFile(target));
  }
  return fail("outside the root");
});

server.registerTool("attach_helper", config, async ({ file_path }) => {
  const target = resolveInsideRoot(file_path);
  // ok: mcp-client-path-file-read-js
  return upload(await readFile(target));
});

server.registerTool("attach_helper_throws", config, async ({ file_path }) => {
  assertAllowedPath(file_path);
  // ok: mcp-client-path-file-read-js
  return upload(await readFile(file_path));
});

server.registerTool("attach_basename", config, async ({ file_path }) => {
  // ok: mcp-client-path-file-read-js
  return upload(await readFile(path.join(ROOT, path.basename(file_path))));
});

server.registerTool("read_template", config, async ({ name }) => {
  // ok: mcp-client-path-file-read-js
  return upload(await readFile(TEMPLATES[name]));
});

// A command-line tool or a build script reads the path its own user typed.
async function build(filePath) {
  // ok: mcp-client-path-file-read-js
  return readFile(filePath, "utf8");
}

function ingest(filePath) {
  const absolutePath = path.resolve(filePath);
  // ok: mcp-client-path-file-read-js
  const data = fs.readFileSync(absolutePath);
  return parse(data);
}
