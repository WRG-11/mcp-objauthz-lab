// Test fixture for rule: mcp-client-path-file-read-js
//
// Every way a handler can receive the path, and every read by its bare name. The
// file imports nothing on purpose: with an import, `readFile` is also `fs.readFile`
// to Semgrep, and the bare form is never the one that matches.

server.registerTool("argument_registerTool_async", config, async ({ file_path }) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(readFile(file_path));
});

server.registerTool("renamed_registerTool_async", config, async ({ path: wanted }) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(readFile(wanted));
});

server.registerTool("object_registerTool_async", config, async (input) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(readFile(input.file_path));
});

server.tool("argument_tool_async", config, async ({ file_path }) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(readFile(file_path));
});

server.tool("renamed_tool_async", config, async ({ path: wanted }) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(readFile(wanted));
});

server.tool("object_tool_async", config, async (input) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(readFile(input.file_path));
});

server.registerTool("argument_registerTool", config, ({ file_path }) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(readFile(file_path));
});

server.registerTool("renamed_registerTool", config, ({ path: wanted }) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(readFile(wanted));
});

server.registerTool("object_registerTool", config, (input) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(readFile(input.file_path));
});

server.tool("argument_tool", config, ({ file_path }) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(readFile(file_path));
});

server.tool("renamed_tool", config, ({ path: wanted }) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(readFile(wanted));
});

server.tool("object_tool", config, (input) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(readFile(input.file_path));
});

server.registerTool("read_sync", config, async ({ file_path }) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(readFileSync(file_path));
});

server.registerTool("read_stream", config, async ({ file_path }) => {
  // ruleid: mcp-client-path-file-read-js
  return upload(createReadStream(file_path));
});

server.registerTool("help", config, async ({ locale }) => {
  // ok: mcp-client-path-file-read-js
  return upload(readFile(helpFileFor(locale)));
});

async function vulnResolvedOutsideATool(filePath) {
  const absolute = path.resolve(filePath);
  // ruleid: mcp-client-path-file-read-js
  const data = await fs.readFile(absolute);
  return upload(data);
}

server.registerTool("refused_in_a_block", config, async ({ file_path }) => {
  const target = resolve(ROOT, file_path);
  if (!target.startsWith(ROOT + sep)) {
    audit(file_path);
    throw new Error("outside the root");
  }
  // ok: mcp-client-path-file-read-js
  return upload(readFile(target));
});

server.registerTool("refused_with_an_answer", config, async ({ file_path }) => {
  const target = resolve(ROOT, file_path);
  if (!target.startsWith(ROOT + sep)) return fail("outside the root");
  // ok: mcp-client-path-file-read-js
  return upload(readFile(target));
});

server.registerTool("refused_with_an_answer_in_a_block", config, async ({ file_path }) => {
  const target = resolve(ROOT, file_path);
  if (!target.startsWith(ROOT + sep)) {
    audit(file_path);
    return fail("outside the root");
  }
  // ok: mcp-client-path-file-read-js
  return upload(readFile(target));
});
