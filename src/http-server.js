// Streamable-HTTP entry point for the lab — the transport S10, S11, S16, S18, S20 and S22 need.
//
 // `server.js` (stdio) is the default for local use. This variant runs the SAME
 // tools and store over the MCP streamable-HTTP transport, so a tool call
 // carries the underlying HTTP request's headers in `extra.requestInfo.headers`.
 // That is the surface S10 (note_get_scoped, forwarded-header-as-scope) and
 // S11 (note_create_limited, XFF quota bypass) need; over stdio there is no
 // requestInfo and both silently fall back to the session. S20 (archive_list) reads
 // the caller's archive key from a header as well. S22 compares an MCP tool with a REST
 // route for the same operation, GET /api/notes/<id>/markdown, which only exists here.
 //
 // Run:  node src/http-server.js            (binds 127.0.0.1; PORT defaults to 3010)
 // Set HOST explicitly only when a non-loopback listener is intentional. A client that
 // reaches it by another name than HOST or localhost needs that name in ALLOWED_HOSTS.
 // Toggle S10/S11 (or any scenario) the same way as the stdio server: LAB_S10=fixed LAB_S11=fixed.
 //
 // This is a deliberately minimal server for the lab/PoC — it is
 // NOT a production HTTP-MCP deployment (sessions never expire). For S10 and S11 the
 // teaching content is the header-trust bug inside the tool. For S16 and S18 it is
 // this file: who is calling, and whose session the request continues.

import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { createStore } from "./store.js";
import { registerTools } from "./tools.js";
import { sessionFromHeaders, AuthnError } from "./auth.js";
import { readModes, describeModes } from "./modes.js";
import { hostCheck } from "./host-check.js";
import { createSink, logCalls } from "./call-log.js";
import { applyToolPolicy } from "./tool-policy.js";
import { handleMarkdownRoute } from "./note-markdown.js";

const modes = readModes(process.env);
const port = Number(process.env.PORT ?? 3010);
const host = process.env.HOST ?? "127.0.0.1";
const meantForUs = hostCheck(host, process.env.ALLOWED_HOSTS);

const HERE = dirname(fileURLToPath(import.meta.url));
const { version } = JSON.parse(
  readFileSync(join(HERE, "..", "package.json"), "utf8"),
);

const store = createStore();
const sink = createSink();

// session id -> { transport, owner }: one MCP server per session, one store for all.
// The owner is the caller who opened the session, or null when nobody was named.
const sessions = new Map();

async function openSession(owner) {
  const server = new McpServer({ name: "mcp-objauthz-lab", version });
  const logged = logCalls(server, store, sink, owner);
  applyToolPolicy(server, modes);
  registerTools(server, logged, modes, owner);
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: () => randomUUID(),
    onsessioninitialized: (id) => { sessions.set(id, { transport, owner }); },
    onsessionclosed: (id) => { sessions.delete(id); },
  });
  await server.connect(transport);
  return { transport, owner };
}

const MAX_BODY_BYTES = 1024 * 1024;
const TOO_LARGE = Symbol("body too large");

// Reads the whole request but keeps at most MAX_BODY_BYTES of it in memory.
const readBody = (req) =>
  new Promise((resolve) => {
    const chunks = [];
    let bytes = 0;
    req.on("data", (c) => {
      bytes += c.length;
      if (bytes <= MAX_BODY_BYTES) chunks.push(c);
    });
    req.on("end", () => {
      if (bytes > MAX_BODY_BYTES) return resolve(TOO_LARGE);
      const raw = Buffer.concat(chunks).toString("utf8");
      try {
        resolve(raw ? JSON.parse(raw) : undefined);
      } catch {
        resolve(undefined);
      }
    });
  });

const authenticate = (req) => {
  try {
    return sessionFromHeaders(store, req.headers);
  } catch (err) {
    if (err instanceof AuthnError) return null;
    throw err;
  }
};

const httpServer = createServer(async (req, res) => {
  // Not a scenario: on in every build, before the caller, the body and the session.
  if (!meantForUs(req.headers)) {
    req.resume();
    res.writeHead(403, { "content-type": "text/plain" }).end("host or origin not allowed; see ALLOWED_HOSTS");
    return;
  }
  const caller = authenticate(req);
  // S16: refuse here, for every method, before the body is read or a session opened.
  if (modes.s16 === "fixed" && !caller) {
    req.resume();
    res.writeHead(401, { "www-authenticate": "Bearer", "content-type": "text/plain" }).end("authentication required");
    return;
  }
  // S22: the REST entrance. Everything else is MCP.
  if (handleMarkdownRoute(req, res, store, modes, caller)) return;
  const body = req.method === "POST" ? await readBody(req) : undefined;
  if (body === TOO_LARGE) {
    res.writeHead(413, { "content-type": "text/plain" }).end("request body too large");
    return;
  }

  const sessionId = req.headers["mcp-session-id"];
  if (!sessionId) {
    const { transport } = await openSession(caller);
    await transport.handleRequest(req, res, body);
    return;
  }
  // ← S18 PLANTED BUG: the id finds the session, and nobody asks whose it is.
  const session = sessions.get(sessionId);
  const foreign = modes.s18 === "fixed" && session?.owner?.userId !== caller?.userId; // ← THE FIX
  if (!session || foreign) {
    res.writeHead(404, { "content-type": "text/plain" }).end("session not found");
    return;
  }
  await session.transport.handleRequest(req, res, body);
});

httpServer.listen(port, host, () => {
  console.error(
    `[mcp-objauthz-lab:http] up on ${host}:${httpServer.address().port}  ${describeModes(modes)}`,
  );
});
