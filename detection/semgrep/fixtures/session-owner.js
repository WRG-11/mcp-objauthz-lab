// Test fixture for rule: mcp-session-continued-without-owner-check
//
// S18: the server knows who is calling and finds the MCP session by the id in
// the header, but never compares the two. A server that authenticates nobody has
// no owner to compare with; that is S16's finding, not this one.

app.post("/bracket", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ruleid: mcp-session-continued-without-owner-check
  const transport = transports[sessionId];
  await transport.handleRequest(req, res, req.body);
});

app.post("/map", async (req, res) => {
  const caller = await authenticate(req);
  if (!caller) return res.status(401).end();
  const sessionId = req.header("mcp-session-id");
  if (sessionId) {
    // ruleid: mcp-session-continued-without-owner-check
    const session = sessions.get(sessionId);
    if (!session) return res.status(404).end();
    session.lastSeen = Date.now();
    return session.transport.handleRequest(req, res, req.body);
  }
  return openSession(caller, req, res);
});

export async function fetchHandler(request) {
  const token = request.headers.get("authorization");
  if (!valid(token)) return new Response(null, { status: 401 });
  const id = request.headers.get("mcp-session-id");
  // ruleid: mcp-session-continued-without-owner-check
  const session = sessions.get(id);
  return session.transport.handleRequest(request);
}

app.post("/logs-only", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ruleid: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (session.owner !== req.auth.clientId) console.warn("session of another client");
  await session.transport.handleRequest(req, res, req.body);
});

app.post("/compared", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (!session || session.owner !== req.auth.clientId) return res.status(404).end();
  await session.transport.handleRequest(req, res, req.body);
});

app.post("/compared-block", async (req, res) => {
  const caller = await authenticate(req);
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (session.owner !== caller.id) {
    res.status(404).end();
    return;
  }
  await session.transport.handleRequest(req, res, req.body);
});

app.post("/helper", async (req, res) => {
  const caller = await authenticate(req);
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (!session || !sessionOwns(session, caller)) return res.status(404).end();
  await session.transport.handleRequest(req, res, req.body);
});

export async function fetchHandlerCompared(request) {
  const rawKey = extractBearerToken(request);
  const id = request.headers.get("mcp-session-id");
  if (id) {
    // ok: mcp-session-continued-without-owner-check
    const session = sessions.get(id);
    if (!session) return new Response(null, { status: 404 });
    if (!keysMatch(rawKey, session.rawKey)) return new Response(null, { status: 401 });
    return session.transport.handleRequest(request);
  }
}

app.post("/compared-in-a-variable", async (req, res) => {
  const caller = await authenticate(req);
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  const foreign = session?.owner?.userId !== caller.userId;
  if (!session || foreign) return res.status(404).end();
  await session.transport.handleRequest(req, res, req.body);
});

app.post("/keyed-by-owner", async (req, res) => {
  const caller = await authenticate(req);
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(`${caller.id}:${sessionId}`);
  await session.transport.handleRequest(req, res, req.body);
});

app.post("/anonymous-server", async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const transport = transports[sessionId];
  await transport.handleRequest(req, res, req.body);
});

app.get("/session-info", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  res.json({ known: Boolean(session) });
});

app.post("/optional-chaining", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (session?.owner !== req.auth.clientId) return res.status(404).end();
  await session.transport.handleRequest(req, res, req.body);
});

app.post("/owner-table-first", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  if (owners[sessionId] !== req.auth.clientId) return res.status(404).end();
  // ok: mcp-session-continued-without-owner-check
  const transport = transports[sessionId];
  await transport.handleRequest(req, res, req.body);
});

app.post("/owner-table-after", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const transport = transports.get(sessionId);
  if (req.auth.clientId !== owners.get(sessionId)) {
    res.status(404).end();
    return;
  }
  await transport.handleRequest(req, res, req.body);
});

app.post("/throws", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (req.auth.clientId !== session.owner) throw new NotFound("session");
  await session.transport.handleRequest(req, res, req.body);
});
