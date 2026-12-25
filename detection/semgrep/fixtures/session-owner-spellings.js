// Test fixture for rule: mcp-session-continued-without-owner-check
//
// One case for each form of comparing the caller with the owner of the session:
// what is compared, in which order, before or after the lookup, and how the
// request is refused. The last three hold no owner to compare with.

app.post("/owner-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (session.owner !== req.auth.clientId) return res.status(404).end();
  await session.transport.handleRequest(req, res);
});

app.post("/owner-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (session.owner !== req.auth.clientId) {
    audit(sessionId);
    return res.status(404).end();
  }
  await session.transport.handleRequest(req, res);
});

app.post("/owner-throws", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (session.owner !== req.auth.clientId) throw new NotFound("session");
  await session.transport.handleRequest(req, res);
});

app.post("/owner-throws-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (session.owner !== req.auth.clientId) {
    audit(sessionId);
    throw new NotFound("session");
  }
  await session.transport.handleRequest(req, res);
});

app.post("/owner-second-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (req.auth.clientId !== session.owner) return res.status(404).end();
  await session.transport.handleRequest(req, res);
});

app.post("/owner-second-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (req.auth.clientId !== session.owner) {
    audit(sessionId);
    return res.status(404).end();
  }
  await session.transport.handleRequest(req, res);
});

app.post("/owner-second-throws", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (req.auth.clientId !== session.owner) throw new NotFound("session");
  await session.transport.handleRequest(req, res);
});

app.post("/owner-second-throws-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (req.auth.clientId !== session.owner) {
    audit(sessionId);
    throw new NotFound("session");
  }
  await session.transport.handleRequest(req, res);
});

app.post("/owner-optional-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (session?.owner !== req.auth.clientId) return res.status(404).end();
  await session.transport.handleRequest(req, res);
});

app.post("/owner-optional-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (session?.owner !== req.auth.clientId) {
    audit(sessionId);
    return res.status(404).end();
  }
  await session.transport.handleRequest(req, res);
});

app.post("/owner-optional-throws", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (session?.owner !== req.auth.clientId) throw new NotFound("session");
  await session.transport.handleRequest(req, res);
});

app.post("/owner-optional-throws-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (session?.owner !== req.auth.clientId) {
    audit(sessionId);
    throw new NotFound("session");
  }
  await session.transport.handleRequest(req, res);
});

app.post("/helper-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (!ownedBy(session, req.auth)) return res.status(404).end();
  await session.transport.handleRequest(req, res);
});

app.post("/helper-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (!ownedBy(session, req.auth)) {
    audit(sessionId);
    return res.status(404).end();
  }
  await session.transport.handleRequest(req, res);
});

app.post("/helper-throws", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (!ownedBy(session, req.auth)) throw new NotFound("session");
  await session.transport.handleRequest(req, res);
});

app.post("/helper-throws-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (!ownedBy(session, req.auth)) {
    audit(sessionId);
    throw new NotFound("session");
  }
  await session.transport.handleRequest(req, res);
});

app.post("/helper-owner-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (!sameUser(session.owner, req.auth)) return res.status(404).end();
  await session.transport.handleRequest(req, res);
});

app.post("/helper-owner-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (!sameUser(session.owner, req.auth)) {
    audit(sessionId);
    return res.status(404).end();
  }
  await session.transport.handleRequest(req, res);
});

app.post("/helper-owner-throws", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (!sameUser(session.owner, req.auth)) throw new NotFound("session");
  await session.transport.handleRequest(req, res);
});

app.post("/helper-owner-throws-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (!sameUser(session.owner, req.auth)) {
    audit(sessionId);
    throw new NotFound("session");
  }
  await session.transport.handleRequest(req, res);
});

app.post("/variable-optional-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  const foreign = session?.owner?.userId !== req.auth.userId;
  if (foreign) return res.status(404).end();
  await session.transport.handleRequest(req, res);
});

app.post("/variable-optional-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  const foreign = session?.owner?.userId !== req.auth.userId;
  if (foreign) {
    audit(sessionId);
    return res.status(404).end();
  }
  await session.transport.handleRequest(req, res);
});

app.post("/variable-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  const foreign = session.owner !== req.auth.clientId;
  if (foreign) return res.status(404).end();
  await session.transport.handleRequest(req, res);
});

app.post("/variable-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  const foreign = session.owner !== req.auth.clientId;
  if (foreign) {
    audit(sessionId);
    return res.status(404).end();
  }
  await session.transport.handleRequest(req, res);
});

app.post("/table-first-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  if (owners[sessionId] !== req.auth.clientId) return res.status(404).end();
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  await session.transport.handleRequest(req, res);
});

app.post("/table-after-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (owners[sessionId] !== req.auth.clientId) return res.status(404).end();
  await session.transport.handleRequest(req, res);
});

app.post("/table-first-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  if (owners[sessionId] !== req.auth.clientId) {
    audit(sessionId);
    return res.status(404).end();
  }
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  await session.transport.handleRequest(req, res);
});

app.post("/table-after-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (owners[sessionId] !== req.auth.clientId) {
    audit(sessionId);
    return res.status(404).end();
  }
  await session.transport.handleRequest(req, res);
});

app.post("/table-second-first-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  if (req.auth.clientId !== owners[sessionId]) return res.status(404).end();
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  await session.transport.handleRequest(req, res);
});

app.post("/table-second-after-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (req.auth.clientId !== owners[sessionId]) return res.status(404).end();
  await session.transport.handleRequest(req, res);
});

app.post("/table-second-first-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  if (req.auth.clientId !== owners[sessionId]) {
    audit(sessionId);
    return res.status(404).end();
  }
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  await session.transport.handleRequest(req, res);
});

app.post("/table-second-after-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (req.auth.clientId !== owners[sessionId]) {
    audit(sessionId);
    return res.status(404).end();
  }
  await session.transport.handleRequest(req, res);
});

app.post("/map-first-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  if (owners.get(sessionId) !== req.auth.clientId) return res.status(404).end();
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  await session.transport.handleRequest(req, res);
});

app.post("/map-after-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (owners.get(sessionId) !== req.auth.clientId) return res.status(404).end();
  await session.transport.handleRequest(req, res);
});

app.post("/map-first-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  if (owners.get(sessionId) !== req.auth.clientId) {
    audit(sessionId);
    return res.status(404).end();
  }
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  await session.transport.handleRequest(req, res);
});

app.post("/map-after-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (owners.get(sessionId) !== req.auth.clientId) {
    audit(sessionId);
    return res.status(404).end();
  }
  await session.transport.handleRequest(req, res);
});

app.post("/map-second-first-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  if (req.auth.clientId !== owners.get(sessionId)) return res.status(404).end();
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  await session.transport.handleRequest(req, res);
});

app.post("/map-second-after-returns", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (req.auth.clientId !== owners.get(sessionId)) return res.status(404).end();
  await session.transport.handleRequest(req, res);
});

app.post("/map-second-first-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  if (req.auth.clientId !== owners.get(sessionId)) {
    audit(sessionId);
    return res.status(404).end();
  }
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  await session.transport.handleRequest(req, res);
});

app.post("/map-second-after-returns-in-a-block", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  if (req.auth.clientId !== owners.get(sessionId)) {
    audit(sessionId);
    return res.status(404).end();
  }
  await session.transport.handleRequest(req, res);
});

app.post("/another-header", requireBearerAuth({ verifier }), async (req, res) => {
  const sessionId = req.headers["x-chat-session"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  await session.transport.handleRequest(req, res);
});

app.post("/nobody-asked", express.json(), async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  await session.transport.handleRequest(req, res);
});

// ruleid: mcp-http-endpoint-without-authentication
app.post("/nobody-asked-body", async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  const body = await readBody(req);
  // ok: mcp-session-continued-without-owner-check
  const session = sessions.get(sessionId);
  await session.transport.handleRequest(req, res);
});
