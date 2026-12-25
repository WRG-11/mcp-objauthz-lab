// Test fixture for rule: mcp-http-endpoint-without-authentication
//
// One case for each form of asking who is calling, with no other sign of a check
// next to it. The file imports nothing, so `createServer` and `http.createServer`
// stay two forms.

function okDot() {
  // ok: mcp-http-endpoint-without-authentication
  createServer(async (req, res) => {
    if (!keys.has(req.headers.authorization)) return res.end();
    await transport.handleRequest(req, res);
  });
}

function okBracket() {
  // ok: mcp-http-endpoint-without-authentication
  createServer(async (req, res) => {
    if (!keys.has(req.headers["authorization"])) return res.end();
    await transport.handleRequest(req, res);
  });
}

function okBracketCapital() {
  // ok: mcp-http-endpoint-without-authentication
  createServer(async (req, res) => {
    if (!keys.has(req.headers["Authorization"])) return res.end();
    await transport.handleRequest(req, res);
  });
}

function okRead() {
  // ok: mcp-http-endpoint-without-authentication
  createServer(async (req, res) => {
    if (!keys.has(req.header("authorization"))) return res.end();
    await transport.handleRequest(req, res);
  });
}

function okReadCapital() {
  // ok: mcp-http-endpoint-without-authentication
  createServer(async (req, res) => {
    if (!keys.has(req.header("Authorization"))) return res.end();
    await transport.handleRequest(req, res);
  });
}

function okSetByAProxy() {
  // ok: mcp-http-endpoint-without-authentication
  createServer(async (req, res) => {
    if (!req.auth) return res.end();
    await transport.handleRequest(req, res);
  });
}

function okHelperOnly() {
  // ok: mcp-http-endpoint-without-authentication
  createServer(async (req, res) => {
    if (!verifyToken(req)) return res.end();
    await transport.handleRequest(req, res);
  });
}

function okCode() {
  // ok: mcp-http-endpoint-without-authentication
  web.post("/mcp", async (req, reply) => {
    if (!knownCaller(req)) return reply.code(401).send();
    await transport.handleRequest(req, reply);
  });
}

function okSendStatus() {
  // ok: mcp-http-endpoint-without-authentication
  web.post("/mcp", async (req, reply) => {
    if (!knownCaller(req)) return reply.sendStatus(401);
    await transport.handleRequest(req, reply);
  });
}

function okNamedModule() {
  // ok: mcp-http-endpoint-without-authentication
  http.createServer(async (req, res) => {
    if (!knownCaller(req)) return res.writeHead(401).end();
    await transport.handleRequest(req, res);
  });
}

function okLoopbackNamedModule() {
  // ok: mcp-http-endpoint-without-authentication
  const server = http.createServer(async (req, res) => {
    await transport.handleRequest(req, res);
  });
  server.listen(port, "127.0.0.1");
}

function okNotARoute() {
  // ok: mcp-http-endpoint-without-authentication
  recorder.on("replay", async (req, res) => {
    await transport.handleRequest(req, res);
  });
}

function okOnlyStatistics() {
  // ok: mcp-http-endpoint-without-authentication
  web.get("/stats", async (req, res) => {
    res.json(transport.statistics());
  });
}

function vulnTransportOfTheSession() {
  // ruleid: mcp-http-endpoint-without-authentication
  web.post("/mcp", async (req, res) => {
    await session.transport.handleRequest(req, res);
  });
}

function vulnTransportOfTheObject() {
  // ruleid: mcp-http-endpoint-without-authentication
  web.post("/mcp", async (req, res) => {
    await this.transport.handlePostMessage(req, res);
  });
}

function vulnTransportFromTheTable() {
  // ruleid: mcp-http-endpoint-without-authentication
  web.post("/mcp", async (req, res) => {
    await transports[req.query.sessionId].handlePostMessage(req, res);
  });
}

function okHelperOfAnObject() {
  // ok: mcp-http-endpoint-without-authentication
  createServer(async (req, res) => {
    if (!guard.verifyToken(req)) return res.end();
    await transport.handleRequest(req, res);
  });
}

function okNoTransportOfTheSession() {
  // ok: mcp-http-endpoint-without-authentication
  web.post("/jobs", async (req, res) => {
    await session.queue.handleRequest(req, res);
  });
}
