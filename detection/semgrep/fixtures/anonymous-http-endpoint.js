// Test fixture for rule: mcp-http-endpoint-without-authentication
//
// S16: the handler that passes a request to the MCP transport is the last place
// where the server can ask who is calling. Each file-level setup sits in its own
// function, because one app-wide middleware would cover every route below it.

function vulnPlainHttpServer() {
  // ruleid: mcp-http-endpoint-without-authentication
  createServer(async (req, res) => {
    const body = await readBody(req);
    await transport.handleRequest(req, res, body);
  }).listen(port, "0.0.0.0");
}

function vulnExpressRoute() {
  const app = express();
  app.use(express.json());
  // ruleid: mcp-http-endpoint-without-authentication
  app.post("/mcp", async (req, res) => {
    // No authentication here: a comment that says so is not a check.
    const transport = transports[req.headers["mcp-session-id"]];
    try {
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      res.status(500).end();
    }
  });
  app.listen(port);
}

function vulnSseMessages() {
  const app = express();
  // ruleid: mcp-http-endpoint-without-authentication
  app.post("/messages", async (req, res) => {
    const transport = transports[req.query.sessionId];
    if (transport) {
      await transport.handlePostMessage(req, res);
    }
  });
}

function vulnFastifyRaw() {
  // ruleid: mcp-http-endpoint-without-authentication
  fastify.post("/mcp", async (request, reply) => {
    await transport.handleRequest(request.raw, reply.raw, request.body);
  });
}

function vulnCorsIsNotAuthentication() {
  const app = express();
  app.use(cors({ origin: "*" }));
  // ruleid: mcp-http-endpoint-without-authentication
  app.all("/mcp", (req, res) => {
    if (req.headers.origin !== ALLOWED) console.warn("unexpected origin");
    return transport.handleRequest(req, res, req.body);
  });
}

function okHeaderCheckedInHandler() {
  // ok: mcp-http-endpoint-without-authentication
  createServer(async (req, res) => {
    if (req.headers.authorization !== `Bearer ${KEY}`) {
      res.writeHead(401).end();
      return;
    }
    await transport.handleRequest(req, res);
  });
}

function okCheckedInsideTry() {
  const app = express();
  // ok: mcp-http-endpoint-without-authentication
  app.post("/mcp", async (req, res) => {
    try {
      const token = req.header("authorization");
      if (!valid(token)) return res.status(401).end();
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      res.status(500).end();
    }
  });
}

function okHelper() {
  // ok: mcp-http-endpoint-without-authentication
  fastify.post("/mcp", async (request, reply) => {
    const caller = await authenticate(request);
    if (!caller) return reply.code(401).send();
    await transport.handleRequest(request.raw, reply.raw, request.body);
  });
}

function okRouteMiddleware() {
  const app = express();
  // ok: mcp-http-endpoint-without-authentication
  app.post("/mcp", requireBearerAuth({ verifier }), async (req, res) => {
    await transport.handleRequest(req, res, req.body);
  });
}

function okAppMiddleware() {
  const app = express();
  app.use("/mcp", requireBearerAuth({ verifier }));
  // ok: mcp-http-endpoint-without-authentication
  app.post("/mcp", async (req, res) => {
    await transport.handleRequest(req, res, req.body);
  });
}

function okFastifyHook() {
  fastify.addHook("onRequest", authenticate);
  // ok: mcp-http-endpoint-without-authentication
  fastify.post("/mcp", async (request, reply) => {
    await transport.handleRequest(request.raw, reply.raw, request.body);
  });
}

function okLoopbackOnly() {
  const app = express();
  // ok: mcp-http-endpoint-without-authentication
  app.post("/mcp", async (req, res) => {
    await transport.handleRequest(req, res, req.body);
  });
  app.listen(port, "127.0.0.1");
}

function okNotAnMcpTransport() {
  const app = express();
  // ok: mcp-http-endpoint-without-authentication
  app.get("/health", async (req, res) => {
    await router.handleRequest(req, res);
  });
}

function okLoopbackPlainServer() {
  // ok: mcp-http-endpoint-without-authentication
  const server = createServer(async (req, res) => {
    await transport.handleRequest(req, res);
  });
  server.listen(port, "127.0.0.1", () => console.error("up"));
}

function okLoopbackChained() {
  // ok: mcp-http-endpoint-without-authentication
  http.createServer(async (req, res) => {
    await transport.handleRequest(req, res);
  }).listen(port, "localhost");
}

function vulnHostFromTheEnvironment() {
  // ruleid: mcp-http-endpoint-without-authentication
  const server = http.createServer(async (req, res) => {
    await transport.handleRequest(req, res);
  });
  server.listen(port, process.env.HOST ?? "127.0.0.1");
}

function okRefusesUnderAnyHelperName() {
  // ok: mcp-http-endpoint-without-authentication
  createServer(async (req, res) => {
    if (!knownCaller(req)) {
      res.writeHead(401, { "www-authenticate": "Bearer" }).end();
      return;
    }
    await transport.handleRequest(req, res);
  });
}

function okRefusesWithAStatusCall() {
  const app = express();
  // ok: mcp-http-endpoint-without-authentication
  app.post("/mcp", async (req, res) => {
    if (!knownCaller(req)) return res.status(401).end();
    await transport.handleRequest(req, res, req.body);
  });
}

function vulnRefusesForAnotherReason() {
  const app = express();
  // ruleid: mcp-http-endpoint-without-authentication
  app.post("/mcp", async (req, res) => {
    if (!req.body) return res.status(400).end();
    await transport.handleRequest(req, res, req.body);
  });
}

function vulnTheWordAuthInAnArgument() {
  const app = express();
  app.use(cors({ origin: AUTH_APP_URL }));
  // ruleid: mcp-http-endpoint-without-authentication
  app.post("/mcp", async (req, res) => {
    counter("mcp.auth.none").add(1);
    await transport.handleRequest(req, res, req.body);
  });
}
