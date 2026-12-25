function vulnNonNull(app: Express) {
  // ruleid: mcp-http-endpoint-without-authentication
  app.get("/mcp", async (req: Request, res: Response) => {
    const transport = transports.get(sessionId);
    await transport!.handleRequest(req, res);
  });
}

function okTyped(app: Express) {
  // ok: mcp-http-endpoint-without-authentication
  app.get("/mcp", async (req: Request, res: Response): Promise<void> => {
    if (!knownCaller(req)) { res.status(401).end(); return; }
    await transport!.handleRequest(req, res);
  });
}

function vulnNonNullOfTheSession(app: Express) {
  // ruleid: mcp-http-endpoint-without-authentication
  app.get("/sse", async (req: Request, res: Response) => {
    await session.transport!.handleRequest(req, res);
  });
}
