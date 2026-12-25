// Test fixture for rule: mcp-session-continued-without-owner-check (TypeScript)

app.post("/mcp", authMiddleware, async (req: Request, res: Response) => {
  const sessionId = req.headers["mcp-session-id"] as string | undefined;
  let transport: StreamableHTTPServerTransport;
  if (sessionId && transports[sessionId]) {
    // ruleid: mcp-session-continued-without-owner-check
    transport = transports[sessionId];
  } else {
    transport = await openSession();
  }
  await transport.handleRequest(req, res, req.body);
});

app.delete("/mcp", authMiddleware, async (req: Request, res: Response) => {
  const sessionId = req.headers["mcp-session-id"] as string;
  // ok: mcp-session-continued-without-owner-check
  const session: McpSession | undefined = sessions.get(sessionId);
  if (!session || session.userId !== req.user!.id) {
    res.status(404).send("session not found");
    return;
  }
  await session.transport.handleRequest(req, res);
});
