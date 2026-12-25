// Test fixture for rule: mcp-admin-named-tool-missing-role-check

server.registerTool(
  // ruleid: mcp-admin-named-tool-missing-role-check
  "note_admin_get",
  { inputSchema: { token: z.string(), id: z.string() } },
  guard(async ({ token, id }) => {
    const session = resolveSession(store, token);
    const note = store.getNote(id);
    return ok(note);
  }),
);

server.registerTool(
  // ok: mcp-admin-named-tool-missing-role-check
  "note_admin_get",
  { inputSchema: { token: z.string(), id: z.string() } },
  guard(async ({ token, id }) => {
    const session = resolveSession(store, token);
    requireAdminRole(session);
    const note = store.getNote(id);
    return ok(note);
  }),
);

// The older server.tool API registers a handler without the guard() wrapper.
server.tool(
  // ruleid: mcp-admin-named-tool-missing-role-check
  "tasks_admin_list",
  { token: z.string() },
  async ({ token }) => {
    return ok(store.listAllTasks());
  },
);

server.tool(
  // ruleid: mcp-admin-named-tool-missing-role-check
  "tasks_admin_count",
  async () => {
    return ok(store.listAllTasks());
  },
);

server.tool(
  // ruleid: mcp-admin-named-tool-missing-role-check
  "tasks_admin_export",
  "Export every task.",
  { token: z.string() },
  async ({ token }) => {
    return ok(store.listAllTasks());
  },
);

server.tool(
  // ok: mcp-admin-named-tool-missing-role-check
  "tasks_admin_requireed",
  { token: z.string() },
  async ({ token }) => {
    const session = resolveSession(store, token);
    requireAdminRole(session);
    return ok(store.listAllTasks());
  },
);

server.tool(
  // ok: mcp-admin-named-tool-missing-role-check
  "tasks_admin_checked",
  { token: z.string() },
  async ({ token }) => {
    const session = resolveSession(store, token);
    checkAdminRole(session);
    return ok(store.listAllTasks());
  },
);

server.tool(
  // ok: mcp-admin-named-tool-missing-role-check
  "tasks_admin_asserted",
  { token: z.string() },
  async ({ token }) => {
    const session = resolveSession(store, token);
    assertAdminRole(session);
    return ok(store.listAllTasks());
  },
);
