// Test fixture for rule: mcp-tool-returns-stored-secret
//
// S15: the caller may see the record, and one field of it is a secret.
//
// Two-way canary axis: does the result carry the secret, or only whether it is
// set? The cases marked MISSED and FALSE ALARM are known limits.

server.registerTool("integration_get", {}, guard(async ({ token, id }) => {
  const integration = ownIntegration(resolveSession(store, token), id);
  // ruleid: mcp-tool-returns-stored-secret
  return ok({ provider: integration.provider, apiKey: integration.apiKey });
}));

server.registerTool("integration_show", {}, guard(async ({ token, id }) => {
  const integration = ownIntegration(resolveSession(store, token), id);
  // ok: mcp-tool-returns-stored-secret
  return ok({ provider: integration.provider, apiKeySet: Boolean(integration.apiKey) });
}));

server.registerTool("integration_masked", {}, guard(async ({ token, id }) => {
  const integration = ownIntegration(resolveSession(store, token), id);
  // ok: mcp-tool-returns-stored-secret
  return ok({ provider: integration.provider, apiKey: mask(integration.apiKey) });
}));

// The SDK's own result shape, without a helper.
server.tool("webhook_get", "Show a webhook", {}, async ({ id }) => {
  const hook = await hooks.findHook(id);
  // ruleid: mcp-tool-returns-stored-secret
  return { content: [{ type: "text", text: JSON.stringify({ url: hook.url, client_secret: hook.clientSecret }) }] };
});

// Handing the key to a client is using it, not returning it.
server.registerTool("integration_test", {}, async ({ id }) => {
  const integration = await integrations.findIntegration(id);
  // ok: mcp-tool-returns-stored-secret
  const client = createClient({ apiKey: integration.apiKey });
  return ok({ reachable: await client.ping() });
});

// A new key has to be shown once.
server.registerTool("api_key_create", {}, async ({ name }) => {
  const created = await keys.createKey(name);
  // ok: mcp-tool-returns-stored-secret
  return ok({ id: created.id, apiKey: created.apiKey });
});

// FALSE ALARM: the same legitimate tool, under a name the rule does not know.
server.registerTool("api_key_new", {}, async ({ name }) => {
  const created = await keys.createKey(name);
  // ruleid: mcp-tool-returns-stored-secret
  return ok({ id: created.id, apiKey: created.apiKey });
});

// MISSED: the whole row goes out, and no field is named.
server.registerTool("integration_raw", {}, async ({ id }) => {
  const integration = await integrations.findIntegration(id);
  // ok: mcp-tool-returns-stored-secret
  return ok(integration);
});

// Outside a tool registration.
function toClientOptions(integration) {
  // ok: mcp-tool-returns-stored-secret
  return build({ apiKey: integration.apiKey });
}

// One case per field name the rule knows, and per tool name that shows a new key.
server.registerTool("credential_show_secret", {}, async ({ id }) => {
  const row = await credentials.findCredential(id);
  // ruleid: mcp-tool-returns-stored-secret
  return ok({ id: row.id, secret: row.secret });
});
server.registerTool("credential_show_secretkey", {}, async ({ id }) => {
  const row = await credentials.findCredential(id);
  // ruleid: mcp-tool-returns-stored-secret
  return ok({ id: row.id, secretKey: row.secretKey });
});
server.registerTool("credential_show_password", {}, async ({ id }) => {
  const row = await credentials.findCredential(id);
  // ruleid: mcp-tool-returns-stored-secret
  return ok({ id: row.id, password: row.password });
});
server.registerTool("credential_show_privatekey", {}, async ({ id }) => {
  const row = await credentials.findCredential(id);
  // ruleid: mcp-tool-returns-stored-secret
  return ok({ id: row.id, privateKey: row.privateKey });
});
server.registerTool("credential_show_access_token", {}, async ({ id }) => {
  const row = await credentials.findCredential(id);
  // ruleid: mcp-tool-returns-stored-secret
  return ok({ id: row.id, access_token: row.access_token });
});
server.registerTool("credential_show_refreshtoken", {}, async ({ id }) => {
  const row = await credentials.findCredential(id);
  // ruleid: mcp-tool-returns-stored-secret
  return ok({ id: row.id, refreshToken: row.refreshToken });
});
server.registerTool("generate_api_key", {}, async ({ name }) => {
  const made = await keys.generateKey(name);
  // ok: mcp-tool-returns-stored-secret
  return ok({ id: made.id, apiKey: made.apiKey });
});
server.registerTool("rotate_api_key", {}, async ({ name }) => {
  const made = await keys.rotateKey(name);
  // ok: mcp-tool-returns-stored-secret
  return ok({ id: made.id, apiKey: made.apiKey });
});
server.registerTool("issue_api_key", {}, async ({ name }) => {
  const made = await keys.issueKey(name);
  // ok: mcp-tool-returns-stored-secret
  return ok({ id: made.id, apiKey: made.apiKey });
});
server.registerTool("mint_api_key", {}, async ({ name }) => {
  const made = await keys.mintKey(name);
  // ok: mcp-tool-returns-stored-secret
  return ok({ id: made.id, apiKey: made.apiKey });
});
