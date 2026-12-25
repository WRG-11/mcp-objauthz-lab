// Test fixture for rules: mcp-write-parent-from-client-argument,
// mcp-resource-uri-variable-used-as-scope
//
// The fixed form of S6 and S8: the scope is the session's own value held in a
// local variable. Both rules read that local as caller input and warned about
// the corrected code.

async function fixedCreateFromLocal({ token, org_id, title }) {
  const session = resolveSession(token);
  const targetOrgId = session.orgId;
  // ok: mcp-write-parent-from-client-argument
  return ok(store.createNote({ orgId: targetOrgId, title }));
}

async function fixedCreateFromDestructured({ token, title }) {
  const { orgId } = await resolveSession(token);
  // ok: mcp-write-parent-from-client-argument
  return ok(await store.createNote({ orgId, title }));
}

async function vulnCreateFromLocal({ token, org_id, title }) {
  const session = resolveSession(token);
  const targetOrgId = org_id;
  // ruleid: mcp-write-parent-from-client-argument
  return ok(store.createNote({ orgId: targetOrgId, title }));
}

async function vulnCreateReassigned({ token, org_id, title }) {
  const session = resolveSession(token);
  let targetOrgId = session.orgId;
  if (org_id) targetOrgId = org_id;
  // ruleid: mcp-write-parent-from-client-argument
  return ok(store.createNote({ orgId: targetOrgId, title }));
}

async function vulnCreateFromArgsObject({ token, args, title }) {
  const session = resolveSession(token);
  const targetOrgId = args.orgId;
  // ruleid: mcp-write-parent-from-client-argument
  return ok(store.createNote({ orgId: targetOrgId, title }));
}

async function vulnCreateDestructuredArgs(request) {
  const { orgId, title } = request.params.arguments;
  // ruleid: mcp-write-parent-from-client-argument
  return ok(await store.createNote({ orgId, title }));
}

server.registerResource("note", template, {}, async (uri, { token, orgId, noteId }) => {
  const session = resolveSession(token);
  const scope = session.orgId;
  // ok: mcp-resource-uri-variable-used-as-scope
  const note = store.findNoteBy({ id: noteId, orgId: scope });
  return { contents: [{ uri: uri.href, text: JSON.stringify(note) }] };
});

server.registerResource("note", template, {}, async (uri, { token, orgId, noteId }) => {
  const session = resolveSession(token);
  const scope = orgId;
  // ruleid: mcp-resource-uri-variable-used-as-scope
  const note = store.findNoteBy({ id: noteId, orgId: scope });
  return { contents: [{ uri: uri.href, text: JSON.stringify(note) }] };
});

server.registerResource("note", template, {}, async (uri, { token, orgId, noteId }) => {
  const session = resolveSession(token);
  let scope = session.orgId;
  if (orgId) scope = orgId;
  // ruleid: mcp-resource-uri-variable-used-as-scope
  const note = store.findNoteBy({ id: noteId, orgId: scope });
  return { contents: [{ uri: uri.href, text: JSON.stringify(note) }] };
});
