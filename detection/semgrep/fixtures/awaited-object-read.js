// Test fixture for rule: mcp-missing-object-authz-check
//
// Real MCP servers read their storage with `await` and answer with the SDK's
// own `{ content: [...] }` object. missing-object-authz-check.js spells the
// same defect without either, so the rule was measured on a shape that
// ordinary servers do not use and stayed silent on the one they do.

async function vulnAwaitedReadHelper({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  // ruleid: mcp-missing-object-authz-check
  return ok(note);
}

async function vulnAwaitedDelete({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  // ruleid: mcp-missing-object-authz-check
  await store.deleteNote(note.id);
  return ok({ deleted: id });
}

async function vulnReturnedUpdate({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  // ruleid: mcp-missing-object-authz-check
  return store.updateNote(note.id);
}

async function vulnContentResponse({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  // ruleid: mcp-missing-object-authz-check
  return { content: [{ type: "text", text: JSON.stringify(note) }] };
}

async function vulnContentResponseSync({ token, id }) {
  const session = resolveSession(token);
  const note = store.getNote(id);
  // ruleid: mcp-missing-object-authz-check
  return { content: [{ type: "text", text: note.body }], isError: false };
}

async function vulnStructuredContent({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.findNote(id);
  // ruleid: mcp-missing-object-authz-check
  return { content: [], structuredContent: note };
}

async function vulnContentInTwoSteps({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  const text = JSON.stringify(note, null, 2);
  // ruleid: mcp-missing-object-authz-check
  return { content: [{ type: "text", text }] };
}

async function vulnUpdateWithPatch({ token, id, title }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  // ruleid: mcp-missing-object-authz-check
  await store.updateNote(note.id, { title });
}

// A tenant key that the caller supplies is not a tenant filter.
async function vulnFilterFromArgs(args) {
  const session = await resolveSession(args.token);
  const note = await store.findNoteBy({ id: args.id, orgId: args.org_id });
  // ruleid: mcp-missing-object-authz-check
  return ok(note);
}

// A check of something else is not a check of the object.
async function vulnUnrelatedCheck({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  if (!canAccess(session, "notes")) throw new Error("no");
  // ruleid: mcp-missing-object-authz-check
  return ok(note);
}

// The result of the check is only logged.
async function vulnCheckOnlyLogged({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  if (!canAccess(session, note)) {
    console.warn("scope mismatch");
  }
  // ruleid: mcp-missing-object-authz-check
  return ok(note);
}

// The helper validates the shape of the object, not the caller's right to it.
async function vulnShapeCheck({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  if (!isValid(note)) throw new Error("broken record");
  // ruleid: mcp-missing-object-authz-check
  return ok(note);
}

async function fixedAwaitedGuard({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  await requireOrgAccess(session, note);
  // ok: mcp-missing-object-authz-check
  return { content: [{ type: "text", text: JSON.stringify(note) }] };
}

async function fixedAwaitedInline({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  if (!note || note.orgId !== session.orgId) throw new Error("not found");
  // ok: mcp-missing-object-authz-check
  return { content: [{ type: "text", text: JSON.stringify(note) }] };
}

async function fixedAwaitedInlineDelete({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  if (note.orgId !== session.orgId) throw new Error("not found");
  // ok: mcp-missing-object-authz-check
  await store.deleteNote(note.id);
}

// The fix solutions/s7.md recommends: the tenant key is inside the query.
async function fixedScopedQuery({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.findNoteBy({ id, orgId: session.orgId });
  // ok: mcp-missing-object-authz-check
  return ok(note);
}

async function fixedScopedQueryLocal({ token, id }) {
  const session = await resolveSession(token);
  const orgId = session.orgId;
  const note = await store.findNoteBy({ id, orgId });
  // ok: mcp-missing-object-authz-check
  return ok(note);
}

async function fixedScopedWhere({ token, id }) {
  const session = await resolveSession(token);
  const note = await db.note.findFirst({ where: { id, orgId: session.orgId } });
  // ok: mcp-missing-object-authz-check
  return { content: [{ type: "text", text: JSON.stringify(note) }] };
}

async function fixedCanAccess({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  if (!note || !canAccess(session, note)) throw new Error("not found");
  // ok: mcp-missing-object-authz-check
  return ok(note);
}

async function fixedCanAccessAwaited({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  if (!(await policy.hasPermission(session, note))) return fail("not found");
  // ok: mcp-missing-object-authz-check
  await store.deleteNote(note.id);
}

async function fixedCanAccessPositive({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  if (canAccess(session, note)) {
    // ok: mcp-missing-object-authz-check
    return ok(note);
  }
  throw new Error("not found");
}

// The caller's own record: the id comes from the session.
async function ownRecord({ token }) {
  const session = await resolveSession(token);
  const user = await store.getUser(session.userId);
  // ok: mcp-missing-object-authz-check
  return ok(user);
}

async function ownRecordLocal({ token }) {
  const session = await resolveSession(token);
  const userId = session.userId;
  const user = await store.getUser(userId);
  // ok: mcp-missing-object-authz-check
  return ok(user);
}

// Not the caller's identity: the session only remembers which note was open.
async function vulnIdFromSessionField({ token }) {
  const session = await resolveSession(token);
  const note = await store.getNote(session.lastNoteId);
  // ruleid: mcp-missing-object-authz-check
  return ok(note);
}

async function vulnIdFromContextParams(ctx) {
  const session = await resolveSession(ctx.params.token);
  const note = await store.getNote(ctx.params.id);
  // ruleid: mcp-missing-object-authz-check
  return ok(note);
}

async function adminTool({ token, id }) {
  const session = await resolveSession(token);
  await requireAdminRole(session);
  const note = await store.getNote(id);
  // ok: mcp-missing-object-authz-check
  return ok(note);
}

// A wrapper around someone else's API holds one credential and no session, so
// there is no tenant boundary in this process to check.
async function apiWrapper({ id }) {
  const client = await createClient();
  const issue = await client.getIssue(id);
  // ok: mcp-missing-object-authz-check
  return { content: [{ type: "text", text: JSON.stringify(issue) }] };
}

async function missingRecordMessage({ token, id }) {
  const session = await resolveSession(token);
  const note = await store.getNote(id);
  if (!note) {
    // ok: mcp-missing-object-authz-check
    return { content: [{ type: "text", text: `No note ${id}` }], isError: true };
  }
  await requireOrgAccess(session, note);
  // ok: mcp-missing-object-authz-check
  return ok(note);
}

// The caller's own rows: the id was taken out of the session two levels down.
async function ownRowsFromNestedSession() {
  const session = await auth();
  const userId = session?.user?.id;
  const rows = await store.findNotes({ where: { userId }, select: { id: true } });
  // ok: mcp-missing-object-authz-check
  return rows;
}

// The same nesting under a request object is the caller's input, not the session.
async function vulnIdFromNestedParams(ctx) {
  const session = await resolveSession(ctx.token);
  const userId = ctx.params.userId;
  const rows = await store.findNotes({ where: { userId } });
  // ruleid: mcp-missing-object-authz-check
  return rows;
}

// A lookup helper. The object is called `user`, which does not make it the caller.
async function userByEmail(email) {
  const user = await db.user.findUnique({ where: { email } });
  // ok: mcp-missing-object-authz-check
  return user;
}

async function vulnUserRead({ token, id }) {
  const caller = await resolveSession(token);
  const user = await db.user.findUnique({ where: { id } });
  // ruleid: mcp-missing-object-authz-check
  return user;
}

async function ownUserFromNestedSession() {
  const session = await auth();
  const id = session?.user?.id;
  const row = await store.getUser(id);
  // ok: mcp-missing-object-authz-check
  return row;
}

// ── no caller, no finding ──────────────────────────────────────────────────
async function queueWorker(runId) {
  const run = await runs.findRunById(runId);
  // ok: mcp-missing-object-authz-check
  await runs.updateRun(run.id, { status: "running" });
}

async function testCleanup(createUser, title) {
  const user = await createUser();
  const course = await courses.findByTitle(title);
  // ok: mcp-missing-object-authz-check
  return course;
}

async function settingsRow({ token }) {
  const session = await resolveSession(token);
  const policy = await db.policy.findUnique({ where: { id: "default" } });
  // ok: mcp-missing-object-authz-check
  return policy;
}

async function ownUserThroughACast(event) {
  const session = await getServerSession(event);
  const user = await db.user.findUnique({ where: { id: (session.user).id } });
  // ok: mcp-missing-object-authz-check
  return user;
}

// ── a permission call above the read ───────────────────────────────────────
async function permissionOnTheObject({ token, noteId }) {
  const user = await resolveUser(token);
  await authz.hasPermission({ user, permission: "read", id: noteId });
  const note = await store.getNote(noteId);
  // ok: mcp-missing-object-authz-check
  return ok(note);
}

async function vulnPermissionWithoutTheObject({ token, noteId }) {
  const user = await resolveUser(token);
  await authz.requirePermission(user.id, "notes:read");
  const note = await store.getNote(noteId);
  // ruleid: mcp-missing-object-authz-check
  return ok(note);
}

async function vulnScopeOfTheKeyOnly({ token, noteId }) {
  const session = await resolveSession(token);
  requireScope(session, "notes:read");
  const note = await store.getNote(noteId);
  // ruleid: mcp-missing-object-authz-check
  return ok(note);
}
