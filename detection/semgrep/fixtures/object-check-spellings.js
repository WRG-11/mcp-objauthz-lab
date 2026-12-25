// Test fixture for rule: mcp-missing-object-authz-check
//
// One case for each form the rule names: how the record is read, how it leaves,
// and which call counts as the check. Without its case a form can be deleted from
// the rule and every other fixture still passes.

function vulnDeletedLater(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  store.deleteNote(note.id, { hard: true });
}

async function vulnAwaitedRead(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  store.deleteNote(note.id, { hard: true });
}

async function vulnAwaitedDelete(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  await store.deleteNote(note.id, { hard: true });
}

async function vulnBothAwaited(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  await store.deleteNote(note.id, { hard: true });
}

async function vulnDeleteResultKept(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  const done = await store.deleteNote(note.id, { hard: true });
  audit(done);
}

async function vulnBothAwaitedResultKept(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  const done = await store.deleteNote(note.id, { hard: true });
  audit(done);
}

function vulnDeleteReturned(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  return respond(store.deleteNote(note.id, { hard: true }));
}

async function vulnAwaitedReadDeleteReturned(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  return respond(store.deleteNote(note.id, { hard: true }));
}

function vulnDumpReturned(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  return note.toJSON();
}

function vulnRecordReturned(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  return note;
}

function vulnBodyBuiltFirst(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  const text = JSON.stringify(note);
  return { content: [{ type: "text", text }] };
}

function vulnBodyBuiltFirstNamed(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  const body = JSON.stringify(note);
  return { content: [{ type: "text", text: body }] };
}

function vulnSessionUnderAnotherName(args) {
  const me = resolveSession(args.token);
  audit(me.userId);
  // ruleid: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  return ok(note);
}

function vulnIdOfTheCallerInALocal(args) {
  const session = resolveSession(args.token);
  const id = args.id;
  // ruleid: mcp-missing-object-authz-check
  const note = store.getNote(id);
  return ok(note);
}

function vulnLastOpenedNote(args) {
  const session = resolveSession(args.token);
  const id = session.lastNoteId;
  // ruleid: mcp-missing-object-authz-check
  const note = store.getNote(id);
  return ok(note);
}

function vulnFilterWithoutATenant(args) {
  const session = resolveSession(args.token);
  const locale = session.locale;
  // ruleid: mcp-missing-object-authz-check
  const note = store.findNote({ id: args.id, locale: locale });
  return ok(note);
}

function vulnConditionIsNoCheck(args) {
  const session = resolveSession(args.token);
  // ruleid: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  if (isArchived(note)) {
    return ok(note);
  }
}

function okNoteOnlyTouched(args) {
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  store.touch(note.id);
}

function okViewRecorded(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  store.record(note.id, "viewed");
}

function okNoSessionInSight(args) {
  const started = clock();
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  return respond(note);
}

function okOnlyASummary(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  return wordCount(note);
}

function okOnlyItsAge(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  return note.ageInDays();
}

function okOnlyWhetherItExists(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  return { found: note !== undefined };
}

function okScopedFilter(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = store.findNote({ id: args.id, orgId: session.orgId });
  return ok(note);
}

function okScopedWhereFromALocal(args) {
  const session = resolveSession(args.token);
  const org = session.orgId;
  // ok: mcp-missing-object-authz-check
  const note = db.findFirst({ where: { id: args.id, orgId: org } });
  return ok(note);
}

async function okAwaitedPredicate(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  if (await canRead(session, note)) {
    return ok(note);
  }
}

async function okAdminRoleFirst(args) {
  const session = resolveSession(args.token);
  await requireAdminRole(session);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  return ok(note);
}

function okPermissionForThisIdFirst(args) {
  const session = resolveSession(args.token);
  const noteId = args.id;
  assertNoteAccess(session, noteId);
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(noteId);
  return ok(note);
}

async function okAwaitedPermissionForThisIdFirst(args) {
  const session = resolveSession(args.token);
  const noteId = args.id;
  await assertNoteAccess(session, noteId);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(noteId);
  return ok(note);
}

async function ok_requireOrgAccess_awaited(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  await requireOrgAccess(session, note);
  return ok(note);
}

async function ok_require_org_access_awaited(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  await require_org_access(session, note);
  return ok(note);
}

async function ok_requireOwnership_awaited(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  await requireOwnership(session, note);
  return ok(note);
}

async function ok_require_ownership_awaited(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  await require_ownership(session, note);
  return ok(note);
}

function ok_requireAccess(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  requireAccess(session, note);
  return ok(note);
}

async function ok_requireAccess_awaited(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  await requireAccess(session, note);
  return ok(note);
}

function ok_require_access(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  require_access(session, note);
  return ok(note);
}

async function ok_require_access_awaited(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  await require_access(session, note);
  return ok(note);
}

function ok_checkAccess(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  checkAccess(session, note);
  return ok(note);
}

async function ok_checkAccess_awaited(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  await checkAccess(session, note);
  return ok(note);
}

function ok_check_access(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  check_access(session, note);
  return ok(note);
}

async function ok_check_access_awaited(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  await check_access(session, note);
  return ok(note);
}

function ok_checkOwnership(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  checkOwnership(session, note);
  return ok(note);
}

async function ok_checkOwnership_awaited(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  await checkOwnership(session, note);
  return ok(note);
}

function ok_check_ownership(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  check_ownership(session, note);
  return ok(note);
}

async function ok_check_ownership_awaited(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  await check_ownership(session, note);
  return ok(note);
}

function ok_assertOwner(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  assertOwner(session, note);
  return ok(note);
}

async function ok_assertOwner_awaited(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  await assertOwner(session, note);
  return ok(note);
}

function ok_assert_owner(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = store.getNote(args.id);
  assert_owner(session, note);
  return ok(note);
}

async function ok_assert_owner_awaited(args) {
  const session = resolveSession(args.token);
  // ok: mcp-missing-object-authz-check
  const note = await store.getNote(args.id);
  await assert_owner(session, note);
  return ok(note);
}
