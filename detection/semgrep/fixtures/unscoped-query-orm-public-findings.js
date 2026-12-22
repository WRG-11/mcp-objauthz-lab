// Test fixtures for rule: mcp-unscoped-query-object-fetch
//
// ORM shapes taken from publicly disclosed, fixed findings. The code is written
// from scratch: table, field and function names are invented, and only the
// shape of the query matches the report linked above each pair. Every bug shape
// has a bound twin that must stay silent.

// Drizzle: a relational read whose single `eq` binds the row id and nothing else.
// Source: https://github.com/dittofeed/dittofeed/issues/1842
async function renderDocumentVuln({ documentId }) {
  // ruleid: mcp-unscoped-query-object-fetch
  return db.query.documents.findFirst({ where: eq(documents.id, documentId) });
}

async function renderDocumentSafe({ documentId, workspaceId }) {
  // ok: mcp-unscoped-query-object-fetch
  return db.query.documents.findFirst({
    where: and(eq(documents.id, documentId), eq(documents.workspaceId, workspaceId)),
  });
}

// Prisma: the branch taken when no user is attached looks a space up by its slug.
// Source: https://github.com/Mintplex-Labs/anything-llm/security/advisories/GHSA-h349-hp2v-8rhw
async function openSpaceVuln({ slug }) {
  // ruleid: mcp-unscoped-query-object-fetch
  return prisma.spaces.findFirst({ where: { slug } });
}

async function openSpaceSafe({ slug, userId }) {
  // ok: mcp-unscoped-query-object-fetch
  return prisma.spaces.findFirst({ where: { slug, userId } });
}

// The fixed form of the same lookup in code whose columns are snake_case: the
// keys bind the row to its space and its user, so this must stay silent.
async function openThreadSafe({ spaceId, userId, threadSlug }) {
  // ok: mcp-unscoped-query-object-fetch
  return prisma.threads.findFirst({ where: { workspace_id: spaceId, slug: threadSlug, user_id: userId } });
}

// Model wrapper over Prisma: a batch delete bound only to the ids the caller sent.
// Source: https://github.com/Mintplex-Labs/anything-llm/security/advisories/GHSA-p5rf-8p88-979c
async function discardUploadsVuln({ uploadIds }) {
  // ruleid: mcp-unscoped-query-object-fetch
  return uploadStore.delete({ id: { in: uploadIds } });
}

async function discardUploadsSafe({ uploadIds, userId }) {
  // ok: mcp-unscoped-query-object-fetch
  return uploadStore.delete({ id: { in: uploadIds }, userId });
}

// Prisma: a write keyed on the primary key alone, so the caller's scope is never
// part of the update.
// Source: https://github.com/Mintplex-Labs/anything-llm/security/advisories/GHSA-p9pc-ccw4-fxc5
async function overwriteNoteVuln({ noteId, content }) {
  // ruleid: mcp-unscoped-query-object-fetch
  return prisma.notes.update({ where: { id: noteId }, data: { content } });
}

async function overwriteNoteSafe({ noteId, content, userId, workspaceId }) {
  // ok: mcp-unscoped-query-object-fetch
  return prisma.notes.update({ where: { id: noteId, userId, workspaceId }, data: { content } });
}
