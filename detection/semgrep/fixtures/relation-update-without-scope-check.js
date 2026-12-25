// Fixture for mcp-update-related-object-without-scope-check.
//
// Checking the row being edited does not check the object it is re-attached to:
// a new projectId or assigneeId from the caller needs its own tenant check.

async function moveTask({ token, taskId, projectId }) {
  const session = resolveSession(store, token);
  requireTaskAccess(session, taskId);
  // ruleid: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId } });
}

async function assignTask({ token, taskId, assigneeId }) {
  const session = resolveSession(store, token);
  const task = await tasks.findOneBy({ id: taskId, orgId: session.orgId });
  if (!task) throw new Error("task unavailable");
  // ruleid: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: task.id, orgId: session.orgId }, data: { assigneeId: assigneeId, title: "assigned" } });
}

async function moveManyTasks(input) {
  // ruleid: mcp-update-related-object-without-scope-check
  return prisma.task.updateMany({ where: { orgId: session.orgId }, data: { sprintId: input.sprintId } });
}

async function reparentFromRequest(req) {
  // ruleid: mcp-update-related-object-without-scope-check
  return prisma.folder.update({ where: { id: req.params.id, orgId: req.orgId }, data: { parentId: req.body.parentId } });
}

// Looked up, but not under the caller's tenant: existence is not membership.
async function moveToExisting({ token, taskId, projectId }) {
  const project = await projects.findOneBy({ id: projectId });
  if (!project) throw new Error("project unavailable");
  // ruleid: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId } });
}

// Scoped lookup whose result nothing acts on.
async function moveIgnoringLookup({ token, taskId, projectId }) {
  const session = resolveSession(store, token);
  const project = await projects.findOneBy({ id: projectId, orgId: session.orgId });
  // ruleid: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId } });
}

async function moveTaskChecked({ token, taskId, projectId }) {
  const session = resolveSession(store, token);
  requireProjectAccess(session, projectId);
  // ok: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId } });
}

async function assignTaskChecked(input) {
  const session = resolveSession(store, input.token);
  await assertMember(session, input.assigneeId);
  // ok: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: input.taskId, orgId: session.orgId }, data: { assigneeId: input.assigneeId } });
}

async function moveAfterScopedLookup({ token, taskId, projectId }) {
  const session = resolveSession(store, token);
  const project = await projects.findOneBy({ id: projectId, orgId: session.orgId });
  if (!project) throw new Error("project unavailable");
  // ok: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId } });
}

async function moveAfterScopedFindFirst({ token, taskId, projectId }) {
  const session = resolveSession(store, token);
  const project = await prisma.project.findFirst({ where: { id: projectId, organizationId: session.orgId } });
  if (!project) return fail("project unavailable");
  // ok: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId } });
}

// The value written is the id of the row the server read, not the argument.
async function moveToResolved({ token, taskId, projectId }) {
  const session = resolveSession(store, token);
  const project = await projects.findOneBy({ id: projectId, orgId: session.orgId });
  if (!project) throw new Error("project unavailable");
  // ok: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId: project.id } });
}

async function moveToOwnProject({ token, taskId }) {
  const session = resolveSession(store, token);
  // ok: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId: session.projectId } });
}

// A value handed down by server code, not destructured from a caller's arguments.
async function backfillProject(taskId, projectId) {
  // ok: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId: projectId } });
}

// The same write from an arrow handler, under a different local name.
server.registerTool("task_move", {}, async ({ taskId, target }) => {
  // ruleid: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId: target } });
});

// Logging the id is not checking it.
async function moveAndLog({ taskId, projectId }) {
  console.log(projectId);
  // ruleid: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId } });
}

// Looked up together with a field that names no tenant.
async function moveToOpenProject({ taskId, projectId }) {
  const project = await projects.findOneBy({ id: projectId, status: "open" });
  if (!project) throw new Error("project unavailable");
  // ruleid: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId } });
}

async function renameTask({ taskId, title }) {
  // ok: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { title } });
}

// A create is the parent-from-argument rule's case, not this one.
async function createTask({ projectId }) {
  // ok: mcp-update-related-object-without-scope-check
  return tasks.create({ data: { projectId } });
}

async function retitleFromInput(input) {
  // ok: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: input.taskId, orgId: session.orgId }, data: { title: input.title } });
}

// Membership proven through a compound unique key, then written in a transaction.
async function transferOwnership(workspaceId, input) {
  const target = await prisma.membership.findUnique({
    where: { workspaceId_userId: { workspaceId, userId: input.targetUserId } },
  });
  if (!target) throw new Error("not a member");
  await prisma.$transaction(async (tx) => {
    // ok: mcp-update-related-object-without-scope-check
    await tx.workspace.update({ where: { id: workspaceId }, data: { ownerId: input.targetUserId } });
  });
}

// The same proof with the two keys side by side.
async function assignToMember({ token, taskId, assigneeId }) {
  const session = resolveSession(store, token);
  const member = await memberships.findFirst({ where: { orgId: session.orgId, userId: assigneeId } });
  if (!member) return fail("not a member");
  // ok: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { assigneeId } });
}

async function moveInTransaction({ token, taskId, projectId }) {
  const session = resolveSession(store, token);
  requireProjectAccess(session, projectId);
  await db.$transaction(async (tx) => {
    // ok: mcp-update-related-object-without-scope-check
    await tx.task.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId } });
  });
}

// Finding the user proves the user exists, not that they belong to this tenant.
async function assignToAnyUser({ taskId, assigneeId }) {
  const user = await users.findFirst({ where: { userId: assigneeId } });
  if (!user) throw new Error("no such user");
  // ruleid: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { assigneeId } });
}

async function assignToAnyMembership(taskId, input) {
  const member = await memberships.findUnique({
    where: { userId_role: { role: "MEMBER", userId: input.targetUserId } },
  });
  if (!member) throw new Error("not a member");
  // ruleid: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { assigneeId: input.targetUserId } });
}

// The new id compared against a column that is not an id proves nothing about it.
async function assignByTitle({ taskId, assigneeId }) {
  const match = await tasks.findFirst({ where: { orgId: session.orgId, title: assigneeId } });
  if (!match) throw new Error("no such task");
  // ruleid: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { assigneeId } });
}

async function moveIgnoringWhereLookup({ taskId, projectId }) {
  const project = await prisma.project.findFirst({ where: { id: projectId, orgId: session.orgId } });
  // ruleid: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId } });
}

async function transferIgnoringMembership(workspaceId, input) {
  const target = await prisma.membership.findUnique({
    where: { workspaceId_userId: { workspaceId, userId: input.targetUserId } },
  });
  // ruleid: mcp-update-related-object-without-scope-check
  return prisma.workspace.update({ where: { id: workspaceId }, data: { ownerId: input.targetUserId } });
}

// The membership looked up is not the one of the user being made owner.
async function transferToUnverified(workspaceId, input) {
  const actor = await prisma.membership.findUnique({
    where: { workspaceId_userId: { workspaceId, userId: input.actorUserId } },
  });
  if (!actor) throw new Error("not a member");
  // ruleid: mcp-update-related-object-without-scope-check
  return prisma.workspace.update({ where: { id: workspaceId }, data: { ownerId: input.targetUserId } });
}

// The project verified is the one the task is leaving, not the one it moves to.
async function moveFromVerified({ taskId, projectId, fromProjectId }) {
  const source = await prisma.project.findFirst({ where: { id: fromProjectId, orgId: session.orgId } });
  if (!source) throw new Error("project unavailable");
  // ruleid: mcp-update-related-object-without-scope-check
  return tasks.update({ where: { id: taskId, orgId: session.orgId }, data: { projectId } });
}
