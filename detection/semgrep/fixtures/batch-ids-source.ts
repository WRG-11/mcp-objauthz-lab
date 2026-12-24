// Test fixture for rule: mcp-batch-resolve-missing-per-item-scope-filter
//
// Where the ids come from. The rule reports a batch only when the ids are the
// caller's: a parameter of the function, or a field of one. The registration of
// the tool may be in another file; the function alone is enough.

// VULN: a named function's own parameter.
function byParameter(ids: string[]) {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.map((id) => store.getNote(id));
}

// VULN: an anonymous function's own parameter.
handlers.set("batch", (ids: string[]) => {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.map((id) => store.getNote(id));
});

// VULN: a method's parameter.
class Notes {
  async batch(ids: string[]) {
    // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
    return ids.map((id) => this.store.getNote(id));
  }
}

// VULN: destructured, the usual tool handler.
server.registerTool("note_batch", {}, async ({ ids, token }) => {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  const notes = await Promise.all(ids.map((id) => store.getNote(id)));
  return ok(notes);
});

// VULN: destructured in an anonymous function expression.
handlers.set("batch_destructured", function ({ ids }) {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.map((id) => store.getNote(id));
});

// VULN: destructured in a named function with a type.
async function byTypedNamed({ ids }: { ids: string[] }) {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.map((id) => store.getNote(id));
}

// VULN: destructured in an arrow function with a type.
const byTypedArrow = async ({ ids }: { ids: string[] }) => {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.map((id) => store.getNote(id));
};

// VULN: destructured and renamed.
const byRenamed = async ({ ids: noteIds }) => {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return noteIds.map((id) => store.getNote(id));
};

// VULN: destructured with a default.
const byDefault = async ({ ids = [] }) => {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.map((id) => store.getNote(id));
};

// VULN: a field of the arguments.
const byField = async (args) => {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return args.ids.map((id) => store.getNote(id));
};

// VULN: a field two levels down.
const byRequestField = async (request) => {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return request.params.ids.map((id) => store.getNote(id));
};

// VULN: the low-level request handler.
const byLowLevel = async (request) => {
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return request.params.arguments.ids.map((id) => store.getNote(id));
};

// VULN: a field read into a local first.
const byLocal = async (args) => {
  const ids = args.ids;
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.map((id) => store.getNote(id));
};

// VULN: taken out of the arguments in the body.
const byBodyArgs = async (args) => {
  const { ids } = args;
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.map((id) => store.getNote(id));
};

// VULN: taken out one level down.
const byBodyParams = async (request) => {
  const { ids } = request.params;
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.map((id) => store.getNote(id));
};

// VULN: taken out of the low-level request.
const byBodyLowLevel = async (request) => {
  const { ids } = request.params.arguments;
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.map((id) => store.getNote(id));
};

// VULN: the same with a cast.
const byBodyCast = async (request) => {
  const { ids } = request.params.arguments as BatchArgs;
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.map((id) => store.getNote(id));
};

// VULN: taken out of parsed arguments.
const byParsed = async (args) => {
  const { ids } = BatchSchema.parse(args);
  // ruleid: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.map((id) => store.getNote(id));
};

// OK: a constant list in the source.
async function readSettings() {
  // ok: mcp-batch-resolve-missing-per-item-scope-filter
  return Promise.all(["BASE_URL", "TIMEOUT"].map((name) => settings.getSetting(name)));
}

// OK: a constant of the module.
const SECTION_IDS = ["intro", "usage"];
function sections() {
  // ok: mcp-batch-resolve-missing-per-item-scope-filter
  return SECTION_IDS.map((id) => page.getSection(id));
}

// OK: ids the server looked up for this caller.
async function ownNotes(session) {
  const ids = await store.listNoteIds(session.orgId);
  // ok: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.map((id) => store.getNote(id));
}

// OK: a list picked from a table by the argument, not sent by the caller.
function missingSettings(method) {
  const { names } = SETTINGS_BY_METHOD[method];
  // ok: mcp-batch-resolve-missing-per-item-scope-filter
  return names.map((name) => settings.getSetting(name));
}

// MISSED: a validated body kept in a local. The rule does not follow it.
async function byValidatedBody(c) {
  const body = c.req.valid("json");
  // ok: mcp-batch-resolve-missing-per-item-scope-filter
  return body.ids.map((id) => store.getNote(id));
}

// MISSED: ids sent as one string and split.
async function bySplit({ ids }) {
  // ok: mcp-batch-resolve-missing-per-item-scope-filter
  return ids.split(",").map((id) => store.getNote(id));
}
