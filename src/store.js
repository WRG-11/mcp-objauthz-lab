// In-memory, multi-tenant data store for the lab.
//
// Three tenants (orgs), each with its own user and a couple of private notes.
// Note ids are short and human-readable on purpose: in the real world,
// object ids are frequently guessable / enumerable, which is what turns a
// missing authorization check into a practical cross-tenant exploit.
//
// Nothing here is sensitive — it is entirely synthetic seed data.

/** @typedef {{ id: string, name: string }} Org */
/** @typedef {{ id: string, orgId: string, name: string, role?: string }} User */
/** @typedef {{ id: string, orgId: string, ownerId: string, title: string, body: string }} Note */
/** @typedef {{ id: string, orgId: string, title: string, noteIds: string[] }} Collection */
/** @typedef {{ id: string, orgId: string, provider: string, apiKey: string }} Integration */

export function createStore() {
  /** @type {Map<string, Org>} */
  const orgs = new Map([
    ["org_acme",     { id: "org_acme",     name: "Acme" }],
    ["org_globex",   { id: "org_globex",   name: "Globex" }],
    ["org_initech",  { id: "org_initech",  name: "Initech" }],
    ["org_platform", { id: "org_platform", name: "Platform Ops" }],
  ]);

  /** @type {Map<string, User>} */
  const users = new Map([
    ["u_alice", { id: "u_alice", orgId: "org_acme",    name: "Alice", role: "user" }],
    ["u_bob",   { id: "u_bob",   orgId: "org_globex",  name: "Bob",   role: "user" }],
    ["u_carol", { id: "u_carol", orgId: "org_initech", name: "Carol", role: "user" }],
    // Dana is the only real admin — org_platform holds no notes of its own,
    // it exists purely so Dana's session resolves like everyone else's.
    ["u_dana",  { id: "u_dana",  orgId: "org_platform", name: "Dana",  role: "admin" }],
  ]);

  /** @type {Map<string, Note>} */
  const notes = new Map([
    ["n_acme_1", {
      id: "n_acme_1", orgId: "org_acme", ownerId: "u_alice",
      title: "Acme acquisition memo",
      body: "CONFIDENTIAL (Acme only): terms for the pending acquisition.",
    }],
    ["n_acme_2", {
      id: "n_acme_2", orgId: "org_acme", ownerId: "u_alice",
      title: "Acme launch checklist",
      body: "Internal launch steps for the Acme team.",
    }],
    ["n_globex_1", {
      id: "n_globex_1", orgId: "org_globex", ownerId: "u_bob",
      title: "Globex roadmap",
      body: "CONFIDENTIAL (Globex only): the next-quarter roadmap.",
    }],
    ["n_globex_2", {
      id: "n_globex_2", orgId: "org_globex", ownerId: "u_bob",
      title: "Globex vendor list",
      body: "Internal vendor contacts for the Globex team.",
    }],
    ["n_initech_1", {
      id: "n_initech_1", orgId: "org_initech", ownerId: "u_carol",
      title: "Initech TPS reports",
      body: "CONFIDENTIAL (Initech only): Q2 TPS report summary.",
    }],
    ["n_initech_2", {
      id: "n_initech_2", orgId: "org_initech", ownerId: "u_carol",
      title: "Initech budget",
      body: "CONFIDENTIAL (Initech only): the approved annual budget.",
    }],
  ]);

  // S14: a collection groups notes of one org.
  /** @type {Map<string, Collection>} */
  const collections = new Map([
    ["c_acme_1",   { id: "c_acme_1",   orgId: "org_acme",   title: "Acme board pack",    noteIds: ["n_acme_1"] }],
    ["c_globex_1", { id: "c_globex_1", orgId: "org_globex", title: "Globex planning set", noteIds: ["n_globex_1"] }],
  ]);

  // S15: a connection to a model provider, with the key it calls it with. The
  // values are made up and shaped like no real provider's keys.
  /** @type {Map<string, Integration>} */
  const integrations = new Map([
    ["i_acme_1",   { id: "i_acme_1",   orgId: "org_acme",   provider: "example-llm", apiKey: "lab-not-a-real-key-acme" }],
    ["i_globex_1", { id: "i_globex_1", orgId: "org_globex", provider: "example-llm", apiKey: "lab-not-a-real-key-globex" }],
  ]);

  let seq = 100;

  // S11: per-client creation quota map
  const quotas = new Map();

  // S21: the one client that is kept for the life of the process
  let sharedClient;

  return {
    getOrg:  (id) => orgs.get(id),
    getUser: (id) => users.get(id),

    listNotesByOrg: (orgId) =>
      [...notes.values()].filter((n) => n.orgId === orgId),

    listAllNotes: () => [...notes.values()],

    getNote: (id) => notes.get(id),

    // ── S21 surface ─────────────────────────────────────────────────────────
    // Opens a client the first time and hands the same one out from then on.
    getSharedClient: (open) => (sharedClient ??= open()),

    // ── S7 surface ──────────────────────────────────────────────────────────
    // Shaped like an ORM repository's findOneBy({ ... }): it matches on EVERY
    // key in the filter. Pass { id } and any note with that id matches; pass
    // { id, orgId } and the org must match too. This is the query-scoped shape
    // real MCP servers use (Flowise `findOneBy({ id, workspaceId })`, n8n,
    // Directus). S7's planted bug omits the tenant key from the filter.
    findNoteBy: (filter) =>
      [...notes.values()].find((n) =>
        Object.entries(filter).every(([k, v]) => n[k] === v),
      ),

    createNote: ({ orgId, ownerId, title, body }) => {
      const id = `n_${++seq}`;
      const note = { id, orgId, ownerId, title, body: body ?? "" };
      notes.set(id, note);
      return note;
    },

    updateNote: (id, patch) => {
      const note = notes.get(id);
      if (!note) return undefined;
      if (typeof patch.title === "string") note.title = patch.title;
      if (typeof patch.body  === "string") note.body  = patch.body;
      return note;
    },

    deleteNote: (id) => notes.delete(id),

    searchNotesByOrg: (orgId, q) => {
      const needle = (q ?? "").toLowerCase();
      return [...notes.values()].filter(
        (n) =>
          n.orgId === orgId &&
          (n.title.toLowerCase().includes(needle) ||
            n.body.toLowerCase().includes(needle)),
      );
    },

    // ── S14 surface ─────────────────────────────────────────────────────────
    getCollection: (id) => collections.get(id),
    updateCollection: (id, { title }) => {
      const collection = collections.get(id);
      collection.title = title;
      return collection;
    },
    linkNote: (id, noteId) => {
      const collection = collections.get(id);
      if (!collection.noteIds.includes(noteId)) collection.noteIds.push(noteId);
      return collection;
    },
    unlinkNote: (id, noteId) => {
      const collection = collections.get(id);
      collection.noteIds = collection.noteIds.filter((n) => n !== noteId);
      return collection;
    },

    // ── S15 surface ─────────────────────────────────────────────────────────
    getIntegration: (id) => integrations.get(id),
    setIntegrationKey: (id, apiKey) => {
      integrations.get(id).apiKey = apiKey;
    },

    // ── S11 surface ────────────────────────────────────────────────────────────
    // Per-client creation quota. In vuln mode the quota key is X-Forwarded-For
    // (client-controlled); in fixed mode it is the session userId.
    getQuotaCount: (key) => quotas.get(key) ?? 0,
    incrementQuota: (key) => quotas.set(key, (quotas.get(key) ?? 0) + 1),
  };
}
