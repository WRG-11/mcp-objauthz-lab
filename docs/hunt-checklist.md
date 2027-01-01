# Hunt checklist — object-level authorization in MCP

Use this when auditing a real multi-tenant MCP server (one you own or are
authorized to test). The bug class is "the server authenticates *who you are*
but forgets to check *whether you may touch this object*":

- [ ] **Client-supplied scope trusted as authorization (→ S2).** A tool takes an
  `org_id` / `project_id` / `tenant_id` argument and uses it to *scope the query*
  instead of *checking it against the caller's membership*.
- [ ] **Membership check decoupled from object resolution.** The tool verifies
  the caller belongs to some org/project, but loads the object by a *different* id
  without confirming the object lives under that membership.
- [ ] **Inconsistent authorization — the single outlier (→ S1).** Most object
  tools check; one or two do not. Read **every** tool that resolves an object by id.
  The forgotten one is usually a less-glamorous verb (`delete`, `archive`, `export`).
- [ ] **Reads guarded, mutations not.** `get`/`list` are scoped but `update`/`delete`
  slipped through — or vice-versa.
- [ ] **Wildcard / sentinel short-circuit (→ S4).** A special value (`'all'`,
  `'*'`, empty, `0`, `null`) skips the scope filter entirely.
- [ ] **Role / token-type bypass (→ S5).** An "admin" or "service" code path
  skips the per-object check.
- [ ] **List → get asymmetry (→ S3).** `list` only returns your org's objects, so
  ids feel "private" — but `get`/`batch-get` accept *any* id and the ids are
  guessable or enumerable.
- [ ] **Create/update accepting a foreign parent (→ S6).** `create(parent_id=…)`
  accepts a parent the caller is not a member of, injecting an object into
  another tenant.
- [ ] **Resource URI segment trusted as scope (→ S8).** A `resources/read`
  handler binds a tenant/scope key straight from a URI template variable
  instead of the session — easy to miss because a review that only reads
  `tools/*` handlers never looks at `resources/*` at all.
- [ ] **A value round-tripped through the client trusted as authorization
  (→ S9).** A tool decodes a token/grant/cursor produced by an earlier tool
  call and serves the object it names, with no re-check against the current
  session — "an earlier tool already authorized this" is a client-side
  claim, not a server fact, and it is not fixed by making the value
  cryptographically signed if the redeeming tool never re-checks it.

## Later scenarios, relationship writes and entry paths

- [ ] A relationship changed after create (→ S6). Compare create with update,
  copy, move and reassignment. A parent checked on create is often assigned
  unchecked later.
- [ ] A new assignee or project (→ S6). Resolve it under the authenticated
  tenant and compare it with the tenant of the row being changed. That the id
  exists is not enough; repeat for every relationship in a patch.
- [ ] A query keyed only by object id (→ S7). `findUnique`, `findFirst` or
  `update` without the tenant key needs a later object check before the
  response or write. Follow ORM `connect` calls too.
- [ ] A request header used as scope (→ S10). A proxy protects it only when the
  listener is unreachable directly and the proxy overwrites the header.
- [ ] A forwarded IP header used as the quota key (→ S11).
- [ ] A batch resolved without a per-item check (→ S12). A scoped list endpoint
  does not protect a separate batch.
- [ ] A token claim treated as object permission (→ S13). Validate the token,
  then bind the requested object to the authenticated principal.
- [ ] A key scope that some tools check and others do not (→ S14). List every
  tool that changes an object, and count linking and reordering as a change. Then
  compare which of them check the scope of the key.
- [ ] A secret returned with its record (→ S15). For each read tool, list the
  fields it returns. A stored key or password should come back as "set", not as
  its value.
- [ ] An endpoint that asks for no caller (→ S16). Send one request without
  credentials to every HTTP route that reaches the MCP transport, the GET and
  DELETE ones too. Then look for tools that work with the server's own key: for
  them the missing question exposes everything that key can reach.
- [ ] A token whose audience nobody reads (→ S17). Find the call that verifies the
  token. If the keys come from a shared identity provider, the call or the lines
  after it must compare `aud` with this server's own identifier.
- [ ] An MCP session continued by its id (→ S18). Find where `Mcp-Session-Id` looks up
  a transport. The caller must be authenticated on every request, not only on the
  first, and must be the user who opened the session. Check GET and DELETE too. This applies to protocol
  versions up to 2025-11-25. Later ones have no session: ask the same of every handle
  that a tool takes as an argument, such as a task, chat or workflow id.
- [ ] A restriction on the tool list only (→ S19). Find what filters `tools/list`: a
  read-only mode, a list of enabled tools, access rights. The same condition must stand
  on the way to `tools/call`. Call a hidden tool by name.
- [ ] A credential with a fallback (→ S20). Where the server passes a caller's key on,
  send a request without the key, then one with an empty or incomplete key. Each has to
  be an error, never the server's own key.
- [ ] A client that outlives the request (→ S21). List what is created once per process
  and what it was created with. Then call as two users, one after the other, in both
  orders.
- [ ] A second entrance to a checked operation (→ S22). For each function that a tool
  calls, find the HTTP routes that call it too. Compare what runs before it on each way:
  middleware, scopes, input checks. Then send the refused request through the tool.
- [ ] A check that cannot read its input (→ S23). For each function that refuses a request, list
  the ways out that neither compare nor refuse: no id in the path, an empty list, a pattern
  that did not match, a `catch` that goes on. Send a request that takes each of them.
- [ ] The siblings a fix did not touch (→ S1). When a changelog or commit says an
  authorization bug was fixed, read the neighbouring handlers that the commit left
  alone.
- [ ] Other ways in. Resources, prompts, REST, server actions, RPC, webhooks
  and jobs may reach the same object. Note which layer enforces the check.
- [ ] Deployment preconditions. Record whether the service is local `stdio` or
  reachable over HTTP, who the transport authenticates and whether a
  development auth bypass can ship behind an exposed listener.

The exploit primitive is always the same: authenticate as tenant **B**, call the
suspect tool with an object or scope that belongs to tenant **A**, and see whether
you get **A**'s data (or mutate it). Confirm a fix the same way the PoC here does
— **two-way**: the cross-tenant call must be blocked *and* the legitimate
same-tenant call must still succeed.
