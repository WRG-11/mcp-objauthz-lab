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
  another tenant. Compare create, update, copy, move, and reassignment paths:
  a parent checked on create may be assigned without a check on update.
- [ ] **Foreign relationship points across a boundary.** When a write attaches
  an assignee, project, task, or other related object, does the server resolve
  that object under the authenticated tenant and confirm it belongs to the
  target object's tenant? Checking that the related id merely exists is not
  enough. Repeat the check for every changed relationship in a patch payload.
- [ ] **Query keyed only by object id (→ S7).** A `findUnique`, `findOneBy`,
  `findFirst`, `get`, `update`, or `delete` call may omit the tenant key. Trace
  the caller's id to the query and check the same query's scope, or a later
  object-level guard before the response or mutation. Include ORM `connect`
  and relation updates in the trace.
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
- [ ] **Request header as scope (→ S10).** On HTTP transports, trace tenant
  headers and query parameters to a trusted identity or verified membership.
  A reverse proxy is a security boundary only if direct access is blocked and
  the proxy replaces, rather than forwards, client-supplied identity headers.
- [ ] **Forwarded header as quota key (→ S11).** Check whether rate limits use
  an authenticated user/client id or a client-controlled forwarded IP header.
- [ ] **Batch resolution without per-item scope (→ S12).** For every id in a
  batch, verify that the resolved object is authorized before returning or
  mutating it. A scoped list endpoint does not protect an independent batch.
- [ ] **Token claim treated as object permission (→ S13).** Validate token
  signature, issuer, audience/resource, and expiry, then separately bind the
  requested object to the authenticated principal. A `scope` or `aud` string
  does not establish membership in the selected tenant.
- [ ] **Every entry path.** Compare MCP tools, resources and prompts with REST,
  server actions, RPC, GraphQL, webhooks, and background jobs that reach the
  same object. Write down which layer enforces the common invariant.
- [ ] **Transport and deployment preconditions.** Record whether the service
  is local `stdio` or reachable over HTTP, which principal the transport
  authenticates, and whether a development auth bypass can be deployed behind
  an exposed listener. A missing session in a local single-user demo is a
  deployment question, not by itself a cross-user exploit.

The exploit primitive is always the same: authenticate as tenant **B**, call the
suspect tool with an object or scope that belongs to tenant **A**, and see whether
you get **A**'s data (or mutate it). Confirm a fix the same way the PoC here does
— **two-way**: the cross-tenant call must be blocked *and* the legitimate
same-tenant call must still succeed.
