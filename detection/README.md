# Detection rules — object-level authz in MCP tool code

Static-analysis complement to the hands-on [`challenges/`](../challenges/README.md).
The challenges teach a human to *find* the object-level authorization bug class
(BOLA/IDOR, CWE-639/862/863) by reading tool handlers; these rules teach a
scanner to flag the same patterns automatically in **your own** MCP server
code, not just this lab's.

## What's here

[`semgrep/mcp-object-authz.yml`](semgrep/mcp-object-authz.yml) holds 22
[Semgrep](https://semgrep.dev) rules covering shapes from the twenty-three lab
scenarios. Twelve of the twenty-two run against **Python as well as
JavaScript/TypeScript**: three shared rules declare both, and nine `-py`
siblings carry the shapes whose JavaScript spelling cannot parse as Python
(`=>` arrows, object literals, `registerTool`/`registerResource` callbacks). Two further files add the Go and Rust language packs (three rules each). Six additional files add Kotlin, Java, Ruby, PHP, C#, and Swift packs (three rules each). Five additional input-to-sink rules cover file paths and outbound URLs, plus dynamic execution, one rule covers a stored secret in a tool result, two cover an HTTP endpoint without authentication, two cover a token whose audience is not checked, one covers a session continued without an owner check, and one covers a Python dict that every caller shares, for 58 rules across the `detection/semgrep/` directory. The table lists all of them:

| Rule id | Scenario(s) | Pattern |
|---|---|---|
| `mcp-missing-object-authz-check` | S1 | object resolved by id, mutated/returned with no `require*Access`/`check*Access`/`assert*Owner` call in between. Reads awaited calls, the SDK's `{ content: [...] }` answer and one returned field (`return note.body`) as well; those count only after the handler resolved a caller identity. Silent when the query carries the session's own tenant key, when the id is the caller's own, and after a permission call that is given an object's id. WARNING: the pattern does not show that the id is the caller's or that no check exists elsewhere |
| `mcp-client-supplied-scope-overrides-session` | S2 | `org_id`/`tenant_id`/`project_id`/`user_id`/`owner_id` argument used as a fallback/override for the session's own scope: `a ? a : b`, `||`, `??`, Python's `or` and `args.get(name, session.x)`, a destructuring default. An argument still inside its object (`args.org_id`) counts only over a value of the caller's session |
| `mcp-wildcard-sentinel-scope-bypass` | S4 | a `"*"`/`"all"` sentinel value bypasses scope filtering with no role check before the `if` or inside the branch ahead of the wide read. A ternary counts only when its wide branch holds a wide read (`listAll...`, `getAll...`) or drops the tenant key from a filter (`{}` against `{ orgId }`); **hardened: requires authz bypass context, not textual comparison** |
| `mcp-batch-resolve-missing-per-item-scope-filter` | S3 | a batch of client-supplied ids (a parameter of the function or a field of one) is resolved with no `.filter(...)` back to the caller's own scope; a filter that only drops missing rows, or compares with `args.orgId`, does not count |
| `mcp-admin-named-tool-missing-role-check` | S5 | a tool named `*admin*` never calls a role-check function in its handler |
| `mcp-client-supplied-scope-overrides-session-py-ternary` | S2 (Python) | Python's `x if x else y` spelling of the same override — a separate rule because a multi-language rule needs every pattern valid in *every* declared language. Also the reversed spelling (`session.org_id if org_id is None else org_id`) |
| `mcp-unscoped-query-object-fetch` | S7 | a repository fetch or write (`findOneBy` / `findOne({ where })` / `delete`; Prisma `findFirst({ where })`; Prisma `update({ where: { id } })` and Drizzle `findFirst({ where: eq(t.id, id) })` only when the id is the caller's own input, a destructured argument or a request field) whose filter carries an `id` (for `findFirst`, also a `slug`) but no tenant key (`camelCase` or `snake_case`). WARNING, not ERROR: a single call can't prove the entity is tenant-scoped, so it flags the shape for review |
| `mcp-unscoped-query-object-fetch-taint` | S7 | taint-tracked variant: fires only when the `id` reaching the fetch/delete came from the **client** (`req.params`/`body`/`query`). A middleware-loaded `res.locals` object or a session value is server-trusted and stays silent — the provenance the pattern rule can't see. **WARNING**, higher precision / lower recall; run alongside the pattern rule |
| `mcp-write-parent-from-client-argument` | S6 | a `create`/`save` call whose parent or tenant key comes from a caller-supplied argument instead of the session, with no membership check on it. A call that names only a permission (`requireScope(session, "notes:write")`) is no such check. A local that holds the session's own scope is silent unless it is assigned again. WARNING, not ERROR: bound straight from an argument this is a true positive, bound through a local the variable's origin decides and one call site cannot show it |
| `mcp-update-related-object-without-scope-check` | S6 | an `update`/`updateMany` that writes a relationship id (`projectId`, `assigneeId`, `parentId`, ...) from a destructured argument or request field, with no guard call on that id and no tenant-scoped lookup of it. WARNING: checks in middleware or another file are not visible, and `data: { ...patch }` is not read |
| `mcp-batch-resolve-missing-per-item-scope-filter-py` | S3 (Python) | the same list→get asymmetry in list-comprehension spelling (`[store.get_note(i) for i in ids]`); a later `if n is not None` does not count as the filter |
| `mcp-admin-named-tool-missing-role-check-py` | S5 (Python) | an `@mcp.tool()`-decorated function named `*admin*` whose body never calls a role check |
| `mcp-unscoped-query-object-fetch-py` | S7 (Python) | SQLAlchemy spellings of the unscoped fetch: `filter_by(id=...)` with no tenant kwarg, and a primary-key `session.get(Model, pk)`. **WARNING**, same honesty as its JS sibling |
| `mcp-write-parent-from-client-argument-py` | S6 (Python) | the kwargs spelling of the foreign-parent create/save. **WARNING**, same honesty as its JS sibling |
| `mcp-resource-uri-variable-used-as-scope` | S8 | an MCP resource read callback (`resources/read`, not `tools/call`) binds a tenant/scope key straight from a URI template variable instead of the session. A local that holds the session's own scope is silent |
| `mcp-resource-uri-variable-used-as-scope-py` | S8 (Python) | the FastMCP `@mcp.resource(...)`-decorated spelling: the template variable is a function parameter, not a destructured object |
| `mcp-authz-scope-from-request-header` | S10 | a scope/identity request header (`X-Org-Id`, `X-Forwarded-For`, ...) read from `extra.requestInfo.headers` over the streamable-HTTP transport and **used to select tenant scope**; keyed on the header **name** and **usage**, so a non-scope header (`X-Request-Id`) read for logging stays silent. **WARNING** |
| `mcp-authz-scope-from-request-header-py` | S10 (Python) | the FastMCP spelling: the same scope-shaped header read via `get_http_headers()` / a `.get()` or subscript, **used in an authz decision**. **WARNING** |
| `mcp-ratelimit-scope-from-forwarded-header` | S11 | a client-identity header (`X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, ...) read from `extra.requestInfo.headers` and **used as a quota/rate-limit key**; keyed on the header **name** and **usage**, so a non-quota header read for logging stays silent. **WARNING** |
| `mcp-ratelimit-scope-from-forwarded-header-py` | S11 (Python) | the FastMCP spelling: the same client-identity header read via `get_http_headers()` and used as a quota/rate-limit key. **WARNING** |
| `mcp-token-scope-claim-overrides-session` | S13 | a `scope`/`aud` argument, mirroring a token claim, used as a fallback/override for the session's own scope. Matches those two names only; the `org_id`/`user_id` spelling stays with the S2 rule, so one line gets one finding. Silent after a `requireOrgAccess(...)` call |
| `mcp-token-scope-claim-overrides-session-py-ternary` | S13 (Python) | the `x if x else y` spelling of the same claim override, with `x or y`, `args.get("scope", y)` and the reversed ternary; silent after a `require_org_access(...)` call |
| `mcp-missing-object-authz-check-go` | S1 (Go) | object resolved by `$STORE.$GETMETHOD($ID)`, with or without a context argument and an error result, mutated with no `RequireOrgAccess`/`CheckAccess`/`AssertOwner` call (exported and unexported spelling) or refusing inline comparison in between |
| `mcp-client-supplied-scope-overrides-session-go` | S2 (Go) | Go's zero-value-fallback spelling of the override (`scope := args.OrgID; if scope == "" { scope = session.OrgID }`), its reverse and `cmp.Or(args.OrgID, session.OrgID)` — Go has no `||`/`??`/ternary, so the JS/PY override shape doesn't port directly |
| `mcp-unscoped-query-object-fetch-go` | S7 (Go) | the struct/ORM primary-key lookup idiom, `$DB.First(&$X, $ID)`, with no tenant key bound into the same query or an earlier `Where` of the chain. **WARNING**, same honesty as its JS/PY siblings — and a narrower one: a raw-SQL-string lookup is a Go-specific blind spot this rule does not cover (see below) |
| `mcp-missing-object-authz-check-rust` | S1 (Rust) | `let`-bound fetch/mutate sequence (`let obj = store.get(&id); ... store.delete(&obj.id)`, also with `.await?` and ids passed by value) with no `require_*`/`check_*`/`assert_*` call in between (snake_case guard names) |
| `mcp-client-supplied-scope-overrides-session-rust` | S2 (Rust) | a client-destructured scope field (`org_id` from `Parameters<T>`) reaching the store call in place of the session's own, or `args.org_id.unwrap_or(session.org_id)`; the anchored name regex leaves a `session.org_id` field access silent |
| `mcp-admin-named-tool-missing-role-check-rust` | S5 (Rust) | an admin-named `#[tool]` async fn whose body never calls `require_admin_role`/`check_admin_role`/`assert_admin_role` — naming is documentation, not enforcement |
| `mcp-authz-scope-from-request-header-kotlin` | S10 (Kotlin) | header (`X-Org-Id`, `X-Forwarded-For`, ...) read via `request.headers["X-Org-Id"]` / `.get()` and used to select tenant scope; **WARNING** |
| `mcp-wildcard-sentinel-scope-bypass-kotlin` | S4 (Kotlin) | `"*"`/`"all"` sentinel bypasses scope filtering with no role check; **hardened: requires authz bypass context** |
| `mcp-unscoped-query-object-fetch-kotlin` | S7 (Kotlin) | `findById(id)` / `findOneBy(mapOf("id" to id))` with no tenant key; **WARNING** |
| `mcp-authz-scope-from-request-header-java` | S10 (Java) | header read via `request.getHeader("X-Org-Id")` and used to select tenant scope; **WARNING** |
| `mcp-wildcard-sentinel-scope-bypass-java` | S4 (Java) | `"*"`/`"all"` sentinel bypasses scope filtering with no role check; **hardened: requires authz bypass context** |
| `mcp-unscoped-query-object-fetch-java` | S7 (Java) | `findById(id)` with no tenant key bound into query; **WARNING** |
| `mcp-authz-scope-from-request-header-ruby` | S10 (Ruby) | header read via `request.headers["X-Org-Id"]` / `.fetch()` and used to select tenant scope; **WARNING** |
| `mcp-wildcard-sentinel-scope-bypass-ruby` | S4 (Ruby) | `"*"`/`"all"` sentinel bypasses scope filtering with no role check; **hardened: requires authz bypass context** |
| `mcp-unscoped-query-object-fetch-ruby` | S7 (Ruby) | `find_by(id: id)` / `where(id: id).first` with no tenant key; **WARNING** |
| `mcp-authz-scope-from-request-header-php` | S10 (PHP) | header read via `$request->header("X-Org-Id")` / `$request->headers->get()` and used to select tenant scope; **WARNING** |
| `mcp-wildcard-sentinel-scope-bypass-php` | S4 (PHP) | `"*"`/`"all"` sentinel bypasses scope filtering with no role check; **hardened: requires authz bypass context** |
| `mcp-unscoped-query-object-fetch-php` | S7 (PHP) | `Model::find(id)` / `where('id', id)->first()` with no tenant key; **WARNING** |
| `mcp-authz-scope-from-request-header-csharp` | S10 (C#) | header read via `request.Headers["X-Org-Id"]` and used to select tenant scope; **WARNING** |
| `mcp-wildcard-sentinel-scope-bypass-csharp` | S4 (C#) | `"*"`/`"all"` sentinel bypasses scope filtering with no role check; **hardened: requires authz bypass context** |
| `mcp-unscoped-query-object-fetch-csharp` | S7 (C#) | `Find(id)` / `FirstOrDefault(x => x.Id == id)` with no tenant key; **WARNING** |
| `mcp-authz-scope-from-request-header-swift` | S10 (Swift) | header read via `req.headers["X-Org-Id"]` / `.first` and used to select tenant scope; **WARNING** |
| `mcp-wildcard-sentinel-scope-bypass-swift` | S4 (Swift) | `"*"`/`"all"` sentinel bypasses scope filtering with no role check; **hardened: requires authz bypass context** |
| `mcp-unscoped-query-object-fetch-swift` | S7 (Swift) | `find(id)` / `query(\.id == id).first()` with no tenant key; **WARNING** |
| `mcp-tool-returns-stored-secret` | S15 (JS/TS) | a tool result names a secret field and gives its value (`ok({ apiKey: row.apiKey })`). **WARNING**: returning the whole row (`ok(row)`) is missed, and a tool that shows a new key once is a false alarm unless its name says `create`, `generate`, `rotate`, `issue` or `mint` |
| `mcp-http-endpoint-without-authentication` | S16 (JS/TS) | an HTTP handler passes the request to the MCP transport and neither reads a credential, calls a named check nor refuses with 401. WARNING: a gateway or a middleware in another file may do it |
| `mcp-http-endpoint-without-authentication-py` | S16 (Python) | `FastMCP(...)` built without `auth=`/`token_verifier=` and run over HTTP on a host other than loopback. WARNING, same reason |
| `mcp-token-audience-not-checked` | S17 (JS/TS) | `jwtVerify` with a provider's key set (`createRemoteJWKSet`, `createLocalJWKSet`) and no `audience`, and the `aud` claim is not compared afterwards. Silent for a token signed with the server's own secret |
| `mcp-token-audience-not-checked-py` | S17 (Python) | PyJWT with `"verify_aud": False` on a key from a provider's key set, or FastMCP's `JWTVerifier(jwks_uri=...)` without `audience=` |
| `mcp-session-continued-without-owner-check` | S18 (JS/TS) | a session is looked up by the `Mcp-Session-Id` header and given the request, in a handler that knows its caller, with no refusal that compares the two. Silent on a server that authenticates nobody |
| `mcp-in-memory-store-without-caller-check-py` | S1, S4 (Python) | a tool reads, changes or deletes a record of a module-level dict by an id the client sends, or returns the whole dict when an argument is `all`, and nothing compares it with the caller. Silent on a stdio server that knows no caller. **WARNING**, LOW confidence: see below |
| `mcp-client-path-file-read-js` | CWE-22 (JS/TS) | a path argument of an MCP tool is read, directly or through a local, without a refusing comparison with a root directory. `path.basename`, `path.relative` and a helper named for the check count as confinement. Outside a tool only `path.resolve(filePath)` followed by an awaited read counts. WARNING, review the path's origin: a local tool may be meant to read any file of its user |
| `mcp-client-id-path-write-py` | CWE-22 (Python) | a caller-named identifier reaches a filesystem write path; WARNING |
| `mcp-dynamic-code-exec-py` | CWE-94 (Python) | a source-code variable reaches `exec` or `eval`; WARNING |
| `mcp-caller-url-http-request-py` | CWE-918 (Python) | a caller-named URL component reaches an HTTP request; WARNING |
| `mcp-scheme-only-url-validation-go` | CWE-918 (Go) | a URL validator accepts HTTP(S) based on scheme alone; WARNING, inspect destination and redirect checks |

### Go pack

[`semgrep/mcp-object-authz-go.yml`](semgrep/mcp-object-authz-go.yml) covers
Go MCP servers built on
[`modelcontextprotocol/go-sdk`](https://github.com/modelcontextprotocol/go-sdk),
in its own file — same reason the Python siblings are separate rules rather
than patterns bolted onto the shared ones: Go's syntax (no `||`/ternary,
PascalCase/camelCase casing, `:=` short declarations) doesn't parse as
JavaScript or Python, and a rule with an unparseable pattern silently stops
matching in *every* language it declares.

Three of the twenty-three scenarios are covered (S1, S2, S7); the honest gap is S7
itself — Go's most common unscoped-fetch shape is a raw SQL string
(`db.QueryRow("SELECT ... WHERE id = $1", id)`), and a tenant key's absence
inside a string literal isn't something Semgrep can reliably see. The rule
locks onto the statically matchable struct/ORM idiom (`db.First(&x, id)`)
instead of guessing at string contents.

### Rust pack

[`semgrep/mcp-object-authz-rust.yml`](semgrep/mcp-object-authz-rust.yml) covers
Rust MCP servers built on the [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk)
crate, in its own file for the same reason as the Go pack. Semgrep's Rust
support was verified to parse the real `rmcp` handler idiom
(`Parameters(T { .. }): Parameters<T>` destructuring on a `#[tool_router]`
impl) with zero parse errors before the rules were written.

Three scenarios are covered (S1, S2, S5). The rules are pattern-based, matching
the house style (no existing rule uses `mode: taint`); the S2 rule keys on the
scope field's *name*, so a session-derived local that is renamed to `org_id`
is a documented, deliberate limitation rather than a miss — taint mode resolves
it and was verified to do so, but is kept out to match the existing rules.

### Kotlin pack

[`semgrep/mcp-object-authz-kotlin.yml`](semgrep/mcp-object-authz-kotlin.yml) covers
Kotlin MCP servers built on [`ktor`](https://ktor.io/) or Spring Boot,
in its own file. Kotlin's nullable types and Elvis operator (`?:`) for
fallbacks map closely to the JS/PY override shapes.

Three scenarios are covered (S4, S7, S10); S10 uses a simplified pattern
matching header access via `request.headers["X-Org-Id"]` or `.get()`.

### Java pack

[`semgrep/mcp-object-authz-java.yml`](semgrep/mcp-object-authz-java.yml) covers
Java MCP servers built on Spring WebFlux / WebMVC,
in its own file. Java's `Optional.orElse()` and `HeaderAccessor` patterns
map to the JS/PY override shapes.

Three scenarios are covered (S4, S7, S10); S10 uses a simplified pattern
matching header access via `request.getHeader("X-Org-Id")`.

### Ruby pack

[`semgrep/mcp-object-authz-ruby.yml`](semgrep/mcp-object-authz-ruby.yml) covers
Ruby MCP servers built on Rails / Sinatra,
in its own file. Ruby's `||` fallback and `fetch(key, default)` map directly
to the JS/PY override shapes.

Three scenarios are covered (S4, S7, S10); S10 uses a simplified pattern
matching header access via `request.headers["X-Org-Id"]` or `.fetch()`.

### PHP pack

[`semgrep/mcp-object-authz-php.yml`](semgrep/mcp-object-authz-php.yml) covers
PHP MCP servers built on Laravel / Symfony,
in its own file. PHP's `??` nullish coalescing and `?:` Elvis operator map
directly to the JS/PY override shapes.

Three scenarios are covered (S4, S7, S10); S10 uses a simplified pattern
matching header access via `$request->header("X-Org-Id")` or `$request->headers->get()`.

### C# pack

[`semgrep/mcp-object-authz-csharp.yml`](semgrep/mcp-object-authz-csharp.yml) covers
C# MCP servers built on ASP.NET Core,
in its own file. C#'s `??` nullish coalescing and `Headers.TryGetValue` map
to the JS/PY override shapes.

Three scenarios are covered (S4, S7, S10); S10 uses a simplified pattern
matching header access via `request.Headers["X-Org-Id"]`.

### Swift pack

[`semgrep/mcp-object-authz-swift.yml`](semgrep/mcp-object-authz-swift.yml) covers
Swift MCP servers built on Vapor / SwiftNIO,
in its own file. Swift's `??` nil-coalescing and `headers["X-Org-Id"].first`
map to the JS/PY override shapes.

Three scenarios are covered (S4, S7, S10); S10 uses a simplified pattern
matching header access via `req.headers["X-Org-Id"]`.

## Run it

```bash
pip install semgrep
semgrep --config detection/semgrep/ <path-to-your-mcp-server>
```

Or as a GitHub Action, no local install needed — add this step to your own
MCP server's CI (requires `security-events: write` for the SARIF upload):

```yaml
permissions:
  security-events: write

steps:
  - uses: WRG-11/mcp-objauthz-lab@main
    with:
      path: src/   # your MCP server source
```

The action installs semgrep, runs this same rule-set producing SARIF,
uploads it to your repo's Security tab (set `upload-sarif: false` to skip),
then fails the job if any finding is present. See
[`action.yml`](../action.yml) at the repo root.
The `path` input must name an existing file or directory inside the calling
workflow's `GITHUB_WORKSPACE`.

A rule that runs over its time limit on a file reports nothing for that file, and
semgrep still exits 0. The action therefore warns, and names the files and rules in the
job summary. Two inputs control this:

| Input | Default | Effect |
|---|---|---|
| `timeout` | `60` | Seconds one rule may spend on one file. `0` means no limit |
| `fail-on-timeout` | `false` | `true` fails the job when a rule ran over the limit |

Semgrep's own default is 5 seconds. 60 comes from the slowest files of 54 public
repositories: seven ran over 20 seconds with an earlier form of the S6 rule, and with
the present one the slowest, 244 KB, took 49 seconds, start-up included. A scan grows
longer only where a rule is that slow. On two of those files the S4 rule did not finish
in 300 seconds either, so no limit covers everything.

## Honest results — this is not a magic bullet

Two ways this was validated, with different outcomes, both worth knowing
before you rely on it:

**1. Isolated fixture code** ([`semgrep/fixtures/`](semgrep/fixtures/)) — one
minimal vulnerable snippet and one fixed snippet per rule. An earlier version
of this page said every rule fires on its vulnerable snippet and stays silent
on the fixed one. **Measured 2026-10-28, that was not true:** of 45 rules, 13
fire nowhere in their own fixtures and 5 fire on fewer lines than marked; of
139 `ruleid:` markers, 70 are not covered by any finding, and 7 of 180 `ok:`
lines are. The CI count check stayed green throughout because its expected
total is the number that fires. [`check-annotations.js`](check-annotations.js)
now checks every marker in CI against
[`fixture-annotation-baseline.json`](fixture-annotation-baseline.json), which
lists today's failures one by one: a new failure fails the build, and so does
a listed one that has been fixed, so the list only shrinks on purpose. Treat
a rule that appears in the baseline as unproven. As of 2026-10-28 the
baseline is empty: every marker holds.

**2. This lab's own `src/tools.js`** — the *real* source, where vuln/fixed
are the same code gated by a runtime `LAB_MODE` toggle (`if (modes.s1 ===
"fixed") requireOrgAccess(...)`), not two separate files. Running the
ruleset against it, measured 2026-10-28 with semgrep 1.182.1 (a scenario
counts when a rule reports a line inside the handler its toggle gates): **9
of the 13 there were then flagged (S2, S4, S6, S7, S8, S9, S10, S11, S13). S1, S3, S5
and S12 are missed.** S14 and S15 were added on 2026-12-24, and a
scan of the same source that day flags S15 as well. S16 followed on 2026-12-25 and is missed: its check sits behind the
toggle too. S17, added the same day, is flagged. S18, also that day, is missed for the
same reason as S16. S19 to S22 were added on 2026-12-26, and a scan that day with
semgrep 1.190.0 flags none of them: they have no rule, and their solutions say why. S23 was added on 2027-01-01 and has no
rule either. That makes 11 of the 23 scenarios. S14 has
no rule either; see below. S1 and S5 have their guard call behind the toggle; S3
and S12 have their per-item scope filter in the fixed branch of a toggle
ternary, and the batch rule is silent when such a filter exists. Two earlier
counts were wrong in opposite
directions: S1 was counted from a finding on `note_get`, a correctly
authorized handler (an inline `note.orgId !== session.orgId` check the S1
rule did not recognize), and S3/S12 were flagged only because the batch rule
did not recognize a read chained with `.filter(Boolean)`. Both rules are
fixed. S4, S10 and S11 are new: their rules did not fire on an `if` (S4),
on the JavaScript header read (S10), or on a header that passes through
variables and a ternary before it keys the counter (S11) before.

S9 has no dedicated rule. Measured before deciding that: `mcp-missing-
object-authz-check` (S1's rule) already fires on `note_share_redeem`'s vuln
branch, because the handler happens to carry the exact shape that rule
targets — `$SESSION = resolveSession(...); ...; $OBJ = store.getNote($ID);
...; return ok($OBJ);` with no guard call in between. A probe file (three
functions: the vuln shape with a local assignment, the fixed shape, and an
inline assignment-free spelling of the vuln shape) confirmed it fires on the
first and stays silent on the other two. That last case is the caveat worth
keeping: the rule catches `const note = store.getNote(id); ...; return
ok(note)`, but **not** the same defect spelled inline as
`return ok(store.getNote(id))` with no local variable — `mcp-missing-object-
authz-check` was never anchored on an assignment by design, it just happens
that both S1 and S9's tools.js code write it that way.

Why S1/S5 are missed *there* — and why that says nothing about the rules on
real code. Both rules work by checking that no authorization call *textually
appears* between the object lookup and the sink. In `tools.js` the
`requireOrgAccess()` / `requireAdminRole()` call **does** appear in the
function body — it's just gated behind an `if (modes.sN === "fixed")`
runtime condition the static rule cannot evaluate. Measured 2026-08-23 on
production-shaped probe files with the toggle stripped out and the guard
simply absent: both rules fire exactly as they should (`deleteNoteVuln` →
finding; the guarded sibling → silent). The earlier published framing that
this was "a real limitation, not a lab artifact" was wrong in the direction
that matters: it implied the rules miss real-world S1/S5 bugs. They do not —
they only go quiet where a guard is *written but conditional*, which is this
lab's own scaffolding shape.

The decision, taken deliberately: **the rules do not see through toggles.**
Treating a conditionally-present guard as absent would flag code like

```javascript
if (config.strictAuthz) requireAccess(session, obj);   // legitimate
await store.deleteObject(obj.id);
```

which is a real production pattern and textually indistinguishable from the
lab's toggle at this rule's matching depth — measured, not guessed. A gate
that wide produces the false positives that get a rule switched off, and
narrowing it to this lab's literal `"fixed"` spelling would tune the detector
to its own lab. [`toggle-blindness.js`](semgrep/fixtures/toggle-blindness.js)
pins all of this as fixtures: for S1 and S5 each, a toggle-free vulnerable
handler (fires), the lab's toggle-guarded spelling (silent, on purpose), and
an unconditionally-guarded handler (silent).

S2/S4/S6 don't have this problem because their bug is about an
*unconditional* fallback/sentinel shape, not a conditionally-present check —
those rules match the runtime toggle correctly. S3 and S12 do: their check
is a filter, and the lab writes it in the fixed branch, so the batch rule
reads it as present, the same decision as for S1 and S5.

### S14 has no rule, S15 has a narrow one

**S14.** A rule was drafted on 2026-12-24: report a tool that writes to the store
without a scope check when a sibling registered next to it has one. On fixtures it
found the bare form. It missed a sibling whose check sits in a wrapper
(`scopedTool(...)`), a sibling in another file, and this lab's own toggle. In the
tool-registering files of 54 public repositories (400 files scanned, 16 rule
timeouts) it reported 5 tools in one file. All 5 reports were wrong: each handler
passed its permissions to a wrapper that checks them. The draft is therefore not part of
the rule-set. Compare the siblings by
hand; the [hunt checklist](../docs/hunt-checklist.md) has the step.

**S15.** `mcp-tool-returns-stored-secret` reported nothing in the same files (400
scanned, 1 timeout). Only two lines there give a secret field a value read from an
object, and both are client options, so silence is right. With no finding to judge,
the rule's precision on real code is unknown. Its two known limits are marked in
[`tool-returns-stored-secret.js`](semgrep/fixtures/tool-returns-stored-secret.js).

### What the S16 rules see

`mcp-http-endpoint-without-authentication` asks three things of a route or a
`createServer` handler that passes a request to an MCP transport: does it read the
`authorization` header, call something named for authentication, or refuse with 401?
A middleware named for authentication earlier in the same file also counts, and so
does a server bound to `127.0.0.1` in so many words.

Measured on 2026-12-25 with semgrep 1.190.0. Of 10,121 files in 54 public
repositories, 19 call an MCP transport or build a FastMCP server. The rule reports
5 handlers in 3 of them. All 5 really ask for no caller, and all 3 files belong to
demo or test servers. The Python rule reports nothing there, so its precision on
real code is unknown.

Known limits:

- A gateway or a middleware in another file is invisible, so the finding is a
  question, not a verdict.
- `FastMCP(auth=provider)` counts as authenticated even when `provider` is `None`
  by default, which is how one published server was exposed.
- A handler defined elsewhere (`app.post("/mcp", handler)`) is not read.
- `app.post("/mcp", limiter, handler)` is not reported: anything between the path
  and the handler may be the guard.

### What the S17 rules see

Measured on 2026-12-25 with semgrep 1.190.0. Of 10,121 files in 54 public
repositories, 12 verify a JWT with one of the calls the rules read. The JavaScript
rule reports one call, and it is no false alarm: nothing near it reads the claim. The
Python rule reports nothing there, so its precision on real code is unknown.

Most of the other calls verify a token the server signed itself, with its own
secret. No other service can have received such a token, and the rule leaves them
alone. That is why it asks for a key set.

Known limits: a key set that arrives through a helper (`await keysFor(kid)`), options
built elsewhere (`jwtVerify(token, JWKS, options)`), and other JWT libraries are not
read. A provider that serves only one application has no second audience, and the
finding is then harmless.

### What the S18 rule sees

Measured on 2026-12-25 with semgrep 1.190.0. Of 10,121 files in 54 public
repositories, 7 mention the session header and hand a request to an MCP transport.
The rule reports nothing in them. All 7 were read: two authenticate the caller and
compare the session's owner, and the others authenticate nobody in that file or
never look a session up by the header. So the silence is right, and the rule's
precision on real code is unknown.

The rule stays silent on a server that authenticates nobody. There is no owner to
compare with, and the S16 rule asks that question.

Known limits: the lookup and the hand-over must be in one handler, `!=` is not read as
a comparison, and a refusal in a helper counts only if the session or its owner is
passed to it.

### Records in a dict of the module (`mcp-in-memory-store-without-caller-check-py`)

A small Python server often keeps its sessions, tasks or conversations in a dict that
starts empty and fills while it runs. The S1 rule asks for a `get...`/`find...` call on a
store, so `TASKS[task_id]` went past it.

The rule asks who can reach the server before it reports. It needs one sign of more than
one user in the same file: a way to tell the caller (an import such as `current_user`, or
a function of that name), a token check on the server object, or HTTP as the transport.
That sign does not have to be used in the tool that is reported.

Known limits:

- JavaScript is not covered. `tasks.get(taskId)` on a `Map` is read by the S1 rule when
  the handler resolves its caller.
- The sign has to be in the file with the tool. A server whose login lives elsewhere and
  is not imported there is not reported.
- Only an argument named `id` or `..._id` counts as the key. A dict whose name ends in
  `cache`, `memo`, `registry` or `index` is left out.
- A check anywhere in the tool silences it, also one that runs after the write.
- `ORDERS[order_id] = record` is not reported, because a new record and an overwrite of
  someone else's look the same.
- A variable called `user` counts as the caller, also when the tool looked it up by an
  argument.

### Two names for one scope, and a check under another name

The S1 rule and the Python S3 rule read a comparison as a check when both sides have the
same key (`note.org_id != session.org_id`). They also accept two short groups as one name
each:

| Group | On the record | On the caller |
|---|---|---|
| tenant | `org_id`, `organization_id`, `tenant_id`, `workspace_id` | the same four |
| person | `owner_id`, `user_id`, `author_id`, `creator_id`, `created_by`, `owner` | `owner_id`, `user_id`, `client_id`, `sub`, `id` |

A server that uses one of the groups for two different things is read wrongly: with
workspaces inside an organization, `doc.workspace_id != session.org_id` passes for a
check. Project, team and account are left out for that reason. The JavaScript S3 rule
still wants the same key on both sides.

`from guards import require_ownership as keep_out` is followed to the imported name, so
`keep_out(...)` counts as the guard after the read. A local alias (`keep_out =
require_ownership`), and a guard under an alias before the read, are not followed. A
call is never accepted because its own name ends in `scope`.

### Checks that are there and do not work

A handler can contain a check that protects nothing. What the S1 rule
(`mcp-missing-object-authz-check`) does with four such shapes, measured on
2026-12-24 with Python probes, and why the rest stays a known limit:

| Shape | Reported? | Why |
|---|---|---|
| The result is thrown away: `check_access(session, doc)` alone on a line | No, when the name is one the rule accepts as a guard. Yes for a name that asks a question, such as `can_access(...)` or `is_member(...)` | The same line is correct if the function raises. That is decided in the function body, which the free engine does not see when it sits in another file. |
| The denial only logs: `if doc.org_id != session.org_id: logger.warning(...)` | Yes | The branch has to leave the path or call a helper named for refusing or for the admin role. |
| The check runs on one path only: `if not fast: require_org_access(...)` | No | It looks the same as a legitimate setting (`if (config.strictAuthz) ...`); see the decision on toggles above. |
| The other side of the comparison comes from the caller: `doc.org_id != args.org_id` | Yes, for `args`, `arguments`, `params`, `query`, `body`, `input` and `payload`, also under `req.` or `request.` | A renamed argument object, or a caller value handed to a guard (`require_org_access(org_id, doc)`), is not reported: the text does not show where the value came from. |

A clean scan therefore does not show that the checks work. Read the guard, and
call the tool as a second tenant.

The S1 rule also raises a known false alarm: a correct check under a name of your own
that runs before the read and takes `args.id`, such as `assertNoteAccess(session, args.id)`
or `authorize(session, args.id)`, is not counted, while the same call with `args.noteId`
or a local `id` is.

### The S6 write rules leave out test files

`mcp-write-parent-from-client-argument` and its Python sibling do not read `*.test.*`,
`*.spec.*`, `test_*.py`, `*_test.py`, `conftest.py`, `__tests__/`, `tests/`, `test/` and
`spec/`. A test creates its own tenants, so the key in it is nobody's input.

On 54 public repositories the two rules had 415 findings, and 340 were in such files.
Semgrep skips `tests/` and `test/` by default when it walks a directory, which covers 104
of them. The other 236 were left to read. The GitHub Action leaves out test files for every rule
and had already dropped 332 of the 340.

54 of the 415 were read by hand: 42 from ordinary source files and 12 from test files. 8 were
real, all in source files. None of the 42 is lost.

Server code that lives in one of these directories is not read by these two rules. The
path counts from the directory that is scanned, so a project inside a `test/` directory is read.

### False alarms of the S1, S3 and S4 rules on public code

Measured on 2026-12-24 with semgrep 1.190.0 over 54 public repositories: 10,118
JavaScript, TypeScript and Python files whose text could match one of the rules. The
run had 192 rule timeouts, counted over the versions before and after the 2026-12-24
guard fixes, and what timed out is not measured. Every finding was read by hand.

| Rule | Findings | Wrong | After narrowing |
|---|---|---|---|
| `mcp-missing-object-authz-check` (S1) | 1 | 1 | 2, both wrong |
| `mcp-batch-resolve-missing-per-item-scope-filter` (S3) | 25 | 25 | 2, both wrong |
| `mcp-wildcard-sentinel-scope-bypass` (S4) | 20 | 20 | 0 |

The S1 rule was not narrowed. A later change taught it more spellings, and that added
one false alarm: an id from the server's own record, in a function that checks the
conversation's owner first. Found on 2026-12-25, when the same files were scanned again.

The wrong ones were mostly interface code, name lookups and constant lists. None was
in a file that registers MCP tools. For S3 and S4 the last column was measured on the 33 files that
had findings. Their new conditions only remove findings, so a file that was scanned
without one cannot gain one. It is unknown whether these repositories hold a real case, so the table says
nothing about what the rules miss.

The narrowing has a price, marked `MISSED` in
[`batch-ids-source.ts`](semgrep/fixtures/batch-ids-source.ts) and
[`wildcard-ternary-wide-read.js`](semgrep/fixtures/wildcard-ternary-wide-read.js):

- S3 does not follow ids out of a validated body kept in a local
  (`const body = c.req.valid("json")`) or ids split from one string.
- S4 reports a ternary that drops the tenant key (`orgId === "all" ? {} : { orgId }`)
  only with an empty object on the wide side. `undefined` or an empty list there is
  missed, and so is the Python spelling. This form added no finding on the 33 files.
  It is a false alarm when the caller's own org is bound outside the ternary.

## The call log and its Sigma rules

Both servers write one JSON line per `tools/call` and `resources/read`, to stderr
or to the file named by `LAB_CALL_LOG`:

```json
{"time":"2026-12-25T03:00:00.000Z","mcp_method":"tools/call","tool":"note_delete","caller_id":"u_bob","caller_org":"org_globex","caller_role":"user","caller_scopes":"collections:read,collections:write,integrations:read,integrations:write,notes:read,notes:write","transport":"http","outcome":"ok","object_org":"org_acme","object_shared":false,"needed_scope":"notes:write","secret_returned":false}
```

The line gives no verdict. It puts the caller's org next to the org of the record
that was returned or written, and the rules in [`sigma/`](sigma/) compare them:

| Rule | Fires when |
|---|---|
| [`mcp-call-touches-another-orgs-record.yml`](sigma/mcp-call-touches-another-orgs-record.yml) | `object_org` differs from `caller_org`, the record was not shared, and it is neither an admin in the admin tool nor an anonymous call over stdio |
| [`mcp-caller-uses-several-quota-keys.yml`](sigma/mcp-caller-uses-several-quota-keys.yml) | one caller is counted under two or more quota keys within ten minutes (S11) |
| [`mcp-signed-token-issued-for-another-service.yml`](sigma/mcp-signed-token-issued-for-another-service.yml) | the server accepted a signed token whose audience is not this server (S17) |
| [`mcp-key-wrote-without-the-scope.yml`](sigma/mcp-key-wrote-without-the-scope.yml) | a write needed a scope (`needed_scope`) that `caller_scopes` does not hold (S14) |
| [`mcp-call-returned-a-stored-secret.yml`](sigma/mcp-call-returned-a-stored-secret.yml) | `secret_returned` is true (S15) |

The first rule names the admin tool of this lab, `note_admin_get`. On another server
that name means nothing: put the tools there that are meant to reach every
organization. The description of the rule says how, and what happens if one is missing.

The caller is the user the server accepted during the call, else the one the bearer
token in the headers belongs to. It is never read from the arguments: the SDK drops
an argument the tool does not declare, so a forged token in one would otherwise
silence the rule or put the blame on somebody else.

`needed_scope` follows from the store method that wrote, not from the tool: a tool that
forgot the check would have forgotten to announce the scope too. `secret_returned` is
true when a value or a field name in the answer equals a secret the call read or set.
Neither the secret nor the name of the field is written.

`token_audience` stands on the line after the server accepted a signed token, and
`session_owner` on every line over HTTP. Both hold a name, never a token; an
audience the lab does not know is written as a hash. `incomplete` names the error
when a part of the line could not be read, or says `StoreNotUsed` when the tool
succeeded without the store that reports to the log. The rules cannot be relied on
for such a line.

Measured on 2026-12-25 with 431 request sequences, each sent to a vulnerable and to a
fixed server over HTTP. A sequence counts as an attack when the vulnerable server gave
out or changed something that the fixed one did not:

| | Attacks that fire | Permitted sequences that fire |
|---|---|---|
| S1 to S4, S6 to S10, S12, S13, S16 to S18 | 139 of 139 | 0 of 339 |
| S5 | 8 of 12 | 0 of 6 |
| S11 | 8 of 8 | 8 of 56 |
| S14 | 3 of 3 | 0 of 12 |
| S15 | 3 of 3 | 0 of 3 |
| All | 161 of 165 | 8 of 416 |

- The 4 missed ones are ordinary users who read a note of their own organization through
  the admin tool. `caller_role` and `tool` show it, but no rule asks for it.
- The 8 false alarms are users who created notes from two or three addresses and stayed
  under the quota, as someone does who changes networks. The log cannot tell that from
  the start of an S11 attack: both are one caller under several quota keys.

S19 to S23 are not in these numbers. In their vulnerable builds the line names another
organization next to the caller's, which `test/call-log.test.js` checks, and that is what the
first rule compares.

The rules ran as SQL over the lines the server wrote, not in a SIEM. The requests are the
lab's own, and the author of the rules wrote them. Real traffic will give other
numbers.

What this does not show:

- A request the HTTP endpoint refuses (401 in S16, 404 in S18) never reaches a tool
  and leaves no line, so failed attempts are not counted.
- S18 is seen by the first rule, because the line names the caller of the request and
  not the owner of the MCP session. A session taken over by a colleague of the same
  organization stays silent; `session_owner` then differs from `caller_id`. The same
  goes for S21: a colleague served by the first caller's client looks like any other call.
- A genuine share grant looks like a forged one (S9), so redeeming one across
  organizations fires. So does support staff whose role is not named admin. The rules
  list these as false positives.
- An anonymous call over stdio is taken for the person who started the process. Behind
  a bridge that puts the server on the network that is wrong, and S16 stays silent.
  This was not tried with a real bridge.
- The rules use this lab's field names. They are examples, not rules for other servers.
- `secret_returned` misses a secret inside a longer text and one that did not come
  through the store. A read names no `needed_scope`, so a read without the scope
  leaves no trace.
- Comparing two fields converts to Splunk and ES|QL. The Lucene and EQL
  converters reject it.
- A leak that carries no record leaves no foreign org in the line. Examples are a copy saved
  under the caller's org and the bare text of a note. An answer that only confirms an id
  leaves none either.

## A real-world referent — and what it caught the rules missing

This lab is vulnerable-by-design, so the fair question is whether the bug class
shows up in software people actually deploy. It does, with a CVE number:

**[CVE-2026-9135](https://nvd.nist.gov/vuln/detail/CVE-2026-9135)** (IBM
Langflow OSS, CVSS 9.9). Alongside a code-injection flaw, NVD's description
records that the attack *"can be escalated through cross-tenant flow
manipulation via the agentic MCP `update_flow_component_field` tool, which
accepts attacker-controlled `user_id` parameters, enabling attackers to inject
malicious code into victim users' flows."*

A caller-supplied identity argument selecting whose data a tool operates on is
scenario **S2** exactly — the same shape as the lab's `org_id || session.orgId`,
one word different.

**And the rule did not catch it.** `mcp-client-supplied-scope-overrides-session`
enumerated tenant-scope parameter names — `org_id`, `tenant_id`, `project_id`,
`account_id`, `workspace_id` — and `user_id` was not among them. Because
`patterns` is an AND, a failing `metavariable-regex` means the rule cannot fire
at all, however well the code shape matches. Measured before the fix: a probe
carrying `user_id ||`, `user_id ??` and `owner_id ||` produced **zero**
findings, while the `org_id` control in the same file fired.

`user_id`/`owner_id` (and their camelCase forms) are now in the list, with a
vulnerable + fixed fixture pair for each. Two things worth taking from this
beyond the one-line fix:

- An allow/deny list of *names* is a guess about what the next codebase will
  call the thing. It fails silently and completely — no partial match, no
  warning, just a clean scan.
- The first public CVE of this class used the spelling the rule did not have.
  If you adapt these rules, start by auditing that regex against your own
  parameter vocabulary rather than trusting the defaults.

CVE-2026-9135 is Python. When this rule missed `user_id` the ruleset could not
have scanned Langflow's source at all; since 3.2.0 the S2 rules — including
this one — declare Python, so a current scan of Langflow-shaped code reaches
the same spelling (`user_id or session.user_id`) that fires in JavaScript.
The CVE is cited as evidence that the *shape* occurs in production MCP
tooling, not as a claim about any past scan.

## Why this exists (vs. just using the hands-on lab)

The challenges train a human. This is the automatable half: something a
CI pipeline or a pre-commit hook can run on a real MCP server's source
without a human reading every tool handler by hand. Neither replaces the
other — a scanner with the S1/S5 blind spot above still needs the human
"read every tool that resolves an object by id" habit the [hunt checklist](../docs/hunt-checklist.md)
teaches.

## Related

[WRG-11/wrg-sigma-rules](https://github.com/WRG-11/wrg-sigma-rules) —
detection rules for a different layer (runtime/log-based Sigma rules for
security telemetry) rather than source-code static analysis. Different
artifact type, same author, same "detect the bug class, not just teach it"
motivation.
