# Detection rules

Find object-level authorization bugs in your own MCP server. There are two kinds of rule:

- **Semgrep rules** read source code. There are 58 rules across the `detection/semgrep/` directory.
- **Sigma rules** read a log of tool calls. There are five, and they use
  [this lab's log fields](#the-call-log-and-its-sigma-rules).

A finding is a question to answer, and a clean scan is not proof. Read
[what a result means](#what-a-result-means) before you rely on either.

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

## What a result means

**A finding** marks code in which the rule saw no check. The check may stand in a middleware or in
another file, which a rule cannot see. 40 of the 58 rules are warnings for that reason, not errors.

**A clean scan** means that no known shape matched, or that a rule ran out of time on a file. On this
lab's own source, which has a bug in every scenario, the rules report 11 of the 23 scenarios:

| Scenarios | Result | Why |
|---|---|---|
| S2, S4, S6 to S11, S13, S15, S17 | Reported | |
| S1, S3, S5, S12, S16, S18 | Silent | The lab keeps the fix in the same handler behind a switch. The rules read a check behind a switch as present. |
| S14, S19 to S23 | Silent | There is no rule. The [solutions](../solutions/) say what to search for by hand. |

On a copy of the source without the switches they found 16 of 22 on 28 December 2026, before S23 was added.

Use the rules to decide what to read first, then walk the
[hunt checklist](../docs/hunt-checklist.md) and call the tools as a second tenant. How each rule was
measured, its false alarms on public code and its known limits are in
[the measurement notes](../docs/detection-notes.md).

## The rules

[`semgrep/mcp-object-authz.yml`](semgrep/mcp-object-authz.yml) holds 22 rules for the lab's scenarios.
Twelve of the twenty-two run against **Python as well as JavaScript/TypeScript**: three declare both, and nine
`-py` rules carry the shapes that cannot be written the same way in Python. Eight more files cover
[other languages](#other-languages), with three rules each. The other twelve rules cover stored secrets,
endpoints without authentication, tokens for another service, sessions, records in a Python dict, file
paths, outbound requests and code execution.

| Rule id | Scenario(s) | Pattern |
|---|---|---|
| `mcp-missing-object-authz-check` | S1 | object resolved by id, mutated/returned with no `require*Access`/`check*Access`/`assert*Owner` call in between. Reads awaited calls, the SDK's `{ content: [...] }` answer and one returned field (`return note.body`) as well; those count only after the handler resolved a caller identity. Silent when the query carries the session's own tenant key, when the id is the caller's own, and after a permission call that is given an object's id. WARNING: the pattern does not show that the id is the caller's or that no check exists elsewhere |
| `mcp-client-supplied-scope-overrides-session` | S2 | `org_id`/`tenant_id`/`project_id`/`user_id`/`owner_id` argument used as a fallback/override for the session's own scope: `a ? a : b`, `||`, `??`, Python's `or` and `args.get(name, session.x)`, a destructuring default. An argument still inside its object (`args.org_id`) counts only over a value of the caller's session |
| `mcp-wildcard-sentinel-scope-bypass` | S4 | a `"*"`/`"all"` sentinel value bypasses scope filtering with no role check before the `if` or inside the branch ahead of the wide read. A ternary counts only when its wide branch holds a wide read (`listAll...`, `getAll...`) or drops the tenant key from a filter (`{}` against `{ orgId }`); a plain text comparison is not reported |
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
| `mcp-unscoped-query-object-fetch-go` | S7 (Go) | the struct/ORM primary-key lookup idiom, `$DB.First(&$X, $ID)`, with no tenant key bound into the same query or an earlier `Where` of the chain. **WARNING**, same honesty as its JS/PY siblings — and a narrower one: a lookup written as a raw SQL string is not read |
| `mcp-missing-object-authz-check-rust` | S1 (Rust) | `let`-bound fetch/mutate sequence (`let obj = store.get(&id); ... store.delete(&obj.id)`, also with `.await?` and ids passed by value) with no `require_*`/`check_*`/`assert_*` call in between (snake_case guard names) |
| `mcp-client-supplied-scope-overrides-session-rust` | S2 (Rust) | a client-destructured scope field (`org_id` from `Parameters<T>`) reaching the store call in place of the session's own, or `args.org_id.unwrap_or(session.org_id)`; the anchored name regex leaves a `session.org_id` field access silent |
| `mcp-admin-named-tool-missing-role-check-rust` | S5 (Rust) | an admin-named `#[tool]` async fn whose body never calls `require_admin_role`/`check_admin_role`/`assert_admin_role` — naming is documentation, not enforcement |
| `mcp-authz-scope-from-request-header-kotlin` | S10 (Kotlin) | header (`X-Org-Id`, `X-Forwarded-For`, ...) read via `request.headers["X-Org-Id"]` / `.get()` and used to select tenant scope; **WARNING** |
| `mcp-wildcard-sentinel-scope-bypass-kotlin` | S4 (Kotlin) | `"*"`/`"all"` sentinel bypasses scope filtering with no role check; a plain text comparison is not reported |
| `mcp-unscoped-query-object-fetch-kotlin` | S7 (Kotlin) | `findById(id)` / `findOneBy(mapOf("id" to id))` with no tenant key; **WARNING** |
| `mcp-authz-scope-from-request-header-java` | S10 (Java) | header read via `request.getHeader("X-Org-Id")` and used to select tenant scope; **WARNING** |
| `mcp-wildcard-sentinel-scope-bypass-java` | S4 (Java) | `"*"`/`"all"` sentinel bypasses scope filtering with no role check; a plain text comparison is not reported |
| `mcp-unscoped-query-object-fetch-java` | S7 (Java) | `findById(id)` with no tenant key bound into query; **WARNING** |
| `mcp-authz-scope-from-request-header-ruby` | S10 (Ruby) | header read via `request.headers["X-Org-Id"]` / `.fetch()` and used to select tenant scope; **WARNING** |
| `mcp-wildcard-sentinel-scope-bypass-ruby` | S4 (Ruby) | `"*"`/`"all"` sentinel bypasses scope filtering with no role check; a plain text comparison is not reported |
| `mcp-unscoped-query-object-fetch-ruby` | S7 (Ruby) | `find_by(id: id)` / `where(id: id).first` with no tenant key; **WARNING** |
| `mcp-authz-scope-from-request-header-php` | S10 (PHP) | header read via `$request->header("X-Org-Id")` / `$request->headers->get()` and used to select tenant scope; **WARNING** |
| `mcp-wildcard-sentinel-scope-bypass-php` | S4 (PHP) | `"*"`/`"all"` sentinel bypasses scope filtering with no role check; a plain text comparison is not reported |
| `mcp-unscoped-query-object-fetch-php` | S7 (PHP) | `Model::find(id)` / `where('id', id)->first()` with no tenant key; **WARNING** |
| `mcp-authz-scope-from-request-header-csharp` | S10 (C#) | header read via `request.Headers["X-Org-Id"]` and used to select tenant scope; **WARNING** |
| `mcp-wildcard-sentinel-scope-bypass-csharp` | S4 (C#) | `"*"`/`"all"` sentinel bypasses scope filtering with no role check; a plain text comparison is not reported |
| `mcp-unscoped-query-object-fetch-csharp` | S7 (C#) | `Find(id)` / `FirstOrDefault(x => x.Id == id)` with no tenant key; **WARNING** |
| `mcp-authz-scope-from-request-header-swift` | S10 (Swift) | header read via `req.headers["X-Org-Id"]` / `.first` and used to select tenant scope; **WARNING** |
| `mcp-wildcard-sentinel-scope-bypass-swift` | S4 (Swift) | `"*"`/`"all"` sentinel bypasses scope filtering with no role check; a plain text comparison is not reported |
| `mcp-unscoped-query-object-fetch-swift` | S7 (Swift) | `find(id)` / `query(\.id == id).first()` with no tenant key; **WARNING** |
| `mcp-tool-returns-stored-secret` | S15 (JS/TS) | a tool result names a secret field and gives its value (`ok({ apiKey: row.apiKey })`). **WARNING**: returning the whole row (`ok(row)`) is missed, and a tool that shows a new key once is a false alarm unless its name says `create`, `generate`, `rotate`, `issue` or `mint` |
| `mcp-http-endpoint-without-authentication` | S16 (JS/TS) | an HTTP handler passes the request to the MCP transport and neither reads a credential, calls a named check nor refuses with 401. WARNING: a gateway or a middleware in another file may do it |
| `mcp-http-endpoint-without-authentication-py` | S16 (Python) | `FastMCP(...)` built without `auth=`/`token_verifier=` and run over HTTP on a host other than loopback. WARNING, same reason |
| `mcp-token-audience-not-checked` | S17 (JS/TS) | `jwtVerify` with a provider's key set (`createRemoteJWKSet`, `createLocalJWKSet`) and no `audience`, and the `aud` claim is not compared afterwards. Silent for a token signed with the server's own secret |
| `mcp-token-audience-not-checked-py` | S17 (Python) | PyJWT with `"verify_aud": False` on a key from a provider's key set, or FastMCP's `JWTVerifier(jwks_uri=...)` without `audience=` |
| `mcp-session-continued-without-owner-check` | S18 (JS/TS) | a session is looked up by the `Mcp-Session-Id` header and given the request, in a handler that knows its caller, with no refusal that compares the two. Silent on a server that authenticates nobody |
| `mcp-in-memory-store-without-caller-check-py` | S1, S4 (Python) | a tool reads, changes or deletes a record of a module-level dict by an id the client sends, or returns the whole dict when an argument is `all`, and nothing compares it with the caller. Silent on a stdio server that knows no caller. **WARNING**, LOW confidence: [limits](../docs/detection-notes.md#records-in-a-dict-of-the-module-mcp-in-memory-store-without-caller-check-py) |
| `mcp-client-path-file-read-js` | CWE-22 (JS/TS) | a path argument of an MCP tool is read, directly or through a local, without a refusing comparison with a root directory. `path.basename`, `path.relative` and a helper named for the check count as confinement. Outside a tool only `path.resolve(filePath)` followed by an awaited read counts. WARNING, review the path's origin: a local tool may be meant to read any file of its user |
| `mcp-client-id-path-write-py` | CWE-22 (Python) | a caller-named identifier reaches a filesystem write path; WARNING |
| `mcp-dynamic-code-exec-py` | CWE-94 (Python) | a source-code variable reaches `exec` or `eval`; WARNING |
| `mcp-caller-url-http-request-py` | CWE-918 (Python) | a caller-named URL component reaches an HTTP request; WARNING |
| `mcp-scheme-only-url-validation-go` | CWE-918 (Go) | a URL validator accepts HTTP(S) based on scheme alone; WARNING, inspect destination and redirect checks |

### Other languages

Each language has a file of its own, because Semgrep drops a whole rule when one pattern does not
parse in one of its languages.

| Language | File | Scenarios | Written for |
|---|---|---|---|
| Go | [`mcp-object-authz-go.yml`](semgrep/mcp-object-authz-go.yml) | S1, S2, S7 | [`modelcontextprotocol/go-sdk`](https://github.com/modelcontextprotocol/go-sdk). A query written as a raw SQL string is not read |
| Rust | [`mcp-object-authz-rust.yml`](semgrep/mcp-object-authz-rust.yml) | S1, S2, S5 | [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk). A local named `org_id` that holds the session's own scope is a false alarm |
| Kotlin | [`mcp-object-authz-kotlin.yml`](semgrep/mcp-object-authz-kotlin.yml) | S4, S7, S10 | [`ktor`](https://ktor.io/), Spring Boot |
| Java | [`mcp-object-authz-java.yml`](semgrep/mcp-object-authz-java.yml) | S4, S7, S10 | Spring WebFlux, WebMVC |
| Ruby | [`mcp-object-authz-ruby.yml`](semgrep/mcp-object-authz-ruby.yml) | S4, S7, S10 | Rails, Sinatra |
| PHP | [`mcp-object-authz-php.yml`](semgrep/mcp-object-authz-php.yml) | S4, S7, S10 | Laravel, Symfony |
| C# | [`mcp-object-authz-csharp.yml`](semgrep/mcp-object-authz-csharp.yml) | S4, S7, S10 | ASP.NET Core |
| Swift | [`mcp-object-authz-swift.yml`](semgrep/mcp-object-authz-swift.yml) | S4, S7, S10 | Vapor, SwiftNIO |

### Files the S6 write rules leave out

`mcp-write-parent-from-client-argument` and its Python sibling do not read `*.test.*`,
`*.spec.*`, `test_*.py`, `*_test.py`, `conftest.py`, `__tests__/`, `tests/`, `test/` and
`spec/`. A test creates its own tenants, so the key in it is nobody's input. The
[numbers behind this](../docs/detection-notes.md#test-files-and-the-s6-write-rules) are in the notes.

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

## Related

[wrg-sigma-rules](https://github.com/WRG-11/wrg-sigma-rules) holds Sigma rules for the logs of other products.
[From vulnerability to detection](../docs/detection-map.md) shows which of them belong to which scenario.
