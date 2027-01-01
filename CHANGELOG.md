# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `node challenge.js s2` starts the server for one challenge: that scenario vulnerable, the
  others fixed. `--fixed` closes it as well. The challenge pages use it in place of a line
  with twenty-two variables that did not run in PowerShell.
- How to connect Claude Code, Claude Desktop and Cursor. The Claude Desktop example that
  was there left all twenty-two scenarios open at once, so S1 had more than one answer.
- A `Dockerfile`. The image runs as an unprivileged user, and the documented command
  publishes the port on `127.0.0.1` only.
- S10 and S11 say that the HTTP endpoint asks for a bearer token. Without one the client got
  a 401 that the page did not explain.
- The PoC picks free ports. With a challenge running on 3010 it waited thirty seconds and then
  failed without the reason.
- `test/first-run.test.js` runs these commands as they stand in the Markdown.

### Security

- The read-only key `alice-readonly-token` could create, change and delete notes, also
  with every scenario fixed: only the collection and integration tools asked for a
  scope. There are now `notes:read` and `notes:write`, and every tool that takes a key
  asks for the scope it needs, in every build. S14's two tools still skip theirs under
  `LAB_S14=vuln`. Reported by Rajesh Golem.
- The HTTP server did not look at `Host` or `Origin`, so a web page could reach it on
  `127.0.0.1` through the reader's browser (DNS rebinding). It now answers 403 before
  it reads the body or opens a session. `ALLOWED_HOSTS` adds names. Reported by Rajesh
  Golem.

### Fixed

- `mcp-missing-object-authz-check` was silent when a tool returned one field of the object
  (`return note.body`). It now reports it, except for an id, a status or a count.
- The S1 rule and the Python S3 rule reported correct code that keeps one scope under two
  names (`note.org_id` against `session.tenant_id`). Two short groups now count as one name
  each, and `detection/README.md` lists them with the case they get wrong.
- The S1 rule did not know its own guards under an import alias or behind a module name.
- `mcp-write-parent-from-client-argument` and its Python sibling took a call that names
  only a permission (`requireScope(session, "notes:write")`) for a check of the
  destination. It says what the key may do, not where.
- That change had made the S6 rule slow. A file over the 20-second limit we scan with
  reports nothing for the rule: on 54 public repositories 14 of its 360 findings went
  missing this way. All were in three large test files and came back with a longer limit. It
  now reads the arguments only of calls named for a scope or a permission, and finds
  all 14 within the limit. Those files took 7 to 17 seconds with the rule before both
  changes, 33 to 52 with the slow one, and take 19 to 21 now. One 244 KB file still
  runs over the limit.
- `detection/README.md` counted 21 rules in `mcp-object-authz.yml`; there are 22.
- The tests and the PoC start the HTTP server on `127.0.0.1` even when `HOST` is set in
  the shell, and the server's startup line names the real port under `PORT=0`.
- They wait 30 seconds for that server instead of 8. It starts in about one, but on a
  busy machine four tests gave up on it.
- The S1, S2 and S13 rules and their Go and Rust versions missed spellings that
  ordinary servers use: an awaited read, an answer in the SDK's `{ content: [...] }`
  object, `args.org_id ?? session.orgId`, `args.get("org_id", session.org_id)`, Go
  calls that return an error, Rust's `.await?`. Of 85 such spellings the old rules
  report 22 and the new ones all 85.
- The S6 and S8 rules reported a local variable that holds the session's own scope,
  and the Go, Java, Kotlin and C# S7 rules reported the caller's own record.
- `mcp-client-path-file-read-js` was silent when a tool read its `file_path` argument
  directly or through a local; it only knew `path.resolve` in between. It now follows
  the argument to the read, and reports there instead of at the `resolve` line.
- Both servers read the scenario toggles through `src/modes.js` instead of a copy
  each, and the HTTP server's startup line states every one. It said "S1..S9
  default vuln" when they were fixed.
- `solutions/s7.md` showed another note's title, and `solutions/s11.md` said the
  vulnerable branch falls back to `session.userId` over stdio; it is
  `session.orgId`.
- The README and `challenges/README.md` said the lab runs over stdio with no
  network. S10 and S11 use the HTTP server on `127.0.0.1`, and both pages now say so.
- The README said eleven object-authz rules run against Python; twelve do.
- Entries that shipped in 3.3.0 no longer sit under a second `Unreleased`
  heading further down this file.
- `docs/configuration.md` now lists `PORT` and `HOST`.
- A broken in-page link in `skills/mcp-audit/SKILL.md`.
- The pull-request template now says to rename `dist/` before the SDK scan:
  semgrep skips it, and the skipped tree reports a clean `0`.
- `CONTRIBUTING.md` installs the semgrep version CI pins and runs the
  fixture-annotation check that CI runs.
- The GitHub Action passed its `path` input straight to semgrep, so a value such
  as `--config=...` was read as an option and `../` or a symlink could leave the
  checkout. The path now has to exist inside `GITHUB_WORKSPACE`.
- The HTTP server also read `LAB_S*=1` and `=true` as fixed, while the stdio
  server and `docs/configuration.md` accept only `fixed`.
- The HTTP server collected a POST body of any size in memory. Bodies over 1 MiB
  now get `413`.
- `mcp-missing-object-authz-check` treated any comparison of the two scope keys
  as the check, including a branch that only logs. The branch now has to leave the
  path or call a helper named for refusing.
- S10's challenge called itself the only scenario that needs HTTP; S11 does too.
  The fix checks in S10, S11 and S13 now reuse the Setup command, changing one
  toggle.
- The relationship-update rule reported a new id that had been proven through a
  membership lookup (`where: { orgId, userId }` or a compound unique key), because
  only a lookup by `id:` counted. The lookup still needs a tenant key and a refusal.
- `mcp-wildcard-sentinel-scope-bypass` reported the fixed S4 handler when its role
  check sat inside the wildcard branch. Reports of whole `if` statements, added on
  2026-11-06, introduced this. A check ahead of the wide read now counts; one after
  the read, or under a further `if`, does not.
- `mcp-batch-resolve-missing-per-item-scope-filter-py` went silent on any later
  filter, including `if n is not None`. The filter now has to compare the same key
  on the item and on the caller's side.
- Comparing an object's scope key with the caller's own argument (`args.org_id`,
  `req.body.orgId`) no longer counts as the check in
  `mcp-missing-object-authz-check` and both batch rules.
- `mcp-batch-resolve-missing-per-item-scope-filter` (JavaScript) now asks for ids
  that come from the caller, as its Python sibling already did, and the ternary form
  of `mcp-wildcard-sentinel-scope-bypass` asks for a wide read in the wide branch, or
  for an empty filter against one that carries the parameter. On 54 public
  repositories the two rules had 45 findings, all wrong; 2 are left.
  `detection/README.md` lists what the narrower rules miss.

### Added

- S23, a check that reads the organization from a path and lets through a path that names none
  (`src/notes-api.js`, `notes_api_get`, `LAB_S23`, CWE-862). It follows a published advisory,
  linked in the solution, and has no Semgrep rule.
- `mcp-in-memory-store-without-caller-check-py`: a Python tool that reads, changes or deletes a
  record in a module-level dict by the id the client sends, or returns the whole dict for `all`.
  Published MCP servers keep sessions and tasks that way, and the S1 rule did not see it. It
  asks for a sign of more than one user in the same file, and is a WARNING with LOW confidence.
- `docs/detection-map.md`: one row per vulnerability with its exercise, its Semgrep rule, its
  Sigma rule and a published case, and what a run of all 22 scenarios found and missed.
- The GitHub Action says when a scan is incomplete. A rule that runs over semgrep's time
  limit reports nothing for that file, and the action showed a file with a real S6 bug
  as clean. It now warns, lists files and rules in the job summary, and has two inputs:
  `timeout` (60 seconds; semgrep's default is 5) and `fail-on-timeout` (off).
- Both servers write one JSON line per call, to stderr or to `LAB_CALL_LOG`: the
  caller's org next to the org of the record that was returned or written, the scopes
  of the key next to the scope a write needed, and whether a stored secret left. No
  token, argument, secret or note text is written. The caller is the one the server
  accepted, never a claim in the arguments.
- Five Sigma rules in `detection/sigma/` that read this log. They cover all 23
  scenarios in this lab and use its field names. An admin is left out only in
  the admin tool, which the first rule names and another server has to replace.
- S22, a check that stands on the REST route and not on the MCP tool for the same operation
  (`src/note-markdown.js`, `note_markdown`, `LAB_S22`, CWE-424). The HTTP server has a
  route `GET /api/notes/<id>/markdown` for it.
- S21, a client that the first caller opened serves everybody (`note_list_pooled`,
  `LAB_S21`, CWE-488).
- S20, a missing credential is replaced by the server's own (`archive_list`, `LAB_S20`,
  CWE-636). `src/archive.js` plays the second service that asks for it.
- S19, a tool that is turned off is hidden from the list and still runs
  (`src/tool-policy.js`, `support_note_lookup`, `LAB_S19`, CWE-862). S19 to S22 follow
  published advisories, linked in their solutions. They have no Semgrep rule.
- S18's pages say that MCP has sessions only up to protocol version 2025-11-25, and what
  becomes of the bug in 2026-07-28, where a handle in a tool argument takes their place.
- S18, an MCP session continued by another user (`src/http-server.js`,
  `note_list_session`, `LAB_S18`, CWE-639). The HTTP server now keeps one MCP session
  per client instead of one for everybody. It follows published advisories in two
  MCP SDKs.
- `mcp-session-continued-without-owner-check` (WARNING) for S18.
- S17, a token that was issued for another service is accepted (`note_list_signed`,
  `LAB_S17`, CWE-863). `src/identity.js` plays an identity provider that signs for two
  services. It follows two published advisories. `jose`, which the MCP SDK already
  installs, is now a direct dependency.
- `mcp-token-audience-not-checked` and its Python sibling (WARNING) for S17.
- S16, an HTTP endpoint that never asks who is calling and a tool that works with
  the server's own access (`workspace_report`, `LAB_S16`, CWE-306). It follows three
  published advisories. Under `LAB_S16=fixed` the HTTP server answers 401 without a
  known bearer token.
- `mcp-http-endpoint-without-authentication` and its Python sibling (WARNING) for S16.
- S14, a key without the write scope still links and unlinks notes
  (`collection_add_note`, `collection_remove_note`, `LAB_S14`), and S15, a read-only
  key gets a stored provider key back in clear text (`integration_get`, `LAB_S15`).
  Both follow patterns from published advisories. A session now carries `scopes`,
  which `whoami` shows, and Alice has a second key, `alice-readonly-token`. The four
  existing tokens hold every scope.
- `mcp-tool-returns-stored-secret` (WARNING) for S15. S14 has no rule: the draft
  reported only correct code on real servers.
- The hunt checklist covers S14, S15 and the siblings a fix did not touch. S1 and S7
  link to a published example each.
- `mcp-unscoped-query-object-fetch` now reads four ORM shapes it missed: Prisma
  `findFirst` by id or by slug, Prisma `update` keyed on the id alone, and the
  Drizzle relational `findFirst` whose whole filter is one `eq` on the id. The
  `update` and Drizzle shapes are read only when the id is the caller's own
  input, a destructured argument or a request field. By id alone they are also
  how ordinary code writes a row it has just checked and loads the caller's own
  organization, and reading every one of them was mostly noise on public MCP
  servers.
  `detection/semgrep/fixtures/unscoped-query-orm-public-findings.js` reproduces
  the shapes of publicly disclosed, fixed findings with invented names, each
  with its source link and a bound twin.
- The same rule accepts `snake_case` tenant keys (`user_id`, `workspace_id`),
  so a query bound that way is no longer reported.
- `detection/check-annotations.js` checks every `ruleid:` / `ok:` marker in the
  detection fixtures: a `ruleid:` line must be covered by a finding of its rule,
  and an `ok:` line must not be. Known failures are listed one by one in
  `detection/fixture-annotation-baseline.json`; CI fails on a new failure and on
  a listed entry that no longer fails. The count assertion could not see a rule
  that never fires, because its expected total is whatever fires.
- `skills/mcp-audit/`: a Claude Code skill that audits the tool surface of an
  MCP server and writes one evidence-only report. It covers descriptions,
  result shapes, naming, errors, tests, unused tools and state handling, and on
  multi-tenant servers it runs this repository's rules and hunt checklist.
  `SEVERITY.md` gives every finding type a default severity, including four
  object-level authorization rows, and `references/disclosure.md` maps each
  severity to a reporting channel for servers you do not maintain.
- `detection/check-annotations.js` now also fails when a rule lacks a `ruleid:` or an
  `ok:` marker, when a fixture file carries no marker, and when a marker names a
  rule that does not exist.
- `mcp-admin-named-tool-missing-role-check` also reads tools registered with the
  older `server.tool` call, which it did not match.
- `mcp-update-related-object-without-scope-check`: an `update` that re-attaches a
  row to a `projectId`, `assigneeId`, `parentId` or similar taken from the caller,
  with no check of that id. Checking the row being edited does not cover it.
- `docs/hunt-checklist.md` covers S7 and S10 to S13, relationship updates, every
  entry path to the same object, and the transport's own preconditions.
- `docs/scenarios.md` drafts a relationship-reassignment exercise: checked on
  create, unchecked on update. It has no toggle yet.
- `docs/configuration.md` says where the transport boundary lies: what `stdio`
  and the HTTP server each let a caller choose.

### Changed

- `detection/README.md` starts with how to run the rules and what a result means. How they were
  measured moved to `docs/detection-notes.md`, which is rewritten, and the README's section on the rules is shorter.
- The command that fixes every scenario is in `docs/configuration.md` only. The README says that
  `LAB_MODE=fixed` closes S1 and nothing else, and that the action can be pinned to a commit.
- S3's page starts with `node challenge.js s3`, like the others. `challenges/README.md` names four
  scenarios to start with.
- `docs/detection-map.md` no longer links a Sigma rule that was removed from wrg-sigma-rules.
- `mcp-write-parent-from-client-argument` and its Python sibling leave out test files.
  On 54 public repositories 340 of their 415 findings were in one. `detection/README.md`
  lists the paths, and what this misses.
- The lab needs Node.js 22 or newer: Node.js 20 left support on 2026-04-30. CI
  runs the tests and the PoC on 22 and on 26.
- The README is shorter: 748 lines down to 315. The scenario walkthroughs, the
  hunt checklist, the file map, the environment-variable table and the
  detection measurement notes moved to `docs/` unchanged. The prose that stays
  is tightened. Every `## Scenario S<n>` heading stays in the README, so
  existing deep links keep working.
- The README says on its first screen who the lab is for and that it must stay off a
  reachable network. The full PoC output moved to `docs/poc-output.md`, and the tests
  that hold it and the rows the README quotes read it there.
- The README opens with the command that runs the PoC and two rows of its
  output, copied from the full output. A test fails when an excerpt row is not
  in it.
- `docs-consistency` now checks stated counts across the README and `docs/`
  together, and requires a walkthrough section for every scenario.
- The two S13 rules have ids of their own:
  `mcp-token-scope-claim-overrides-session` and
  `mcp-token-scope-claim-overrides-session-py-ternary`. Since 3.10 they had
  shipped under the ids of the S2 rules they were copied from, so the ruleset
  declared those two ids twice. They now match `scope` and `aud` only; the
  `org_id`/`user_id` names stay with the S2 rules. A `nosemgrep` comment or a
  SARIF filter that names the S2 id for a `scope`/`aud` finding needs the new
  id. `CITATION.cff` follows: twelve rules target Python, counted by id.
- `mcp-missing-object-authz-check` is now `WARNING`, not `ERROR`, and its message
  no longer says the id is client-supplied: the pattern cannot show that.

### Fixed

- The detection-rule fixtures job failed with a bash syntax error: two
  apostrophes in count comments closed the single-quoted `node -e` script
  early, the same failure as on 2026-08-22. `ci-hardening` now fails when an
  apostrophe ends a `node -e '...'` script before its closing line.
- `mcp-authz-scope-from-request-header` (JavaScript/TypeScript) fired nowhere,
  not even on its own fixture. The header read and the scoping call were two
  positive patterns in one `patterns` block, which semgrep requires to match the
  same range, so no code could satisfy both. The rule is now a taint rule from
  the scope header to the scoping argument, and reports at that argument. It
  also covers `headers.get(...)`, skips the header accessor itself, and leaves
  quota and rate-limit calls to `mcp-ratelimit-scope-from-forwarded-header`.
  The fixture gained two `.get` positives and five legitimate neighbors that
  together pin every guard of the rule (each guard, removed on its own, makes
  the fixture fail).
- `mcp-authz-scope-from-request-header-py` had the same defect and fired
  nowhere. It is now a taint rule with three sinks: a positional argument, a
  scope-named key in a dict literal, and a scope-named keyword argument. Its
  fixture gained a subscript-read positive, a keyword-argument positive, and
  legitimate neighbors for every guard; quota calls are left to
  `mcp-ratelimit-scope-from-forwarded-header-py`.
- `mcp-authz-scope-from-request-header-java` matched nothing. It compared the
  header name without the quotes that semgrep keeps on a string literal,
  referenced `$HDRVAL` and `$KEY` that no pattern bound, and required the header
  read and the scoping call to match one range. It is now a taint rule from
  `getHeader(...)`, `getHeaders().getFirst(...)` and `@RequestHeader`
  parameters (all three annotation spellings) to a scoping call with at least
  one argument; header accessors and quota calls are skipped. The fixture
  gained three positives and four neighbors; removing any one guard makes it
  fail.
- `mcp-authz-scope-from-request-header-php` matched nothing, for the same
  reasons as the Java rule. It is now a taint rule from Laravel `header()`,
  Symfony `headers->get()`, PSR-7 `getHeaderLine()` and `$_SERVER['HTTP_X_...']`
  to a scope-named column in a `where` clause (`client_ip` included, for the
  IP-scoping variant) or a static finder. The first positive's marker sat on an
  `Authorization` read that is not a scope header; it now sits on the query
  that uses `x-org-id`. The fixture gained three positives and five neighbors;
  removing any one guard makes it fail.
- `mcp-authz-scope-from-request-header-ruby` matched nothing, for the same
  reasons. It is now a taint rule from `headers[...]`, `headers.fetch(...)` and
  Rack `env["HTTP_X_..."]` to a scope-named key in a `where`/`find_by` hash or a
  `find` by primary key. One fixture case marked as a positive read a bearer
  token from `Authorization` and passed it to an authentication check; that is
  not a client-chosen scope and is outside the rule's own header list, so it is
  now an `ok:` neighbor. The fixture gained two positives and five neighbors;
  removing any one guard makes it fail.
- `mcp-missing-object-authz-check` counted only guard calls as a check, so a
  handler that compares the object's scope key with the session's inline
  (`if (!note || note.orgId !== session.orgId) unavailable();`) was reported.
  That is this lab's own `note_get`, the correctly authorized handler, and
  the published scenario count listed it as S1 being flagged. An `if` whose
  condition compares the same key on the object and on the session now counts
  as the check, in either operand order and with `!==` or `!=`; the `!=` forms
  also match Python. A comparison of two different keys still fires. The
  body of the `if` is not checked. 9 mutants, all killed.
- The scenario count against `src/tools.js` was re-measured: a rule reports a
  line in the handlers of 9 of the 13 scenarios (S2, S4, S6, S7, S8, S9, S10,
  S11, S13), not 7 (S1, S2, S6, S7, S8, S12, S13). S1 was a false positive on
  `note_get`; S3 and S12 have their scope filter in the fixed branch of the
  toggle and were flagged only through the batch rule's `.filter(Boolean)`
  defect; S4, S10 and S11 are found since their rules were fixed. The README,
  `detection/README.md` and `docs/detection-notes.md` say so and state how a
  scenario is counted.
- The fixture annotation baseline is empty: every `ruleid:` and `ok:` marker
  in the detection fixtures now holds. The last four entries were three rule
  defects and one misplaced marker:
  - `mcp-ratelimit-scope-from-forwarded-header` listed 40 patterns, all
    written with optional chaining. A pattern with `?.` does not match code
    without it, so `extra.requestInfo.headers["x-forwarded-for"]` was never
    found, and each pattern needed the header read stored with a fallback and
    then passed on, so the lab's own S11 handler (two variables and a toggle
    ternary between the read and the counter) was missed too. It is now a
    taint rule: a client-identity header read is the source, a quota or
    rate-limit call the sink, and it reports the call. The fixture gained one
    case for each header spelling and flow. It includes the S11 flow and a neighbor
    for each name filter (5 mutants, all killed); before, 4 of its 12 cases
    fired. The quota lookup in the header-scope fixture, which that fixture
    already said belongs to this rule, is now marked for it.
  - `mcp-batch-resolve-missing-per-item-scope-filter` was silenced only when
    the batch read was exactly `x = ids.map(...)`, so `ids.map(...)
    .filter(Boolean)` fired even with a scope filter after it, and any later
    `.filter(...)`, such as one that only drops missing ids, silenced it. It
    is now silenced by a filter that compares the same key on the item and
    the caller's side (`n.orgId === session.orgId`), later or chained. A
    filter comparing two different keys still fires. The receiver-name
    filter (`noteCache.getNote`) gained the neighbor it lacked (8 mutants,
    all killed).
  - `mcp-client-supplied-scope-overrides-session-go` reports the fallback
    block, but its marker sat on the `return` below it. The marker moved to
    the block, and a string fallback on a non-scope field (`args.Query`) now
    pins the field-name filter, which the integer `limit` neighbor never
    could.
- The seven `mcp-wildcard-sentinel-scope-bypass` rules (JavaScript/TypeScript/
  Python, Java, C#, Kotlin, PHP, Ruby, Swift) never fired on the `if` form,
  which is the form most of their fixture cases use. Each rule matched the
  `"*"`/`"all"` comparison as one range and the widening call (or a whole
  `if` built around the bare comparison) as another; the two never overlap,
  so `if (a === "*" || a === "all")` was always missed, while in several
  languages any call in the body counted and a logging call fired. The `if`
  form now reports the whole statement: its condition is searched for the
  comparison on a scope-named parameter, and its body must widen the read (a
  list-all call, a whole-table load such as `Note.all`, `Note::all()`,
  `db.Notes.ToListAsync()` or a filterless Fluent query). The ternary form
  keeps its string-literal exclusion. `requireAdminRole`, `checkAdminRole`
  and `assertAdminRole` (in each language's spelling) now silence the rule in
  every language; before, only JavaScript had them. Kotlin also gains the
  `when` form, which could never fire before (it matches a two-branch `when`
  only, because Kotlin patterns accept no `...` between branches). One parser
  limit is marked rather than hidden: in Swift `a == "*" || b` parses as
  `a == ("*" || b)`, so only the last comparison of a `||` chain is found
  (`todoruleid`). Each fixture gained a positive per comparison form and a
  neighbor per guard; every guard fails its fixture when removed (107
  mutants across the seven rules). Fixture findings 179 -> 211; the
  annotation baseline drops 11 missed and 5 wrongly fired entries.
- `mcp-unscoped-query-object-fetch-py` knew `filter_by(id=...)` and
  `session.get(Model, id)` but not SQLAlchemy 2.0's
  `select(Model).where(Model.id == x)`, so a FastAPI handler that loads a
  tenant-owned row by a path id with no tenant filter went unseen. The new
  branch reports that lookup only inside a route handler (`@router.get(...)`
  and the other method decorators) whose parameter is the id, and stays
  silent when the same query also filters by a tenant or owner key or when
  the id goes to a check call (`require_...`, `check_...`, `verify_...`,
  `..._membership(...)`) earlier in the handler. Measured on one real FastAPI
  MCP server: the bare shape fired 72 times for 3 real bugs; with these
  limits it fires 6 times, the 3 bugs among them. The fixture gained 4
  positives and 9 neighbors (10 mutants, all killed).
- `mcp-unscoped-query-object-fetch-swift` matched nothing: it had no Fluent
  shape (`find($ID)` with one argument, where Fluent's is `find(id, on: db)`,
  and `query(\.id == ...)`, which is not Fluent syntax). It is now a taint
  rule: the id must come from a function parameter, or from
  `req.parameters.get` in a closure route, and reach `Model.find(id, on:)` or
  a `Model.query(on:)` chain whose only filter is `\.$id` and that ends in
  `.first()` or `.delete()`. An id read through `req.auth` stays silent, as do
  a tenant filter in the chain and a query through a parent relation. The
  Swift parser binds a leading `try await` into the receiver of `.first()`, so
  the chain filter allows it. In 90 public Swift repositories there is no
  Fluent query (the one match is inside a string literal), so the rule fires
  0 times there and its precision and recall on real code are unmeasured.
- `mcp-unscoped-query-object-fetch-php` only fired on Contao `findByPk` and
  `findBy`: a `$MODEL` filter (`.*Model|.*Eloquent`) on the whole rule left
  out the repository branch, which never binds `$MODEL`, and every Eloquent
  model, which is not named `*Model`. It is now a taint rule: the id must
  come from a parameter of the enclosing function or method, or from
  `$_GET`/`$_POST`/`$_REQUEST`, and reach a by-id finder (`find`,
  `findOrFail`, `findByPk`, `destroy`, `where('id', ...)->first()`, Contao
  `findBy(['id=?'], [...])`, or `find` on a receiver named like a
  repository). An id read from `$request->user()` and a keyed criteria array
  (`Event::find(['timestamp' => ...])`) stay silent. A tenant-key exclusion
  that no single-key sink could reach was removed. The fixture annotation for
  the Contao case sat one line above its finding and was moved; the
  ProcessWire `findPages($input)` case passes a selector rather than an id; it is
  now `todoruleid`. Measured on 24 public PHP repositories, the rule fires 6
  times; 5 are a repository fetch by id in MCP ability handlers, and 1 is a
  criteria array that gains a key through `$args['k'] = $v` after it is
  built, which the sanitizer does not follow.
- `mcp-unscoped-query-object-fetch-ruby` only matched an id taken from
  `params[...]`, while every case in its fixture took the id as a method
  parameter, so it matched nothing there. It now also matches an id that is a
  parameter of the enclosing method (positional or keyword, as in an MCP
  tool's `def call(id:)`), and stays silent on an id read from the server
  side. A tenant-key exclusion that was measured redundant (a one-key
  `find_by(id: ...)` hash already leaves out a lookup that binds a tenant
  column) was removed. Measured on 16 public Ruby repositories, the
  parameter branch first fired 103 times, 66 of them inside a background
  job's `perform(id)` (the id comes from the server code that enqueued the
  job, and the check belongs there) and one on `File.delete(path)`; both are
  now excluded, which brings the parameter branch to 36. The fixture gained a
  positive per fetch shape and four neighbors; removing any one guard makes it
  fail.
- `mcp-unscoped-query-object-fetch-kotlin` matched nothing, for the same
  reason as the C# rule: a `$REPO` filter on the whole rule, which was also
  case-sensitive (`.*Dao` did not match `dao`). The repository branch now
  matches `findById`/`findByIdOrNull`/`getById`/`deleteById` with one argument
  on a receiver named like a repository or DAO, which keeps in-memory registries
  out; the Exposed branch keeps its id-only `where` block. The fixture gained a
  positive and two neighbors; removing any one guard makes it fail.
- `mcp-unscoped-query-object-fetch-csharp` matched nothing: a
  `metavariable-regex` on `$REPO` applied to the whole rule, and the DbContext
  branches never bind `$REPO`. Each branch now carries its own filter
  (`Find`/`FindAsync` on a set, `FindAsync<T>` on a context,
  `First`/`Single`(`OrDefault`)(`Async`) with an id-only lambda, and
  `Find`/`FindAsync` on a repository). The id must now come from the caller:
  a parameter of a public method, or an expression built from one. On real
  clones most id-only fetches take a server-side id (a claim, the user's
  profile, a row just created, a foreign key of a loaded row), which is not
  S7. The rule also fires on three id-only finders in the C# header fixture,
  now marked for it; the fourth reads the `out` variable of `TryGetValue`, which
  the rule does not follow, and is marked `todoruleid`. The fixture gained
  three positives and six neighbors; removing any one guard makes it fail.
- `mcp-authz-scope-from-request-header-swift` matched nothing, for the same
  reasons. It is now a taint rule from `req.headers[...]` and
  `req.headers.first(name:)` to a Fluent `filter` on a scope key path or a
  `find(_:on:)` by key. A filter finding sits on the compared value, so a
  chained query reports the filter line. The fixture gained two positives and
  three neighbors; removing any one guard makes it fail.
- `mcp-authz-scope-from-request-header-kotlin` matched nothing, for the same
  reasons. It is now a taint rule from `call.request.header(...)`,
  `call.request.headers[...]` and Spring `@RequestHeader` parameters to a
  list/find/get/search/query/select call, positional or named argument, with
  quota and rate-limit calls excluded. Two fixture cases were marked as
  findings although the rule never covered them: an `Mcp-Session-Id` transport
  lookup (a server-issued session handle) and a checked bearer token. They are
  now `ok:` neighbors. The fixture gained one positive and four neighbors;
  removing any one guard makes it fail.
- `mcp-authz-scope-from-request-header-csharp` matched nothing, for the same
  reasons. It is now a taint rule from `Headers[...]`, the `out` variable of
  `Headers.TryGetValue(...)` and `[FromHeader]` parameters to a LINQ comparison
  with a scope property (either operand order) or a `Find`/`FindAsync` by key.
  The fixture gained two positives and six neighbors; removing any one guard
  makes it fail.
- `mcp-batch-resolve-missing-per-item-scope-filter-py` matched only an
  assignment (`x = [store.get_x(i) for i in ids]`), so a handler that returns
  the comprehension directly, the shape of its own positive fixture, was never
  reported. Measured on 22 real repositories, the old rule still reported 7
  assignments there, all reviewed as false positives: 5 were plain imported
  functions (semgrep resolves `from m import get_x` to `m.get_x`, so they
  matched `$STORE.$METHOD`) and 2 iterated ids the server had derived itself.
  The rule now matches the comprehension itself, requires a method call in the
  source text, and requires ids that come from a handler parameter or a field
  of one (`args.ids`). It still skips a comprehension that is filtered per item
  afterwards or in an enclosing comprehension. On the same repositories it
  reports 1 of those 7 places, and it fires on its own positives. New fixtures
  cover each guard.
- `detection/README.md` said every rule fires on its vulnerable fixture and stays
  silent on the fixed one. Measured with semgrep 1.182.1, 13 of 45 rules fire
  nowhere in their own fixtures and 5 more fire on fewer lines than marked
  (70 of 139 `ruleid:` markers uncovered, 7 of 180 `ok:` lines covered). The page
  now says so and points at the new per-annotation check; the rules themselves
  are not changed by this entry.
- `mcp-wildcard-sentinel-scope-bypass` fired on a ternary whose wide branch is
  a string literal, so a UI filter button rendered with
  `scope === 'all' ? 'active' : ''` was reported as a scope bypass. A string
  literal in that branch picks a label or a CSS class and widens nothing; the
  ternary forms now require a non-literal wide branch. The real-capture case
  (a scanned MCP server's web UI) is added to `wildcard-in-markup.js`, which
  joins the CI silence list. Fixture total unchanged; the positive ternary
  cases in JavaScript and Python still fire.
- `mcp-ratelimit-scope-from-forwarded-header-py` had no positive fixture and
  missed the most common quota shape: once the header value was stored in a
  variable, a counter call inside an `if` condition
  (`if store.get_quota_count(key) >= 10:`) did not match, while the same
  call as an assignment, a bare statement or a `return` did. The counter
  call is now matched anywhere inside the statement. New fixture
  `xff-for-ratelimit.py` ports the JavaScript real-capture fixture and fires
  three times; its session-keyed case stays silent. Fixture total 78 -> 81.
- `mcp-admin-named-tool-missing-role-check-py` fired on any decorator, so a
  typer/click CLI command named `admin` was reported as an unguarded MCP tool.
  The rule now requires a tool registration decorator (`@<x>.tool` or
  `@<x>.tool(...)`), which is what its message describes. The new negative
  fixture `admin-named-cli-command-not-a-tool.py` comes from a real false
  positive (a loopback-only admin panel command in an MCP server repository)
  and is on the CI silence list. It does not change the fixture total; the existing
  positive case still fires.
- Twelve references in the rule files pointed at three README anchors that no
  longer existed (`#scenario-s6--foreign-parent`,
  `#scenario-s11--xff-quota-bypass`, `#scenario-s13--jwt-token-scope-confusion`).
  The README now carries those anchors, and a test fails when a rule links to
  an anchor the README does not have.
- Five stale scenario counts: `CONTRIBUTING.md` said nine planted bugs, the
  issue chooser said seven, the missed-detection template said nine twice and
  the Go section of `detection/README.md` said seven. The server wires
  thirteen. A test now derives the count from the server and checks the prose
  in those files against it. A comment in `poc/exploit.js` carried the same
  stale count and now states none.
- Ten rule messages printed three stray characters where an em dash was
  meant (UTF-8 read as cp1252). Semgrep emitted them on 21 of the 72 fixture
  findings. The messages are repaired and a test rejects the sequence.
- `SECURITY.md` pointed at a README hunt checklist; it now links
  `docs/hunt-checklist.md`.
- A line with an `org_id`-style override was reported twice under one rule
  id, once by each of the two definitions. It is reported once. Measured on
  `src/`: 13 findings before, 11 after, on the same lines.
- The S2 fixtures for JavaScript and Python are back. The 3.10 release
  overwrote them with the S13 cases, which left
  `mcp-client-supplied-scope-overrides-session` and its Python ternary
  sibling with no fixture, the `user_id` case added after CVE-2026-9135
  included. Both sets now sit side by side
  (`client-supplied-scope-overrides-session.*` and
  `token-scope-claim-overrides-session.*`), and the fixture scan expects 78
  findings instead of 72.
- `solutions/s13.md` said no rule matched a parameter named `scope`. One has
  since 3.10; the note now names it.
- `detection/README.md` said the main rule file holds 20 rules and listed 43
  ids in a table introduced as complete. The file holds 21, and the table
  lists all 45.

### Security

- `package-lock.json`: `body-parser` 2.3.0 -> 2.4.0 and `fast-uri` 3.1.8 ->
  3.1.9, the first patched releases for GHSA-27r3-jxmh-p828 (body-parser)
  and GHSA-333x-w4r6-6crp, GHSA-wjr9-j795-jxcr, GHSA-xhq7-xmqj-769h and
  GHSA-w74x-v6f9-j3xg (fast-uri). Both are transitive, through `express` and
  `ajv` under `@modelcontextprotocol/sdk`, and the new versions sit inside
  the ranges those parents already declare, so `package.json` is unchanged.
  `qs` moves 6.16.0 -> 6.16.1 because body-parser 2.4.0 requires it.

## [3.12.3] - 2026-09-22

### Security

- The composite action no longer interpolates `${{ inputs.path }}` (or any
  other expression) into its shell script. Values reach the script through
  `env:`, so a `path` derived from a PR title or branch name cannot run as
  shell in the caller's CI.
- The semgrep engine is pinned (`detection/requirements.txt`,
  `semgrep==1.177.0`) for both the action and CI, instead of installing
  whatever release was current on the day. Dependabot now updates the pin,
  and every bump runs the exact fixture-count check.
- `package-lock.json` is committed and CI installs with `npm ci`, so every
  transitive dependency is pinned with an integrity hash.
- The dogfood CI job no longer requests `security-events: write`; it uploads
  no SARIF and now runs with the workflow's read-only token.

### Fixed

- README's "Expected `npm run poc` output" block showed 40 rows under a
  "38/38" footer and "14 cross-tenant routes" where the hardened arm tries
  13; it is now the literal PoC output.
- `CITATION.cff` carried version 3.12.1 and an abstract describing seven
  scenarios; it now matches the release and the thirteen scenarios.
- README gained Scenario sections for S11-S13; the stated test count,
  the challenges host config, and stale CI and PoC header comments were
  brought up to date.

### Added

- `test/ci-hardening.test.js` holds the action/workflow rules above;
  `test/readme-poc-output.test.js` runs the PoC and compares it with the
  README block; `test/docs-consistency.test.js` now also checks
  `CITATION.cff`, the README test count, per-scenario README sections and
  the host config. Suite: 70 tests.

## [3.12.2] - 2026-09-21

### Security

- Fixed-mode note read and update now return a single uniform "unavailable"
  response for a missing id and for a cross-tenant id alike, so the error no
  longer distinguishes "does not exist" from "belongs to another tenant". The
  deliberately vulnerable lessons are unchanged.
- The HTTP lab transport binds to `127.0.0.1` by default; set `HOST` explicitly
  for a non-loopback listener.

## [3.12.1] - 2026-09-17

### Fixed

- `mcp-unscoped-query-object-fetch-py`: the `$S.get($MODEL, $ID)` branch no longer
  fires on a string-literal key (e.g. `response.get('Item', {})`) — a
  metavariable-pattern now requires `$MODEL` not be a quoted string, so a plain
  dict `.get()` is no longer misread as an unscoped model fetch (false positive,
  root-caused against a real-world MIT-licensed file).
- `mcp-unscoped-query-object-fetch-py`: the `$Q.filter_by(id=$ID)` branch now
  matches `filter_by(id=$ID, ...)` with the JS sibling's tenant-key exclusion
  (`workspace_id` / `org_id` / `tenant_id` / …). A tenant-scoped fetch stays
  silent; a non-tenant extra keyword argument — still an object-level authz gap —
  now fires (false negative closed).

## [3.12.0] - 2026-09-14

### Added

- Detection `mcp-unscoped-query-object-fetch-taint` (taint mode, JS + TS): only a
  client-sourced id (`req.params` / `req.body` / `req.query`) reaching an unscoped
  object fetch or delete is flagged. A server-trusted id — a `res.locals`
  middleware object or a session value — is no longer a false positive, a
  provenance distinction the provenance-blind pattern rule cannot make.
- Admin-route exemption on the taint rule: a handler behind an admin role guard is
  intentionally broad, so a client-id delete there is not the S7 bug
  (framework-agnostic `pattern-not-inside`).
- Two teaching fixtures: a dual-marked fixture where the pattern rule and the taint
  rule deliberately disagree on the `res.locals` case, and an admin-guard fixture.

### Changed

- `mcp-unscoped-query-object-fetch` suppressor now also recognises Prisma `delete`
  / `update({ where })`, removing a `documents.js`-class false positive on a scoped
  `{ where: { id, workspaceId } }` mutation.
- `action.yml` excludes test / spec / `__tests__` trees from the scan.
- Rule count 44 → 45; `detection/README.md` and the root README counts updated to
  match. Fixture finding count 63 → 72.

## [3.11.2] - 2026-09-14

### Changed

- Detection `mcp-batch-resolve-missing-per-item-scope-filter` (JS + Python): the
  `$METHOD` regex now requires a suffixed accessor (`getNote`, `findById`), so a
  bare `.get` / `.find` on a local `Map` or dict is no longer mistaken for a
  batch store fetch — the single largest false-positive source measured against a
  real Express/Node codebase.
- Detection `mcp-write-parent-from-client-argument` (JS + Python): a tenant-key
  value that is a function call is excluded, so a server-derived getter
  (`createContext({ tenantId: getTenantId() })`) is no longer read as a
  caller-controlled foreign-parent write. The plain `org_id`-argument true
  positive is unaffected.
- Removed the duplicate S12 copy of the batch-resolve rule (both the JS and the
  Python copy reused the S3 rule ids). The JS copy double-counted every batch
  finding; the Python copy was dead (its `pattern-not` equalled its `pattern`).
  Rule count 46 → 44; `detection/README.md` and the root README counts updated to
  match.

### Added

- Four real-capture negative fixtures (JS + Python), captured from a real scan,
  that pin both hardenings as SILENT.
- The fixture CI job now fails on any Semgrep parse error — a partial-parse was
  previously invisible behind a "Parsed ~100%" summary — and asserts per-rule-id
  that the new negatives stay silent while the S6/S12 positives still fire.

### Fixed

- Four fixtures (three C#, one Swift) only partial-parsed under Semgrep, leaving
  their rules unvalidated: C# top-level fields after type declarations were
  relocated, and the Swift `if let x = try await …` bindings were split into a
  `let` followed by `if let`. All fixtures now parse fully.

## [3.11.1] - 2026-09-06

`v3.11.0` shipped with `CITATION.cff` still naming **3.5.0** -- six minor
versions behind. That was corrected on `main` after the release, which fixes
the repository but not the artefact: anyone citing the published `v3.11.0` tag
still reads a version that predates the SARIF export, the authorization-chain
evidence and the five-language corpus.

A patch release is the only way that correction reaches the tag.

### Fixed

- `CITATION.cff` names 3.11.1 and is now checked mechanically against
  `package.json`. The check compares the two versions directly rather than
  scanning for a leftover old string -- a scan only works between a bump and a
  release, and goes blind exactly when the tag catches up, which is how this
  drifted for six minor versions without anything objecting.

### Also on main since 3.11.0, not requiring a release of their own

- `CODEOWNERS` added -- the last community surface this repo was missing.
- `zod` 4.4.3 -> 4.5.4 (dependabot).

## [3.11.0] — 2026-09-05

The PoC's findings become machine-readable: an authorization **chain** is now
emitted as structured evidence and exported as SARIF, so a finding carries the
sequence that produced it rather than just the endpoint that failed.

### Added

- **Authorization-chain events.** The PoC emits each step of an authorization
  decision, so a finding can be read as a sequence (which call, with whose
  token, resolving which object) instead of a single endpoint verdict.
- **MCP chain-event identification** — chain events are tagged with the MCP
  operation that produced them, which is what makes a multi-step finding
  attributable rather than merely observed.
- **Machine-readable evidence export** (`--json-output`) and **SARIF export**
  (`--sarif-output`), so a lab run can feed a code-scanning pipeline or any
  SARIF viewer. README documents both flags.

### Changed

- Lab test and PoC output counts re-synced with what the code actually
  produces; `test/docs-consistency.test.js` keeps that claim mechanical rather
  than hand-maintained.

### Note

These shipped in #38 but only reached the counter line of `[3.10.0]`; the
features themselves were never described in a changelog entry and the version
did not move. This section is that entry, and `package.json` moves with it.

## [3.10.0] — 2026-08-25

### Added

- **Scenario S12 — Batch/bulk endpoint BOLA** (CWE-639 / CWE-862): new
  `note_batch_resolve` tool resolves a batch of note ids without a per-item
  org-scope filter — the "list→get asymmetry" at batch scale. Semgrep rule
  `mcp-batch-resolve-missing-per-item-scope-filter` (+ `-py`).
- **Scenario S13 — JWT/token scope confusion** (CWE-290): new
  `note_get_by_token_scope` tool trusts a caller-supplied `scope`/`aud`
  parameter as the authorization scope. Extended
  `mcp-client-supplied-scope-overrides-session` (+ `-py-ternary`) to cover it.
- **Real-capture corpus signatures for five languages** (Java, C#, Ruby, PHP,
  Kotlin) replacing the earlier placeholder S7/S10 patterns — drawn from public
  MCP-SDK / framework source. Kotlin S10 (`KtorServer.kt` header → transport) is
  the canonical cell; Ruby is an ideal same-repo FIRE/SILENT canary; PHP S10 is
  lowered to a documented taint recommendation (header-source → auth-sink).

### Changed

- Now **13 scenarios** (S1–S13), **18 tools** + 1 resource, **40 detection
  rules** across the `detection/semgrep/` directory (JS/TS + Python siblings +
  Go, Rust, Kotlin, Java, Ruby, PHP, C#, Swift language packs).
- CI fixture-finding count: **42 → 66**.
- PoC two-way gate: **38/38 rows** (13 scenarios + hardened build); unit tests: **52**.
- `SECURITY.md`: **13 planted flaws** (S1–S13).

## [3.8.1] — 2026-08-25

### Fixed

- **`mcp-ratelimit-scope-from-forwarded-header` (+ `-py`) now fires on real-capture fixtures.** The S11 rule's `pattern-either` structure was tuned to match the actual SurfSense audit pattern: optional-chained header access (`extra?.requestInfo?.headers?.["x-forwarded-for"]`) with nullish coalescing (`?? session.userId`) assigned to a variable, then used in quota/rate-limit store calls (`store.getQuotaCount(quotaKey)`, `store.isRateLimited(rateLimitKey)`). Block patterns matching the function body now correctly bind the header variable across assignment and use sites. Two-way canary verified:
  - FIRE: `xff-for-ratelimit.js` — all three quota/rate-limit vulnerability cases match (3 findings)
  - SILENT: `xff-for-logging.js` — XFF read for logging only produces zero findings
- CI fixture count updated: 39 → 42 (3 new S11 JS findings)

## [3.8.0] — 2026-08-24

### Added

- **Scenario S11 — X-Forwarded-For quota/rate-limit bypass**, the quota/rate-limit
  sibling of S10 on the **HTTP transport surface**. The new `note_create_limited`
  tool enforces a per-client creation quota (max 3 notes). In vuln mode the
  quota key is the `X-Forwarded-For` header — any caller can spoof it to reset
  their quota and create unlimited notes. In fixed mode the quota is keyed to
  the server-trusted session (`session.userId`). Real-world source: audit found
  SurfSense `rate_limiter.py` using XFF as the client identity for rate limiting.
  (CWE-639 / CWE-290.)
- `src/tools.js`: new `note_create_limited` tool with XFF-based quota (vuln) vs
  session-based quota (fixed). `src/store.js`: `getQuotaCount`/`incrementQuota`
  methods for the quota surface.
- Detection rules `mcp-ratelimit-scope-from-forwarded-header` (+ `-py` FastMCP
  sibling) plus real-capture fixtures. They key on quota/rate-limit header names
  (`X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`) used as the key for a quota
  or rate-limit counter; a non-quota header read for logging stays silent — the
  two-way canary.
- `challenges/s11.md` + `solutions/s11.md`. S11's challenge Setup uses the HTTP
  server; every other challenge's Setup now also pins `LAB_S11=fixed`.

### Fixed

- **`mcp-authz-scope-from-request-header` (+ `-py`) hardened against false positives.**
  The rule previously fired on ANY read of a scope-shaped header (`X-Forwarded-For`,
  `X-Org-Id`, ...). Now it REQUIRES the header value to reach an AUTHORIZATION
  DECISION (a store/list call that selects tenant scope, or an orgId binding in
  a query), not merely be read into a variable. Two-way canary verified:
  - FIRE: `const org = headers["x-org-id"]; return listNotesByOrg(org)` (scope decision)
  - SILENT: `const ip = headers["x-forwarded-for"]; logger.info(ip)` (logging only)
- **`mcp-wildcard-sentinel-scope-bypass` hardened against false positives.**
  The rule previously fired on ANY `"*"`/`"all"` comparison with a scope-like
  parameter name. Now it REQUIRES the wildcard to be in an AUTHORIZATION BYPASS
  CONTEXT (it gates scope widening, returns all tenants' data), not a textual
  comparison. Two-way canary verified:
  - FIRE: `if (scope === "*") return allOrgsNotes()` (authz bypass)
  - SILENT: `text.replace(/\*(.+?)\*/, "<b>$1</b>")` (markup) or UI search filter

### Changed

- Rule count 22 → 24 (+2 S11). Fixture finding count updated for new fixtures
  and hardened rules. Scenario count 10 → 11; tool count 15 → 16
  (`note_create_limited`). PoC two-way gate 26 → 28 rows (two S11 arms, run
  over a real HTTP round-trip with spoofed XFF). `docs-consistency.test.js`
  accepts an `http-server.js` Setup command and counts up to 16 tools + 1 resource.
- Real-capture fixtures added: `xff-for-logging.js/.py` (SILENT for S10 rule),
  `wildcard-in-markup.js` (SILENT for S4 rule), `xff-for-ratelimit.js` (FIRE
  for S11 rule) — minimal/anonymized patterns from the 9-repo audit.

Verified before release: 51 unit tests, PoC two-way gate 28/28 rows (incl. the
S11 HTTP arm proving a spoofed `X-Forwarded-For` bypasses quota in vuln and is
ignored in fixed), and `semgrep --config detection/semgrep/` gives correct
findings with 0 parse errors across all four languages.

## [3.7.0] — 2026-08-24

### Added

- **Scenario S10 — Forwarded-header-as-scope**, the lab's first scenario on the
  **HTTP transport surface**. Over the streamable-HTTP transport the SDK hands
  each tool call the request's headers in `extra.requestInfo.headers`. The new
  `note_get_scoped` tool trusts an `X-Org-Id` header — "set by the gateway" — as
  the org scope, but any client talking to the server directly sets that header
  itself. It is the transport-layer sibling of S2 (scope-as-param) and the
  real-world class of *trusting `X-Forwarded-For` for a security decision*.
  Because stdio carries no headers, S10 only manifests over HTTP — so it ships
  its own `src/http-server.js`, and a stdio-only review never sees it.
  (CWE-639 / CWE-290.)
- `src/http-server.js` — a minimal streamable-HTTP entry point running the same
  tools and store, the transport S10 needs. `guard()` now forwards the SDK's
  `extra` (RequestHandlerExtra) so a handler can reach `requestInfo`.
- Detection rules `mcp-authz-scope-from-request-header` (+ `-py` FastMCP
  sibling) plus fixtures. They key on the header **name**, so a non-scope
  header (`X-Request-Id`) read for logging stays silent — the two-way canary.
- `challenges/s10.md` + `solutions/s10.md`. S10's challenge Setup uses the HTTP
  server; every other challenge's Setup now also pins `LAB_S10=fixed`.

### Changed

- Rule count 20 → 22 (+2 S10). Fixture finding count 41 → 44 (23 JavaScript +
  15 Python + 3 Go + 3 Rust). Scenario count 9 → 10; tool count 14 → 15
  (`note_get_scoped`). PoC two-way gate 24 → 26 rows (two S10 arms, run over a
  real HTTP round-trip with a spoofed header). `docs-consistency.test.js` now
  accepts an `http-server.js` Setup command and counts up to 16 tools.

Verified before release: 51 unit tests, PoC two-way gate 26/26 rows (incl. the
S10 HTTP arm proving a spoofed `X-Org-Id` reads cross-org in vuln and is ignored
in fixed), and `semgrep --config detection/semgrep/` gives 44 findings with 0
parse errors across all four languages.

## [3.6.0] — 2026-08-24

### Added

- **Scenario S8 — Resource-URI-as-scope**, the lab's first scenario on the
  `resources/read` MCP primitive instead of `tools/call`: a `note://{token}/{orgId}/{noteId}`
  resource template whose handler trusts the `orgId` URI path segment as the
  authorization scope. Every prior scenario (S1-S7) is a tool; `resources/*`
  has its own registration API, its own handler signature (`(uri, variables)`
  instead of a single args object), and its own client call — a review that
  reads "every tool" never sees this surface. It is also quieter than a
  tool-call exploit in practice: MCP hosts commonly gate tool calls behind an
  approval prompt while treating a resource read as inert.
- Detection rule `mcp-resource-uri-variable-used-as-scope` (S8) plus its
  `-py` FastMCP sibling — a resource/tool-agnostic `$VAL` axis borrowed from
  S6's rule: session-derived scope stays silent, a caller-supplied URI
  variable used as the scope fires.
- Fixture `resource-uri-variable-used-as-scope.js`/`.py` — one vulnerable
  case, the fixed sibling, and a legitimate sibling whose URI template
  carries no tenant segment at all.
- `challenges/s8.md` + `solutions/s8.md`.
- **Scenario S9 — Authz-from-client-round-tripped-value**, on the tool-
  chaining surface: `note_share_prepare` mints a correctly-authorized opaque
  grant for the caller's own note; `note_share_redeem` decodes it and serves
  whatever `noteId` is inside, with no re-check against the redeeming
  session. The grant is plain base64url JSON with no signature, so no
  cryptography is needed to tamper with it — decode, edit `noteId`,
  re-encode. MCP tool chains have no server-side continuity between two
  `tools/call` invocations; every value crossing that gap travels through
  the client (and, in an agentic loop, through the calling model's own
  context).
- `challenges/s9.md` + `solutions/s9.md`.
- Go language pack: three `-go` rules covering S1, S2, and S7 for MCP
  servers built on `modelcontextprotocol/go-sdk`, in their own file
  (`detection/semgrep/mcp-object-authz-go.yml`) since Go's syntax (no
  `||`/ternary, PascalCase/camelCase casing) can't parse as JavaScript or
  Python.
  - `mcp-missing-object-authz-check-go` (S1) — the guard-call exemption
    list carries both exported and unexported spelling of each guard name.
  - `mcp-client-supplied-scope-overrides-session-go` (S2) — Go's zero-value
    fallback idiom, the language's spelling of the override this rule's
    JS/PY siblings catch via `||`/ternary.
  - `mcp-unscoped-query-object-fetch-go` (S7) — the struct/ORM primary-key
    lookup idiom (`db.First(&x, id)`). WARNING, same honesty as its
    siblings, and an explicit gap: a raw-SQL-string lookup is not covered
    (see `detection/README.md`).
- Rust language pack: three `-rust` rules covering S1, S2, and S5 for MCP
  servers built on the `rmcp` crate, in their own file
  (`detection/semgrep/mcp-object-authz-rust.yml`). Semgrep's Rust support was
  verified to parse the real `rmcp` handler idiom
  (`Parameters(T { .. }): Parameters<T>` destructuring on a `#[tool_router]`
  impl) before the rules were written.
  - `mcp-missing-object-authz-check-rust` (S1) — the `let`-bound fetch/mutate
    sequence, guard-call exemptions in snake_case.
  - `mcp-client-supplied-scope-overrides-session-rust` (S2) — a
    client-destructured scope field reaching the sink in place of the
    session's own; anchored name regex keeps a session field access silent.
  - `mcp-admin-named-tool-missing-role-check-rust` (S5) — an admin-named
    `#[tool]` async fn whose body never calls a role check.

### Changed

- The Semgrep scanner (`action.yml`, CI, and the contributor docs) now loads
  the whole `detection/semgrep/` directory instead of the single
  `mcp-object-authz.yml` file, so per-language rule files (Go, Rust, and any
  future language) load automatically without re-touching the shared entry
  point. `docs-consistency.test.js` enumerates rule ids across all `*.yml`
  files accordingly.
- Rule count 12 → 20; Python-carrying rules 8 → 9. Fixture finding count
  33 → 41 (21 JavaScript + 14 Python + 3 Go + 3 Rust) — S8 adds exactly one
  ruleid line per language (JS/Python), the Go pack three and the Rust pack
  three. S9 adds no fixture: measured against a probe file, the existing
  `mcp-missing-object-authz-check` (S1's rule) already catches its
  assignment-carrying vuln shape.
- `src/tools.js` now registers one MCP resource and two more tools (fourteen
  total) alongside the original twelve. `src/server.js` reads `LAB_S8` and
  `LAB_S9` alongside `LAB_S1..LAB_S7`.
- `poc/exploit.js`'s two-way gate grows from 19 to 24 rows (two S8 rows,
  three S9 rows; the `ALL`-fixed cross-tenant-route count grows from 9 to 11
  to include the resource read and the tampered-grant redeem).
- Running the ruleset against this lab's own `src/` now flags 7 of 9
  scenarios (S2, S3, S4, S6, S7, S8, S9) instead of 5 of 7 — S1 and S5 remain
  the only two missed, for the same toggle-blindness reason documented in
  `detection/README.md`.

Verified before release: 51 unit tests (including `docs-consistency.test.js`),
PoC two-way gate 24/24 rows, fixture scan 41/41 matching `ci.yml`'s `want`,
dogfood scan against `src/` 7 → 10 findings (did not drop), and zero findings
across the official `@modelcontextprotocol/sdk` with a planted canary proving
the scan reached that tree.

## [3.5.0] — 2026-08-23

### Added

- Four `-py` sibling rules, closing the last JavaScript/TypeScript-only shapes.
  The reference MCP SDKs ship in both languages; eight of the twelve rules now
  cover Python:
  - `mcp-batch-resolve-missing-per-item-scope-filter-py` (S3) — the batch
    resolve as a list comprehension (`[store.get_note(i) for i in ids]`);
    `.map` with an arrow has no Python spelling.
  - `mcp-admin-named-tool-missing-role-check-py` (S5) — FastMCP registers
    tools as decorated functions, so this sibling keys on the function name
    carrying `admin` and the body lacking a role check.
  - `mcp-unscoped-query-object-fetch-py` (S7) — `filter_by(id=...)` with no
    tenant kwarg and primary-key `session.get(Model, pk)`. A Model-name
    constraint keeps `config.get("timeout", 30)`-style `dict.get` calls
    silent (measured). WARNING like its JS sibling.
  - `mcp-write-parent-from-client-argument-py` (S6) — the kwargs spelling of
    the foreign-parent create/save. As predicted, the JS rule's core object-
    literal pattern cannot parse as Python, so it ported as a sibling rather
    than a merged rule.

### Fixed

- **`mcp-missing-object-authz-check`'s read branch had never fired on
  anything.** `patterns` is an AND: the `$MUTMETHOD` regex sat at top level,
  so when `pattern-either` took the read branch (`resolve -> get ->
  return ok(obj)`) the metavariable was never bound and the match died.
  Measured before the fix: every pure-read spelling of a cross-tenant fetch
  returned **zero** findings while the mutation was caught. The branches are
  now scoped blocks carrying only their own constraints, the read branch is
  anchored at the session-resolution line (required for its exclusions to
  engage — see below), and fixture pairs pin both halves: the caught read
  and the guarded read, in JavaScript and Python.
- **False positive on the official SDK, found by widening the measurement.**
  Scanning the full shipped `@modelcontextprotocol/sdk` tree (344 files,
  `dist/` included — earlier releases had measured a narrower subset) surfaced
  two findings from `mcp-batch-resolve-missing-per-item-scope-filter`, both
  the same shape: `relatedIds.map(id => this._requestResponseMap.get(id))` —
  an in-memory response-map lookup, not a storage resolve. Receivers ending
  in a container-ish suffix (map/cache/memo/index) are now excluded from both
  batch rules; everything else, including `this.store`-shaped receivers,
  still matches. Re-measured after the fix: zero findings, with a planted
  three-violation canary inside the copied tree firing 3/3 — proving the scan
  reached the code rather than silently skipping it (`node_modules` is
  skipped even under `--no-git-ignore`; an unverified `0` is not a result).
- **The README claim that the S1/S5 "miss" was "a real limitation, not a lab
  artifact" was wrong.** Measured on production-shaped files with the toggle
  stripped out: both rules fire exactly as designed. They go quiet only where
  a guard is written but gated behind a runtime toggle — this lab's own
  scaffolding shape. Decision, taken deliberately and pinned by new fixtures
  (`toggle-blindness.js`): the rules do NOT see through toggles. Treating a
  conditionally-present guard as absent would flag
  `if (config.strictAuthz) requireAccess(...)` — a legitimate production
  pattern, textually indistinguishable from the lab's toggle at this matching
  depth. A gate that wide produces the false positives that get a rule
  switched off.

### Changed

- Rule count 8 → 12; Python-carrying rules 3 → 8. Fixture finding count
  21 → 33 (20 JavaScript + 13 Python), including two deliberate second
  signals: unguarded admin handlers are flagged both for the missing role
  check and, via the now-live read path, for the missing object check —
  two true findings about one handler.

Verified before release: 51 unit tests, PoC two-way gate 19/19 rows, all four
acceptance gates green, and zero findings across the official
`@modelcontextprotocol/sdk` — with a planted canary proving the scan reached
that tree rather than silently skipping it.

## [3.4.0] — 2026-08-23

### Added

- Detection rule `mcp-write-parent-from-client-argument` (S6) — a `create`/`save`
  whose parent or tenant key comes from a caller-supplied argument instead of the
  session, with no membership check on it. Every other rule in the set guards a
  read; this one guards a write, and the asymmetry is the point: a caller who
  cannot read another tenant's data may still be able to create data inside it.
  WARNING rather than ERROR, for the same reason S7's rule is: bound straight
  from an argument it is a true positive, bound through a local the variable's
  origin decides and one call site cannot show it.
- Fixture `write-parent-from-client-argument.js` — four vulnerable spellings
  (bare argument, argument via a local, `args.workspaceId`, ORM `save` binding
  `tenantId`) and three correct ones, including a cross-team tool that accepts a
  destination and verifies membership first. Flagging that last one would be the
  false positive that gets the rule switched off.

### Fixed

- `detection/README.md` claimed `mcp-client-supplied-scope-overrides-session`
  covered S6. Measured, it does not. It fires inside `note_create_in_org`, which
  is why the scenario looked covered — but what it matches is this lab's own
  `modes.s6 === "vuln" && org_id ? org_id : session.orgId` toggle, a line no
  production server writes. Run against four real-world spellings of S6 the
  full seven-rule set returned **zero findings**. The claim is corrected and the
  scenario now has a rule that measures its actual shape.

### Changed

- Fixture finding count 17 → 21 (15 JavaScript + 6 Python); rule count 7 → 8.

Verified before release: 51 unit tests, PoC two-way gate 19/21 rows unchanged at
19/19, fixture annotations 4 of 4 `ruleid:` firing and 0 of 3 `ok:` firing, and
zero findings across the 336 JavaScript/TypeScript files of the official
`@modelcontextprotocol/sdk` — with a planted canary proving the scan reached
that tree rather than silently skipping it.

## [3.3.0] - 2026-08-22

### Fixed

- **Finished the S7 rollout across every surface, and gated it.** 3.3.0 shipped
  the scenario with the source, PoC, rules and main README updated — and left
  `challenges/`, `SECURITY.md`, `CONTRIBUTING.md`, `CITATION.cff` and `.github/`
  behind. The pre-ship check was scoped to the files that happened to be edited,
  which is exactly how a surface gets missed.

  One miss was **functional, not cosmetic**: each challenge's Setup command pins
  the *other* scenarios to `fixed` so its own mission has one answer. All six
  still pinned six toggles instead of seven, leaving S7 live — so S1's "find the
  one tool that lets you cross tenants" had two answers, and so did the rest.

  Also corrected: the README env-var table and all three all-fixed commands now
  carry `LAB_S7`; `challenges/README.md` has the S7 row and counts seven;
  `SECURITY.md`/`CONTRIBUTING.md`/`CITATION.cff` count seven planted flaws; the
  issue template's coverage number is 5-of-7 and its config link no longer points
  at a heading that does not exist; and `detection/README.md` lists all seven
  rules — the `-py-ternary` rule had been missing from that table since the
  previous release.

### Added

- **`test/docs-consistency.test.js`** — the durable fix. It derives the scenario
  list from the `LAB_S*` toggles the server actually reads, the tool count from
  the `registerTool` calls, and the rule ids from the ruleset, then checks the
  docs against them. Counting by hand is what failed, so nothing in it is counted
  by hand. Mutation-checked against the real defects: removing `LAB_S7` from a
  challenge Setup fails with *"that scenario stays vulnerable and this challenge
  has more than one answer"*; dropping the S7 table row or a toggle from an
  all-fixed command each fail too. Add an S8 and it names every file left behind.

  Suite is now 51 tests (was 42).

### Added

- **Scenario S7 — "The Missing Key" (`note_get_by_query`).** The lab taught only
  one shape of object-authz bug: resolve an object by id, then forget a separate
  `requireOrgAccess()` call (S1). Real MCP servers rarely look like that. They
  bind the tenant into the query — `repo.findOneBy({ id, workspaceId })` — and
  the bug is quieter: the tenant key is simply left out of the filter. There is
  no guard call to be missing, which is exactly why a guard-call review walks
  past it. This is the shape **CVE-2026-54052** (n8n, CVSS 9.6) took. S7 plants
  that omission (`store.findNoteBy({ id })` in vuln, `{ id, orgId }` in fixed),
  with a challenge, a solution, a two-way PoC row, and three unit tests.

  The scenario was written after auditing four production MCP servers
  (activepieces, Directus, Flowise, n8n) for this class. All four were clean, and
  all four defend the same way — the tenant identity comes from the authenticated
  session and is bound into the query — which is now documented in
  `solutions/s7.md` as field-grounded "how real servers get this right."

- **Detection rule `mcp-unscoped-query-object-fetch`** for the S7 shape. It flags
  a repository fetch (`findOneBy` / `findOne({ where })` / `delete` / `softDelete`)
  whose filter carries an `id` but no tenant-shaped key, and stays silent when a
  tenant key (`workspaceId` / `projectId` / `orgId` / …) is bound. Unlike the
  other six rules it is **WARNING, not ERROR**: a single call cannot prove the
  entity is tenant-scoped, so it flags the shape for review rather than asserting
  a bug. Measured review rate on the four audited servers: 0 on activepieces and
  Directus, a handful each on Flowise and n8n that all resolved to safe on
  reading. Still **zero findings against the official `@modelcontextprotocol/sdk`**
  (168 files), so the headline benchmark holds across all seven rules.

### Changed

- CI's fixture-count gate moves 14 → 17 (11 JavaScript + 6 Python).
- Detection coverage against the lab's own runtime-toggle source is now **5 of 7
  scenarios** (S2, S3, S4, S6, S7); S1 and S5 remain uncaught for the reason
  `detection/README.md` documents.
- Version realigned to 3.3.0 across `package.json`, `package-lock.json` and
  `CITATION.cff` (they trailed at 3.2.0 while the last published tag was v3.2.1).

## [3.2.0] - 2026-08-22

### Added

- **Python coverage for three of the object-authz rules.** The reference MCP
  SDKs ship in TypeScript *and* Python, so a JavaScript-only ruleset could see
  at most half the ecosystem. `mcp-missing-object-authz-check`,
  `mcp-client-supplied-scope-overrides-session` and
  `mcp-wildcard-sentinel-scope-bypass` now declare `python`, each with a
  matching Python fixture carrying both the vulnerable and the guarded case.

  The other two rules (`mcp-batch-resolve-missing-per-item-scope-filter`,
  `mcp-admin-named-tool-missing-role-check`) stay JavaScript-only on purpose:
  their exclusions are written against `server.registerTool(...)` plus an
  arrow function, a shape that can never match Python. Declaring `python` on
  them would add patterns that cannot fire — coverage on paper, nothing in
  practice. Python equivalents need `@server.tool()`-shaped patterns and their
  own fixtures, which is separate work.

- **`mcp-client-supplied-scope-overrides-session-py-ternary`** — Python's
  `x if x else y`. The `or` spelling normalises to `||` and was already
  covered; this is the other idiomatic form of the same defect. It is a
  separate rule rather than another pattern on the shared one because a
  multi-language rule requires every pattern to parse in *every* declared
  language, and this one is not valid JavaScript. Adding it to the shared rule
  made that rule invalid — and the scan still exited 0 while silently losing
  six findings across both languages.

- **`detection/` — Semgrep static-analysis rules for the same bug class the
  challenges teach.** Six rules (`detection/semgrep/mcp-object-authz.yml`),
  one per code shape from S1-S6 (S2/S6 share a rule — same shape, different
  tool), each with a matching vuln/ok fixture pair in
  `detection/semgrep/fixtures/`. Complements the hands-on lab: the
  challenges train a human to read tool handlers; this is the automatable
  half a CI pipeline or pre-commit hook can run against a real MCP server's
  source. Honestly documented limitation (`detection/README.md`): against
  this lab's own `src/tools.js` (vuln/fixed gated by a runtime `LAB_MODE`
  toggle in the same function, not separate files) the rules catch S2/S3/
  S4/S6 but miss S1/S5 — both rely on "no authz call appears between lookup
  and sink," and in `tools.js` the call *does* appear, just behind an `if
  (modes.sN === "fixed")` runtime condition a non-dataflow static rule can't
  evaluate. Real limitation, not a lab artifact — any codebase with a
  feature-flagged authz check has the same blind spot for this rule shape.
- CI: new `detection-rules` job runs the ruleset against its own fixtures
  and asserts the expected finding count, so a future edit that silently
  breaks a rule (over- or under-matching) fails the build the same way a
  broken two-way-gate row would.


- **Two-way gate now covers the all-`fixed` hardened build (`ALL` rows, 15 → 17).**
  Each S1-S6 arm pins one toggle and leaves the other five at their `vuln`
  default — that is what makes them isolated, and it is also why the build the
  README tells readers to run for a hardened server had no coverage at all. The
  new arm asserts both halves on the whole server: nine cross-tenant routes as
  an ordinary user are all blocked, and legitimate access (Dana's admin
  cross-org read, Bob's own note) still works.
- Verified by mutation, not assertion: disabling S4's fix so only the `"all"`
  sentinel leaks leaves **both** S4 rows green (that arm only tries `"*"`) while
  the `ALL` row reports `OPEN=1` and the gate exits 1. Disabling S5's fix is
  likewise caught. The hardened build itself was measured clean before the arm
  was written — this closes a coverage gap, not a live bug.

### Changed

- **`mcp-wildcard-sentinel-scope-bypass` now filters on the compared
  identifier.** Its pattern is `$PARAM == "*"`; `==` is JavaScript's secondary
  equality operator but Python's only one, so without a filter it matched any
  literal `"*"` comparison. Measured against a real 215-file Python MCP
  server: two findings, both a tokenizer doing `ch == "*"`, both false. The
  filter keeps the identifiers the rule's own message already names
  (`org_id`/`tenant_id`/`project_id`/`user_id`); both JavaScript call sites in
  this lab use `org_id`, so JS coverage is unchanged.

- **Every guard exclusion gained a `snake_case` twin.** The exemption list only
  knew `requireOrgAccess`-style names, so a correctly guarded Python handler
  calling `require_org_access(...)` was reported as vulnerable. A gate wider
  than the defect it targets gets switched off, which protects nothing.

- CI's fixture-count gate moves from 8 to 14 (8 JavaScript + 6 Python), and the
  job's display name loses its rule count entirely. Branch protection pins a
  required check by exact display name, so a name like "(5 rules x vuln/ok
  pair)" stops matching the moment a rule is added -- the check never reports
  and the default branch becomes unmergeable. The count belongs in the `want`
  assertion, where being wrong is loud.

### Verified

Measured, not asserted:

| target | before | after |
|---|---|---|
| fixtures (`ruleid:`/`ok:` annotations) | 8 JS | 8 JS + 6 Python, 26/26 annotations correct |
| official `@modelcontextprotocol/sdk`, 168 files | 0 findings | 0 findings |
| this lab's `src/` | 5 findings | 5 findings |
| a real 215-file Python MCP server | 2 findings, both false | 0 findings |

`semgrep --test` could not be used to check the annotations — it crashes with
an internal `IndexError` on this platform — so they were verified by walking
the fixtures and findings directly. A crashed test runner is not a passing one.

### Fixed

- **Challenge setups did not isolate their scenario, which made S1
  unanswerable.** Every `LAB_S*` toggle defaults to `vuln` when unset, so
  `challenges/s1.md`'s Setup (`LAB_MODE=vuln node src/server.js`) left all six
  bugs live. Measured against that exact command, an ordinary user (`bob-token`,
  org Globex) reached Acme's data through **six** tools — `note_delete`
  (intended), plus `note_admin_get`, `note_batch_get`, `note_search`,
  `note_export` and `note_create_in_org` — while S1 asks the reader to "find the
  **one** tool". S1 is also the only challenge that does not name its tool up
  front (`Tool under test: One of the six core note tools`), so it is the one
  that actually depends on the isolation. A learner who reached for
  `note_admin_get` first got a working exploit and the wrong answer. Every
  challenge's Setup now pins the other five to `fixed`.
- `challenges/README.md` said "Each scenario is isolated: setting `LAB_S2=vuln`
  does not affect S1/S3/S4/S5/S6." True of the toggles, but it reads as though
  the others are off; they default to `vuln`. Reworded with the reason.
- `src/server.js` advertised a hardcoded MCP version of `3.0.0` while
  `package.json` was `3.1.0` — and the handshake value is the only one a client
  ever sees. The version is now read from `package.json`, so the two cannot
  drift apart again.
- Stale comments from the four-scenario era, none of which matched the code:
  `src/tools.js` ("4 independent BOLA scenarios" above an inventory of six),
  `poc/exploit.js` ("four independent BOLA scenarios" in a file that runs six),
  `src/auth.js` ("the bug is a tool that forgets to call it", singular),
  `.github/workflows/ci.yml` (described only the S1 gate), `SECURITY.md` (the
  count was corrected in 3.0.0 but the prose two lines below still said "the
  planted authorization bug"), and `solutions/s1.md` ("Five tools are correct").

## [3.1.0] - 2026-07-16

Unit tests for the pure business logic (no tool/protocol surface change).

### Added
- `test/auth.test.js` — 16 tests for `resolveSession()`, `requireOrgAccess()`,
  `requireAdminRole()`, covering the edge cases the PoC's happy-path
  scenarios don't reach directly (unknown/empty token, null/undefined
  object, null/undefined session, error-message content).
- `test/store.test.js` — 23 tests for every `createStore()` method
  (org/user/note lookups, create/update/delete, org-scoped search),
  including the case-insensitive search and the type-guard on
  `updateNote()`'s patch fields.
- `npm test` (`node --test`, Node's built-in runner — no new dependency)
  wired into CI as its own step, ahead of the two-way gate.

### Notes
- These test the pure `auth.js`/`store.js` functions directly, independent
  of the MCP transport. `poc/exploit.js`'s two-way gate remains the
  end-to-end proof that the tools in `src/tools.js` actually call these
  checks correctly; the two suites are complementary, not redundant.

## [3.0.0] - 2026-07-16

Two new independent BOLA scenarios closing the two hunt-checklist patterns
that had no runnable example (role/token-type bypass, foreign-parent
injection). Server bumped to v3.0.0; `LAB_S1`-`LAB_S4` behavior unchanged.

### Added
- **S5 — Role/token-type bypass** (`LAB_S5`): new tool `note_admin_get` is
  named and documented as admin-only but in vuln mode never checks the
  caller's role — any valid token reaches the cross-org lookup. Fix:
  `requireAdminRole(session)` runs first; a real admin token still succeeds
  (no over-block).
- **S6 — Foreign-parent injection** (`LAB_S6`): new tool
  `note_create_in_org` accepts an `org_id` parameter; in vuln mode the
  server trusts it as the write target with no membership check, letting a
  caller inject a note into an org they do not belong to. Unlike S1-S4
  (read/delete leaks), this is a write-side BOLA. Fix: `org_id` accepted in
  the schema but ignored; the note is always created inside
  `session.orgId`.
- Fourth identity **Dana** (`dana-token`, `role: "admin"`, org *Platform
  Ops*) added to `store.js`/`auth.js` — the only session S5's fixed build
  authorizes.
- `requireAdminRole()` helper in `auth.js` — the check S5's vuln build
  skips.
- Two-way gate expanded to 15 rows (3 for S5, 2 for S6).

### Changed
- `resolveSession()` now returns a `role` field (`"user"` for the three
  original tenants, `"admin"` for Dana).
- README hunt-checklist bullets for role-bypass and foreign-parent
  injection now link to their scenario (previously listed with no runnable
  example).
- `SECURITY.md` corrected: was still describing "one intentionally planted
  flaw" since the v1.0.0 wording, stale since the v2.0.0 (S2-S4) expansion.

## [2.0.0] - 2026-06-24

Three new independent BOLA scenarios, each gated by its own env var.
Server bumped to v2.0.0; `LAB_MODE` backward-compatible (still controls S1).

### Added
- **S2 — Scope-as-param** (`LAB_S2`): `note_search` accepts an optional `org_id`
  parameter that in vuln mode overrides the session's org scope. Any caller can
  supply any other org's id and receive that org's notes. Fix: `org_id` is
  accepted in the schema but silently ignored; `session.orgId` is always used.
- **S3 — List→get asymmetry** (`LAB_S3`): new tool `note_batch_get` resolves a
  list of note ids directly from storage without re-applying an org scope check.
  An attacker who guesses or learns foreign note ids can mix them into a batch
  request. Fix: resolved notes are filtered to `session.orgId` before returning.
- **S4 — Wildcard/sentinel bypass** (`LAB_S4`): new tool `note_export` accepts an
  `org_id` parameter; in vuln mode the sentinel values `"*"` / `"all"` dump all
  notes from all tenants regardless of who is calling. Fix: `org_id` ignored;
  always exports the caller's own org.
- Third tenant **Initech** (user Carol, `carol-token`, two notes) added to `store.js`
  and `auth.js` to make the wildcard and batch scenarios meaningful.
- `store.listAllNotes()` helper for the S4 exploit path.
- Two-way gate expanded to 10 rows (4 rows per scenario for S1, 2 rows each for
  S2/S3/S4). `poc/exploit.js` now uses per-scenario env overlays via
  `withServer(env, fn)`.

### Changed
- `registerTools(server, store, mode)` → `registerTools(server, store, modes)`
  where `modes = { s1, s2, s3, s4 }`. Each is independently `"vuln"` or
  `"fixed"`.
- `server.js` reads `LAB_S1`/`LAB_S2`/`LAB_S3`/`LAB_S4` (+ `LAB_MODE` as
  backward-compat alias for S1) and logs active modes to stderr on startup.
- README expanded with per-scenario challenge / hint / answer sections and an
  updated env-var reference table.

### Notes
- **Backward compatible**: existing `LAB_MODE=vuln/fixed` behavior (S1 only) is
  unchanged. New scenarios default to `vuln` when their env var is absent.

## [1.0.0] - 2026-06-10

Initial public release — a self-hostable, synthetic vulnerable MCP server that
teaches the object-level / cross-tenant authorization bug class (BOLA / IDOR,
CWE-639 / CWE-862): the "inconsistent-authorization single-outlier" pattern.

### Added
- Two-tenant MCP server (`src/`) with a single planted cross-tenant outlier:
  `note_delete` is missing the object-level ownership check that its scoped
  sibling tools enforce, so a caller from one tenant can delete another tenant's
  object — while the sibling read tool correctly denies the same cross-tenant
  access (proving a single outlier, not a globally broken server).
- `LAB_MODE` toggle (`vuln` / `fixed`) — the one-line fix that closes the outlier.
- Runnable two-way-gate PoC (`poc/exploit.js`): the `vuln` build reproduces the
  cross-tenant delete with the sibling read still denied; the `fixed` build blocks
  the cross-tenant delete without over-blocking the same-tenant one. Exit 0 only
  when all four checks match.
- README hunt checklist for finding this bug class in real-world MCP servers.
- `SECURITY.md`, MIT `LICENSE`.

### Notes
- This repository is **intentionally vulnerable** for education and detection
  research. Do not deploy it as a real service.
