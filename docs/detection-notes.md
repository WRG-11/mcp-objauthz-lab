# How the rules were measured

For someone who wants to know how far to trust a rule, or who wants to change one. The rules and
how to run them are in [`detection/README.md`](../detection/README.md).

**In short:** on this lab's own source the rules report 11 of the 23 scenarios. On 54 public
repositories all 46 findings of the S1, S3 and S4 rules were wrong. After the S3 and S4 rules were narrowed, 4 wrong ones are
left. Nobody has measured how many real bugs the rules miss, so no number here is a detection rate.

| Measured on | What it shows | Section |
|---|---|---|
| The rule fixtures | Every marked line behaves as marked, checked in CI | [Fixtures](#fixtures) |
| This lab's source | Which scenarios are reported, and why the others are not | [The lab's own source](#the-labs-own-source) |
| 54 public repositories | False alarms of the S1, S3, S4 and S6 rules, and how rarely the S15 to S18 rules fire | [False alarms](#false-alarms-of-the-s1-s3-and-s4-rules-on-public-code), [S6](#test-files-and-the-s6-write-rules), [S16](#what-the-s16-rules-see) |
| Ten public repositories | What the S7 rule adds when it reads more ORM code | [S7](#what-the-s7-pattern-rule-reads-in-orm-code) |
| The MCP SDK, 1.32.2 | No finding in 348 files, on 2026-12-23. A planted bug showed that the scan reached them. Two rules ran out of time on `types.js`, so they do not cover it | |

## Fixtures

Each rule has code that it must report and code that it must leave alone, in
[`semgrep/fixtures/`](../detection/semgrep/fixtures/). [`check-annotations.js`](../detection/check-annotations.js)
checks every marked line in CI. The
[list of accepted failures](../detection/fixture-annotation-baseline.json) is empty.

This check exists because counting was not enough. On 2026-10-28, 13 of 45 rules fired nowhere in their own
fixtures, while the CI check of the total stayed green. Those rules have been fixed.

## The lab's own source

A scenario counts as reported when a rule marks a line inside the handler that its switch controls.
S2, S4, S6 to S11, S13, S15 and S17 are reported.

S14 and S19 to S23 have no rule. S1, S3, S5, S12, S16 and S18 have one, and it stays silent because the lab
keeps the fix in the same handler: `if (modes.s1 === "fixed") requireOrgAccess(...)`. The rules ask whether a
check appears between the read and the use, and here it does.

**The rules do not see through switches, on purpose.** Treating a conditional check as absent would also
report code like this, which is correct:

```javascript
if (config.strictAuthz) requireAccess(session, obj);   // legitimate
await store.deleteObject(obj.id);
```

[`toggle-blindness.js`](../detection/semgrep/fixtures/toggle-blindness.js) holds three forms for S1 and for S5: no
check, which is reported, a check behind a switch, which is not, and a plain check, which is not.

S9 has no rule of its own. The S1 rule reports it, because the handler reads a note into a variable and
returns it with no check in between.

## S14 has no rule, S15 has a narrow one

**S14.** A rule was drafted on 2026-12-24: report a tool that writes to the store
without a scope check when a sibling registered next to it has one. On fixtures it
found the bare form. It missed a sibling whose check sits in a wrapper
(`scopedTool(...)`), a sibling in another file, and this lab's own toggle. In the
tool-registering files of 54 public repositories (400 files scanned, 16 rule
timeouts) it reported 5 tools in one file. All 5 reports were wrong: each handler
passed its permissions to a wrapper that checks them. The draft is therefore not part of
the rule-set. Compare the siblings by
hand; the [hunt checklist](hunt-checklist.md) has the step.

**S15.** `mcp-tool-returns-stored-secret` reported nothing in the same files (400
scanned, 1 timeout). Only two lines there give a secret field a value read from an
object, and both are client options, so silence is right. With no finding to judge,
the rule's precision on real code is unknown. Its two known limits are marked in
[`tool-returns-stored-secret.js`](../detection/semgrep/fixtures/tool-returns-stored-secret.js).

## What the S16 rules see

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

## What the S17 rules see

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

## What the S18 rule sees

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

## Records in a dict of the module (`mcp-in-memory-store-without-caller-check-py`)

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

## Two names for one scope, and a check under another name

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

## Checks that are there and do not work

A handler can contain a check that protects nothing. What the S1 rule
(`mcp-missing-object-authz-check`) does with four such shapes, measured on
2026-12-24 with Python probes, and why the rest stays a known limit:

| Shape | Reported? | Why |
|---|---|---|
| The result is thrown away: `check_access(session, doc)` alone on a line | No, when the name is one the rule accepts as a guard. Yes for a name that asks a question, such as `can_access(...)` or `is_member(...)` | The same line is correct if the function raises. That is decided in the function body, which the free engine does not see when it sits in another file. |
| The denial only logs: `if doc.org_id != session.org_id: logger.warning(...)` | Yes | The branch has to leave the path or call a helper named for refusing or for the admin role. |
| The check runs on one path only: `if not fast: require_org_access(...)` | No | It looks the same as a legitimate setting (`if (config.strictAuthz) ...`); see [the lab's own source](#the-labs-own-source). |
| The other side of the comparison comes from the caller: `doc.org_id != args.org_id` | Yes, for `args`, `arguments`, `params`, `query`, `body`, `input` and `payload`, also under `req.` or `request.` | A renamed argument object, or a caller value handed to a guard (`require_org_access(org_id, doc)`), is not reported: the text does not show where the value came from. |

A clean scan therefore does not show that the checks work. Read the guard, and
call the tool as a second tenant.

The S1 rule also raises a known false alarm: a correct check under a name of your own
that runs before the read and takes `args.id`, such as `assertNoteAccess(session, args.id)`
or `authorize(session, args.id)`, is not counted, while the same call with `args.noteId`
or a local `id` is.

## Test files and the S6 write rules

On 54 public repositories `mcp-write-parent-from-client-argument` and its Python sibling had 415
findings, and 340 were in test files.
Semgrep skips `tests/` and `test/` by default when it walks a directory, which covers 104
of them. The other 236 were left to read. The GitHub Action leaves out test files for every rule
and had already dropped 332 of the 340.

54 of the 415 were read by hand: 42 from ordinary source files and 12 from test files. 8 were
real, all in source files. None of the 42 is lost.

Server code that lives in one of these directories is not read by these two rules. The
path counts from the directory that is scanned, so a project inside a `test/` directory is read.

## False alarms of the S1, S3 and S4 rules on public code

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
[`batch-ids-source.ts`](../detection/semgrep/fixtures/batch-ids-source.ts) and
[`wildcard-ternary-wide-read.js`](../detection/semgrep/fixtures/wildcard-ternary-wide-read.js):

- S3 does not follow ids out of a validated body kept in a local
  (`const body = c.req.valid("json")`) or ids split from one string.
- S4 reports a ternary that drops the tenant key (`orgId === "all" ? {} : { orgId }`)
  only with an empty object on the wide side. `undefined` or an empty list there is
  missed, and so is the Python spelling. This form added no finding on the 33 files.
  It is a false alarm when the caller's own org is bound outside the ternary.

## A published case that the S2 rule missed

[CVE-2026-9135](https://nvd.nist.gov/vuln/detail/CVE-2026-9135) in IBM Langflow OSS (CVSS 9.9) has the shape of
scenario S2. NVD describes the MCP tool `update_flow_component_field`, which takes a `user_id` from the
caller and lets an attacker write into another user's flows.

The S2 rule did not report that spelling. It works with a list of parameter names, and `user_id` was not in
it. `user_id` and `owner_id` are in the list now, each with a faulty and a correct fixture. Langflow itself was not
scanned.

If you adapt the rules, compare that list with the parameter names of your own server first. A name that
is missing gives no warning, only a clean scan.

## An earlier draft of the dict rule

The [dict rule](#records-in-a-dict-of-the-module-mcp-in-memory-store-without-caller-check-py) asks for a sign of
more than one user because a first draft without that condition was wrong too often. The draft was run on
2026-12-24 over the Python tool files of 54 public repositories (182 files in 14 of them). It reported 3 lines, and
all 3 were wrong: one demo inventory with no tenants, and two reads of a local dictionary that the handler had just
fetched. The sample held no true case, so it says nothing about how many real bugs either version finds.

## Tried and not shipped: a missing credential filled in by the server's own

A pair of rules for S20 was drafted on 2026-12-26, one for JavaScript and TypeScript and one
for Python. They report a credential read from a request header when the same expression
falls back to a credential of the process, unless a missing one is refused first. They
found the 7 faulty lines written to test it and none of the 7 correct functions next to them.

On 10,118 files of 54 public repositories that contain an MCP server they reported nothing.
16 of the files did not parse in full. A text search over the same files gives the
reason: 117 name a credential header and 58 fall back to a credential of the process, but
only 6 do both, and none of the 6 falls back from a header it received. The rules see one
function at a time. Two of the three advisories that S20 links name the files, and in both
the header is read in one file and the fallback sits in another.

So the draft is quiet, and nothing shows that it would find a real bug. A clean result from
it would say more than it knows, so it is not part of the rule-set. The solution of S20
says what to search for by hand.

## What the S7 pattern rule reads in ORM code

`mcp-unscoped-query-object-fetch` reports a lookup by id whose filter carries no
tenant key:

- `findOneBy`, `findOne({ where })`, `delete`, `softDelete` and Prisma
  `findFirst({ where })` by id, every time. `findFirst` by slug too.
- Prisma `update({ where: { id } })` and Drizzle `findFirst({ where: eq(t.id, id) })`
  only when the id is a destructured argument of an enclosing function, or a
  `params` / `body` / `query` / `args` / `input` field.

It stays silent on an `update` or Drizzle read whose id first passes through a
local variable (`const { id } = await params`) or arrives as a plain parameter
(`getNote(id)`), and on Prisma `findUnique`.

Measured on 2026-12-23 over ten public repositories that depend on an MCP SDK:
647 findings before the Prisma `findFirst`, `update` and Drizzle shapes were
added, 757 after. Most of the added ones are the plain `findFirst` by id. With
every Drizzle `eq` read, the total was 1,085; with every Prisma `update` read as
well, two of the repositories alone went from 43 to 281. The extra findings
sampled were writes after an ownership check and loads of the caller's own
organization or user.
