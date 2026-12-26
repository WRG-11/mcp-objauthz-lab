# Detection measurement notes

What the rules were measured to catch and miss, and the two false-positive
hardenings. The rule list and how to run it are in
[`detection/README.md`](../detection/README.md).

Honestly documented, and re-measured in this release: the earlier claim that
the rules "catch 5 of 7 scenarios" against this lab's own source implied the
S1/S5 rules miss real-world bugs. They do not. On production-shaped files —
no toggle, guard simply absent — both fire exactly as designed; the only code
they go quiet on is a handler where the guard is *written but gated behind a
runtime toggle*, i.e. this lab's own scaffolding (see the linked README for
the measured decision and the fixtures pinning it). Measured again on
2026-10-28, a rule reports a line inside the handlers of **9 of the 13
scenarios the lab had then (S2, S4, S6, S7, S8, S9, S10, S11, S13)**. The remaining four stay
quiet: S1, S3, S5 and S12 have their fix in the same handler behind a runtime
toggle (this lab's own scaffolding). See
[`detection/README.md`](../detection/README.md) for the per-scenario breakdown,
the two earlier miscounts it corrects, and the fixtures pinning it. S9 has no
dedicated rule: the existing `mcp-missing-object-authz-check` (S1's rule)
already catches its vulnerable shape, since the fix path is a plain
`$OBJ = store.get...(); ...; return ok($OBJ)` span with no guard call in
between — see [`detection/README.md`](../detection/README.md) for the measured
caveat (it only catches the assignment-carrying spelling, not an inline
`return ok(store.getNote(...))` with no local variable). Against the
official `@modelcontextprotocol/sdk` the ruleset produces **zero findings**,
measured with a planted canary proving the scan actually reached the tree
(semgrep silently skips `node_modules` and `dist/`, so an unverified `0` is not
a result). Last measured 2026-12-23 on the compiled output of 1.32.2, 348 files;
`mcp-missing-object-authz-check` and `mcp-write-parent-from-client-argument`
timed out on `types.js`, so that file is not covered by those two.

Two rules were hardened in this release against false positives found in a
9-repo audit:
- `mcp-authz-scope-from-request-header` (+ `-py`): now requires the header
  value to reach an **authorization decision** (store call selecting tenant
  scope), not merely be read. Two-way canary: FIRE on scope decision, SILENT
  on logging-only read.
- `mcp-wildcard-sentinel-scope-bypass`: now requires the wildcard to be in an
  **authorization bypass context** (gates scope widening), not a textual
  comparison. Two-way canary: FIRE on authz bypass, SILENT on markup/UI filter.

Real-capture fixtures from the audit validate both hardenings: `xff-for-logging.js/.py`
(SILENT), `wildcard-in-markup.js` (SILENT), and `xff-for-ratelimit.js/.py` (FIRE for
the new S11 rule and its -py sibling).

## Tried and not shipped: a dictionary read by a caller's id

The rules read method calls (`store.get_note(id)`), so a server that keeps its
state in a module-level dictionary and returns `SESSIONS[session_id]` is not
reported. A Python rule for that shape was drafted on 2026-12-24: inside a tool
or route handler, `X[id]`, `X.get(id)` or `X.pop(id)` where `id` is a parameter,
with no comparison against an owner or tenant and no check call on the id.

It was run over the Python files with such a handler in 54 public repositories
that contain an MCP server (182 files in 14 of them). It reported 3 lines and
all 3 were wrong: one demo inventory with no tenants, and two reads of a local
dictionary the handler had just fetched. A rule that is wrong more often than
right gets switched off, so it is not part of the rule-set. The sample is small,
and it held no true case, so this says nothing about how many real bugs the
rule would find. Look for the shape by hand.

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
