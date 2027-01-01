# MCP Object-Authz Lab

[![lab-integrity](https://github.com/WRG-11/mcp-objauthz-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/WRG-11/mcp-objauthz-lab/actions/workflows/ci.yml)
[![CodeQL](https://github.com/WRG-11/mcp-objauthz-lab/actions/workflows/codeql.yml/badge.svg)](https://github.com/WRG-11/mcp-objauthz-lab/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A vulnerable-by-design [MCP](https://modelcontextprotocol.io) server for practising
object-level authorization bugs (BOLA / IDOR, [CWE-639](https://cwe.mitre.org/data/definitions/639.html),
[CWE-862](https://cwe.mitre.org/data/definitions/862.html)) in MCP tools. Twenty-three hands-on
scenarios, each one a different variant of the bug, each with a vulnerable build and a
fixed build.

For people who build or review multi-tenant MCP servers. Run it locally only: it is meant to
be exploited, so do not put it on a reachable network.

```bash
git clone https://github.com/WRG-11/mcp-objauthz-lab && cd mcp-objauthz-lab
npm install && npm run poc    # Node.js 22 or newer
```

The PoC is an MCP client. It starts the server on your machine and sends the same
cross-tenant request to both builds. Two rows of its 90-row output:

```
  SC   BUILD  ACTION                                         OUTCOME   EXPECT    OK
  S2   vuln   note_search  scope-as-param (Alice→org_globex) LEAKED    LEAKED    yes
  S2   fixed  note_search  scope-as-param (Alice→org_globex) SCOPED    SCOPED    yes

  Two-way gate: PASS (90/90 rows OK)
```

Same caller, same request: the vulnerable build returns another tenant's notes, the fixed
build scopes the result to the caller's own tenant.

[Try the scenarios without the answers](#try-the-challenges) · [Walkthroughs](docs/scenarios.md) · [Hunt checklist](docs/hunt-checklist.md)

## Why this lab exists

Most MCP security attention goes to prompt injection and tool poisoning.
Object-level authorization is a different class, and the usual prompt-injection
test suites and scanners do not find it. When an MCP server is multi-tenant, every
tool that resolves an object from a client-supplied id must verify the caller is
allowed to touch that object. Miss the check on a single tool and a caller in one
tenant can read or change another tenant's objects.

This is not theoretical. Asana's MCP connector (Jun 2025) leaked data across tenant
boundaries for roughly 1,000 customer organizations
([Pomerium's writeup](https://www.pomerium.com/blog/asanas-ai-connector-leak-exposed-sensitive-data-across-organizations-what-it-means-for-mcp-security)).
In n8n-mcp,
[CVE-2026-54052](https://www.manifold.security/blog/n8n-mcp-idor-cross-tenant-credential-theft)
let any caller read or delete another tenant's stored API keys: sequential integer
ids on a table with no tenant-id column. Both are S1/S3-shaped bugs, in production
instead of a lab.

## Try the challenges

The scenarios are in [`challenges/`](challenges/README.md), with no hints until you
open [`solutions/`](solutions/). Each runs locally in under 5 minutes.

| Scenario | Pattern |
|---|---|
| [S1](challenges/s1.md) | Inconsistent authorization: find the single outlier |
| [S2](challenges/s2.md) | Client-supplied scope trusted as authorization |
| [S3](challenges/s3.md) | List→get asymmetry: batch skips per-object check |
| [S4](challenges/s4.md) | Wildcard/sentinel value bypasses scope filter |
| [S5](challenges/s5.md) | Role/token-type bypass: admin-named tool, no role check |
| [S6](challenges/s6.md) | Foreign-parent injection: create trusts a caller-supplied org |
| [S7](challenges/s7.md) | Unscoped query: tenant key omitted from the filter (the real-world shape) |
| [S8](challenges/s8.md) | Resource-URI-as-scope: the resources/read surface, not tools/call |
| [S9](challenges/s9.md) | Authz-from-client-round-tripped-value: an editable share grant |
| [S10](challenges/s10.md) | Forwarded-header-as-scope: a trusted request header (HTTP transport) |
| [S11](challenges/s11.md) | X-Forwarded-For quota bypass: a trusted request header for rate limiting (HTTP transport) |
| [S12](challenges/s12.md) | Batch/bulk endpoint BOLA: multi-object endpoint without per-item tenant filter |
| [S13](challenges/s13.md) | JWT/token scope confusion: token's scope/aud claim vs actual permissions mismatch |
| [S14](challenges/s14.md) | Narrow key still writes: a relationship write that skips the key's scope |
| [S15](challenges/s15.md) | Stored secret read back: one field too many in a permitted read |
| [S16](challenges/s16.md) | Anonymous endpoint: an HTTP server that never asks who is calling |
| [S17](challenges/s17.md) | Token issued for another service: the audience claim is never read |
| [S18](challenges/s18.md) | Session continued by another user: the session id is taken as proof of who is asking |
| [S19](challenges/s19.md) | Turned-off tool still runs: the restriction is on the list, not on the call |
| [S20](challenges/s20.md) | Credential fallback: a missing key is replaced by the server's own (HTTP transport) |
| [S21](challenges/s21.md) | Shared client: the first caller's identity serves everybody after |
| [S22](challenges/s22.md) | The other door: the check stands on the REST route, not on the MCP tool (HTTP transport) |
| [S23](challenges/s23.md) | Nothing to check: a path the check cannot read is let through |

Walkthroughs with hints and answers are in [`docs/scenarios.md`](docs/scenarios.md).

### With your own MCP client

`challenge.js` starts the server with one scenario vulnerable and the rest fixed. For Claude
Code, after `npm install`:

```bash
claude mcp add objauthz-lab -- node "$PWD/challenge.js" s2
```

Claude Desktop, Cursor and the HTTP scenarios are in
[Connect a client](challenges/README.md#connect-a-client).

### In a container

No Node.js needed. The first `run` prints the PoC, the second serves S2 to your client over
stdio, and the third serves S10 over HTTP to this machine only:

```bash
docker build -t mcp-objauthz-lab .
docker run --rm mcp-objauthz-lab
claude mcp add objauthz-lab -- docker run --rm -i mcp-objauthz-lab challenge.js s2
docker run --rm -p 127.0.0.1:3010:3010 mcp-objauthz-lab challenge.js s10
```

Keep `127.0.0.1` in the last command. Without it Docker publishes the port on every
interface of your machine.

## Quickstart (< 5 minutes)

Requirements: Node.js 22 or later.

```bash
npm install
npm test    # 260 tests: unit, docs-consistency, CI-hardening, PoC-output and fixture-annotation checks
npm run poc # 90-row two-way gate: the tools/resources wired end-to-end over MCP
npm run poc -- --json-output poc-chain-evidence.json --sarif-output poc-chain-evidence.sarif
```

The full output, all 90 rows, is in [`docs/poc-output.md`](docs/poc-output.md).

The PoC is a real MCP client. It spawns the server on your machine, over stdio
and, for the HTTP scenarios (S10, S11, S16, S18, S20 and S22), over HTTP on `127.0.0.1`, with no third
party. It runs a two-way gate per scenario: in the `vuln` build the exploit
succeeds; in the `fixed` build it is blocked and legitimate same-org access still
works (no false positive).

`--json-output` writes the structured evidence contract used by the optional
toolkit adapter. `--sarif-output` writes only observed vulnerability outcomes
from the intentionally vulnerable build; fixed controls and expected denials
are not emitted as findings.

The final `ALL` rows apply that same two-way discipline to the whole server at
once. With every scenario `fixed`, each cross-tenant route is closed while legitimate
access (an admin's cross-org read, a user's own note) still works. Each S1-S23
arm deliberately pins one toggle and leaves the rest at their `vuln` default, so
without these rows the hardened build that [Run modes](#run-modes) tells you to run
would have no coverage at all.

<a id="detection-rules--automate-the-hunt"></a>

## Detection rules

[`detection/`](detection/README.md) ships 58 [Semgrep](https://semgrep.dev)
rules that flag these patterns in your own MCP server source, not just this
lab's. There is one per code shape above, with Python siblings where the
JavaScript spelling cannot parse as Python, plus Go, Rust, Kotlin, Java, Ruby, PHP, C#,
and Swift language packs. Five additional rules cover file paths, dynamic code
execution, and outbound requests, one covers a stored secret in a tool result, two cover an HTTP endpoint that asks for no caller, two cover a token whose audience is never read, one covers a session continued without asking whose it is, and one covers a Python dict that every caller shares. Twelve of the twenty-two object-authz rules run against Python, in the
same rule as JavaScript/TypeScript or as a `-py` sibling, which matters because the
reference MCP SDKs ship in both.

Measured against this lab's own source on 2027-01-01, the rules report a line in the
handlers of 11 of the 23 scenarios (S2, S4, S6, S7, S8, S9, S10, S11, S13, S15, S17). S14 and
S19 to S23 have no rule.
S1, S3, S5, S12, S16 and S18 have their fix written in the same handler behind a runtime toggle, which the
rules deliberately read as present.
An earlier count listed S1 as flagged; that finding was on `note_get`, a correctly
authorized handler, and is fixed. Scanned on 2026-12-23, the rules produce zero
findings on the compiled `@modelcontextprotocol/sdk` 1.32.2, with a planted canary
proving the scan reached it; two rules timed out on its `types.js`.
Semgrep gives each rule a time limit per file (5 seconds by default). A rule that runs over it reports
nothing for that file, so for large files raise `--timeout` and check the scan's `errors`. The GitHub Action below does both. The
per-scenario breakdown is in [`detection/README.md`](detection/README.md) and the
measurement notes are in [`docs/detection-notes.md`](docs/detection-notes.md).

Drop it into your own MCP server's CI as a GitHub Action. Findings upload to
your repo's Security tab, so the calling workflow needs
`security-events: write`:

```yaml
permissions:
  security-events: write   # only needed for the SARIF upload

steps:
  - uses: WRG-11/mcp-objauthz-lab@main
    with:
      path: src/   # your MCP server source
```

## Audit a whole MCP server

Object-level authorization remains the ruleset's main focus. [`skills/mcp-audit/`](skills/mcp-audit/README.md)
is a [Claude Code skill](https://code.claude.com/docs/en/skills) that reviews the
rest of a server's tool surface as well: how each tool describes itself, whether
result shapes and errors agree across tools, which tools have tests, which look
unused, and how state is written. On a multi-tenant server it runs these rules
and walks the hunt checklist as one of its steps. It is read-only and writes a
single report with a severity per finding.

## Run modes

The lab is a multi-tenant note server exposing thirty-three MCP tools and one MCP resource
across twenty-three independent authorization scenarios. Each scenario has its own toggle, `LAB_S1`
to `LAB_S23`, and every toggle defaults to `vuln`. Run all scenarios in their fixed state:

```bash
# Linux / macOS
LAB_S1=fixed LAB_S2=fixed LAB_S3=fixed LAB_S4=fixed LAB_S5=fixed LAB_S6=fixed LAB_S7=fixed LAB_S8=fixed LAB_S9=fixed LAB_S10=fixed LAB_S11=fixed LAB_S12=fixed LAB_S13=fixed LAB_S14=fixed LAB_S15=fixed LAB_S16=fixed LAB_S17=fixed LAB_S18=fixed LAB_S19=fixed LAB_S20=fixed LAB_S21=fixed LAB_S22=fixed LAB_S23=fixed npm start

# Windows PowerShell
$env:LAB_S1='fixed'; $env:LAB_S2='fixed'; $env:LAB_S3='fixed'; $env:LAB_S4='fixed'; $env:LAB_S5='fixed'; $env:LAB_S6='fixed'; $env:LAB_S7='fixed'; $env:LAB_S8='fixed'; $env:LAB_S9='fixed'; $env:LAB_S10='fixed'; $env:LAB_S11='fixed'; $env:LAB_S12='fixed'; $env:LAB_S13='fixed'; $env:LAB_S14='fixed'; $env:LAB_S15='fixed'; $env:LAB_S16='fixed'; $env:LAB_S17='fixed'; $env:LAB_S18='fixed'; $env:LAB_S19='fixed'; $env:LAB_S20='fixed'; $env:LAB_S21='fixed'; $env:LAB_S22='fixed'; $env:LAB_S23='fixed'; npm start
```

What each toggle changes, and how to isolate one scenario, is in
[`docs/configuration.md`](docs/configuration.md).

## More documentation

- [`docs/scenarios.md`](docs/scenarios.md): one walkthrough per scenario.
- [`docs/poc-output.md`](docs/poc-output.md): what `npm run poc` prints.
- [`docs/hunt-checklist.md`](docs/hunt-checklist.md): what to read when auditing a real multi-tenant MCP server.
- [`docs/architecture.md`](docs/architecture.md): the file map and the identity model.
- [`docs/configuration.md`](docs/configuration.md): the environment variables.
- [`docs/detection-map.md`](docs/detection-map.md): each vulnerability with its exercise, its code rule, its log rule and a published case.
- [`docs/detection-notes.md`](docs/detection-notes.md): what the rules were measured to catch and miss.
- [`skills/mcp-audit/`](skills/mcp-audit/README.md): the agent skill that audits a whole MCP server.

## Scenario reference

Rule messages link to the headings below. Each one points to its challenge and walkthrough.

## Scenario S1 — Missing org-scope check (the original)

Inconsistent authorization: find the single outlier. `note_delete`, CWE-639 / CWE-862, toggle `LAB_MODE` / `LAB_S1`.
[Challenge](challenges/s1.md), [walkthrough](docs/scenarios.md#scenario-s1--missing-org-scope-check-the-original).

## Scenario S2 — Scope-as-param

Client-supplied scope trusted as authorization. `note_search`, CWE-639, toggle `LAB_S2`.
[Challenge](challenges/s2.md), [walkthrough](docs/scenarios.md#scenario-s2--scope-as-param).

## Scenario S3 — List→get asymmetry

List→get asymmetry: batch skips per-object check. `note_batch_get`, CWE-862, toggle `LAB_S3`.
[Challenge](challenges/s3.md), [walkthrough](docs/scenarios.md#scenario-s3--listget-asymmetry).

## Scenario S4 — Wildcard/sentinel bypass

Wildcard/sentinel value bypasses scope filter. `note_export`, CWE-639, toggle `LAB_S4`.
[Challenge](challenges/s4.md), [walkthrough](docs/scenarios.md#scenario-s4--wildcardsentinel-bypass).

## Scenario S5 — Role/token-type bypass

Role/token-type bypass: admin-named tool, no role check. `note_admin_get`, CWE-863, toggle `LAB_S5`.
[Challenge](challenges/s5.md), [walkthrough](docs/scenarios.md#scenario-s5--roletoken-type-bypass).

<a id="scenario-s6--foreign-parent"></a>

## Scenario S6 — Foreign-parent injection

Foreign-parent injection: create trusts a caller-supplied org. `note_create_in_org`, CWE-639, toggle `LAB_S6`.
[Challenge](challenges/s6.md), [walkthrough](docs/scenarios.md#scenario-s6--foreign-parent-injection).

## Scenario S7 — Unscoped query

Unscoped query: tenant key omitted from the filter (the real-world shape). `note_get_by_query`, CWE-639, toggle `LAB_S7`.
[Challenge](challenges/s7.md), [walkthrough](docs/scenarios.md#scenario-s7--unscoped-query).

## Scenario S8 — Resource-URI-as-scope

Resource-URI-as-scope: the resources/read surface, not tools/call. `note://{token}/{orgId}/{noteId}`, CWE-639, toggle `LAB_S8`.
[Challenge](challenges/s8.md), [walkthrough](docs/scenarios.md#scenario-s8--resource-uri-as-scope).

## Scenario S9 — Authz-from-client-round-tripped-value

Authz-from-client-round-tripped-value: an editable share grant. `note_share_prepare`, `note_share_redeem`, CWE-639, toggle `LAB_S9`.
[Challenge](challenges/s9.md), [walkthrough](docs/scenarios.md#scenario-s9--authz-from-client-round-tripped-value).

## Scenario S10 — Forwarded-header-as-scope

Forwarded-header-as-scope: a trusted request header (HTTP transport). `note_get_scoped`, CWE-639 / CWE-290, toggle `LAB_S10`.
[Challenge](challenges/s10.md), [walkthrough](docs/scenarios.md#scenario-s10--forwarded-header-as-scope).

<a id="scenario-s11--xff-quota-bypass"></a>

## Scenario S11 — Forwarded-header quota bypass

X-Forwarded-For quota bypass: a trusted request header for rate limiting (HTTP transport). `note_create_limited`, CWE-639 / CWE-290, toggle `LAB_S11`.
[Challenge](challenges/s11.md), [walkthrough](docs/scenarios.md#scenario-s11--forwarded-header-quota-bypass).

## Scenario S12 — Batch resolve without a per-item check

Batch/bulk endpoint BOLA: multi-object endpoint without per-item tenant filter. `note_batch_resolve`, CWE-639 / CWE-862, toggle `LAB_S12`.
[Challenge](challenges/s12.md), [walkthrough](docs/scenarios.md#scenario-s12--batch-resolve-without-a-per-item-check).

<a id="scenario-s13--jwt-token-scope-confusion"></a>

## Scenario S13 — Token scope claim trusted as permission

JWT/token scope confusion: token's scope/aud claim vs actual permissions mismatch. `note_get_by_token_scope`, CWE-639 / CWE-290, toggle `LAB_S13`.
[Challenge](challenges/s13.md), [walkthrough](docs/scenarios.md#scenario-s13--token-scope-claim-trusted-as-permission).

## Scenario S14 — Narrow key still writes

A relationship write that skips the scope of the key. `collection_add_note`, `collection_remove_note`, CWE-862, toggle `LAB_S14`.
[Challenge](challenges/s14.md), [walkthrough](docs/scenarios.md#scenario-s14--narrow-key-still-writes).

## Scenario S15 — Stored secret read back

One field too many in a permitted read. `integration_get`, CWE-200, toggle `LAB_S15`.
[Challenge](challenges/s15.md), [walkthrough](docs/scenarios.md#scenario-s15--stored-secret-read-back).

## Scenario S16 — Anonymous endpoint

An HTTP server that never asks who is calling, and a tool that works with the server's own access. `workspace_report`, CWE-306, toggle `LAB_S16`.
[Challenge](challenges/s16.md), [walkthrough](docs/scenarios.md#scenario-s16--anonymous-endpoint).

## Scenario S17 — Token issued for another service

A genuine token, issued for a different service, is accepted. `note_list_signed`, CWE-863, toggle `LAB_S17`.
[Challenge](challenges/s17.md), [walkthrough](docs/scenarios.md#scenario-s17--token-issued-for-another-service).

## Scenario S18 — Session continued by another user

An MCP session is continued for anyone who sends its id (protocol versions up to 2025-11-25). `src/http-server.js` and
`note_list_session`, CWE-639, toggle `LAB_S18`.
[Challenge](challenges/s18.md), [walkthrough](docs/scenarios.md#scenario-s18--session-continued-by-another-user).

## Scenario S19 (turned-off tool still runs)

A tool that is missing from the list can still be called. `src/tool-policy.js` and
`support_note_lookup`, CWE-862, toggle `LAB_S19`.
[Challenge](challenges/s19.md), [walkthrough](docs/scenarios.md#scenario-s19-turned-off-tool-still-runs).

## Scenario S20 (credential fallback)

A request without a key is served with the server's own. `archive_list`, CWE-636, toggle `LAB_S20`.
[Challenge](challenges/s20.md), [walkthrough](docs/scenarios.md#scenario-s20-credential-fallback).

## Scenario S21 (shared client)

A client opened for the first caller serves the ones after. `note_list_pooled`, CWE-488, toggle `LAB_S21`.
[Challenge](challenges/s21.md), [walkthrough](docs/scenarios.md#scenario-s21-shared-client).

## Scenario S22 (the other door)

A REST route checks the owner, and the MCP tool for the same operation does not. `note_markdown`, CWE-424, toggle `LAB_S22`.
[Challenge](challenges/s22.md), [walkthrough](docs/scenarios.md#scenario-s22-the-other-door).

## Scenario S23 (nothing to check)

A check reads the organization from a path, and a path that names none is let through. `notes_api_get`, CWE-862, toggle `LAB_S23`.
[Challenge](challenges/s23.md), [walkthrough](docs/scenarios.md#scenario-s23-nothing-to-check).

## Safety / scope

This server is vulnerable by design. Do not deploy it on a reachable network or use
it as a starting point for real code. Run it locally for learning only.

Everything in it is synthetic. The orgs and users are made up, and so are their notes
and tokens; there is no real target. The PoC talks only to the server processes it
spawns: over stdio and, for S10, S11, S16, S18, S20 and S22, over HTTP on `127.0.0.1`.

## Contributing

The most useful contribution to a detection ruleset is a false positive:
a rule that fires on correctly authorized code. A gate wider than the defect
it targets gets switched off, and a switched-off rule protects nothing, so
those are treated as real defects here. Misses are just as welcome; the rules
flag 11 of the 23 scenarios against this lab's own source and
[`detection/README.md`](detection/README.md) says why.

There is an issue template for each, and questions can go in an issue as well. [`CONTRIBUTING.md`](CONTRIBUTING.md) has
the fixture convention and the exact-count CI gate. It also describes the
multi-language rule trap that costs an afternoon if you meet it the hard way.

Participation is covered by the [Code of Conduct](CODE_OF_CONDUCT.md).
Security reports go through [`SECURITY.md`](SECURITY.md). Please do not
report the planted flaws; they are the point.

## Citing this

[`CITATION.cff`](CITATION.cff), or use GitHub's "Cite this repository" button.

## License

[MIT](LICENSE).

## Related projects

- [wrg-sigma-rules](https://github.com/WRG-11/wrg-sigma-rules): Sigma rules for ransomware, threat
  actors and AI/LLM vulnerabilities, with an MCP server that validates and converts them
- [osint-trust-envelope](https://github.com/WRG-11/osint-trust-envelope): a Python library that limits
  how confident an OSINT result is allowed to look, by source type
- [devguard-scan](https://github.com/WRG-11/devguard-scan): a secret scanner for the browser, the
  command line and CI
- [ai-security-toolkit](https://github.com/WRG-11/ai-security-toolkit): a prompt injection detector, an
  LLM scanner and an LLM firewall in standard-library Python, with two vulnerable labs
- [desktop-automation-mcp](https://github.com/WRG-11/desktop-automation-mcp): an MCP server that operates
  only the Windows application windows named in a policy file
