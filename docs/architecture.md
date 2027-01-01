# How it is built

| File | Role |
|---|---|
| [`src/store.js`](../src/store.js) | In-memory multi-tenant seed data: 3 tenant orgs (*Acme/Alice*, *Globex/Bob*, *Initech/Carol*, 2 notes each) + 1 admin org (*Platform Ops/Dana*, no notes). *Acme* and *Globex* also have one note collection and one provider integration each. |
| [`src/auth.js`](../src/auth.js) | `resolveSession(token)` → server-trusted `{ user, org, role, scopes }`; `requireOrgAccess(session, object)` — the object-level check; `requireAdminRole(session)` — the role check; `requireScope(session, scope)` — what the presented key may do; `sessionFromHeaders(headers)` — the caller behind an HTTP request (S16). |
| [`src/identity.js`](../src/identity.js) | The lab's identity provider (S17): signs a token for one of two services with keys made at start-up, and verifies it. |
| [`src/tools.js`](../src/tools.js) | Thirty-three tools plus one resource (`note://{token}/{orgId}/{noteId}`). One planted bug per scenario, S1-S23 (S14's is in two sibling tools, S16's also in `src/http-server.js`, S18's only there, S17's check in `src/identity.js`, S19's bug in `src/tool-policy.js`, S22's in `src/note-markdown.js`, S23's in `src/notes-api.js`). |
| [`src/tool-policy.js`](../src/tool-policy.js) | Which tools the deployment offers (S19): filters `tools/list`, and in the fixed build `tools/call` too. |
| [`src/archive.js`](../src/archive.js) | A second service with keys of its own (S20). |
| [`src/note-markdown.js`](../src/note-markdown.js) | One operation behind a REST route and an MCP tool (S22). |
| [`src/notes-api.js`](../src/notes-api.js) | An API that answers for every organization, and the check on the path in front of it (S23). |
| [`src/server.js`](../src/server.js) | Stdio MCP server. Reads the toggles through `src/modes.js`, passes them to `registerTools`. |
| [`src/modes.js`](../src/modes.js) | Reads `LAB_MODE`/`LAB_S1..S23` for both servers. |
| [`src/call-log.js`](../src/call-log.js) | One JSON line per `tools/call` and `resources/read`, for both servers: the caller's org next to the org of the record that was returned or written. No token, argument or note text. |
| [`src/http-server.js`](../src/http-server.js) | Streamable-HTTP MCP server (for S10, S11, S16, S18, S20 and S22). One MCP session per client, same tools/store, transports headers via `extra.requestInfo.headers`. |
| [`src/host-check.js`](../src/host-check.js) | Whether an HTTP request is meant for this server: its `Host` and `Origin`, against a web page that points its own domain at `127.0.0.1`. On in every build. |
| [`poc/exploit.js`](../poc/exploit.js) | MCP client running the 90-row two-way gate: all 23 scenarios in isolation, plus the all-`fixed` hardened build. |
| [`test/`](../test/) | `node --test` suite (260 tests): `auth.js`/`store.js` unit tests with no MCP transport, `docs-consistency` (docs and citation checked against the code), `ci-hardening` (the action's and workflows' supply-chain and privilege rules), `security-hardening` plus `readme-poc-output`, which start the server, `first-run` (the commands a newcomer copies, run as they stand in the Markdown), and `fixture-annotations` (the per-marker check of the detection fixtures). |

**Identity model (deliberate simplification).** Each tool takes a bearer `token`
the server resolves to a fixed user, org, role and set of scopes. The caller never asserts its
own org, role or scopes; it only presents a token. In a production MCP server this identity
would come from the transport / OAuth layer; the lab passes it per call so it
stays a single process and the authorization logic is explicit and easy to read.
