# How it is built

| File | Role |
|---|---|
| [`src/store.js`](../src/store.js) | In-memory multi-tenant seed data: 3 tenant orgs (*Acme/Alice*, *Globex/Bob*, *Initech/Carol*, 2 notes each) + 1 admin org (*Platform Ops/Dana*, no notes). *Acme* and *Globex* also have one note collection and one provider integration each. |
| [`src/auth.js`](../src/auth.js) | `resolveSession(token)` → server-trusted `{ user, org, role, scopes }`; `requireOrgAccess(session, object)` — the object-level check; `requireAdminRole(session)` — the role check; `requireScope(session, scope)` — what the presented key may do. |
| [`src/tools.js`](../src/tools.js) | Twenty-four tools plus one resource (`note://{token}/{orgId}/{noteId}`). One planted bug per scenario, S1-S15 (S14's is in two sibling tools). |
| [`src/server.js`](../src/server.js) | Stdio MCP server. Reads the toggles through `src/modes.js`, passes them to `registerTools`. |
| [`src/modes.js`](../src/modes.js) | Reads `LAB_MODE`/`LAB_S1..S15` for both servers. |
| [`src/http-server.js`](../src/http-server.js) | Streamable-HTTP MCP server (for S10/S11). Same tools/store, transports headers via `extra.requestInfo.headers`. |
| [`poc/exploit.js`](../poc/exploit.js) | MCP client running the 54-row two-way gate: all 15 scenarios in isolation, plus the all-`fixed` hardened build. |
| [`test/`](../test/) | `node --test` suite (127 tests): `auth.js`/`store.js` unit tests with no MCP transport, `docs-consistency` (docs and citation checked against the code), `ci-hardening` (the action's and workflows' supply-chain and privilege rules), `security-hardening` plus `readme-poc-output`, which start the server, and `fixture-annotations` (the per-marker check of the detection fixtures). |

**Identity model (deliberate simplification).** Each tool takes a bearer `token`
the server resolves to a fixed user, org, role and set of scopes. The caller never asserts its
own org, role or scopes; it only presents a token. In a production MCP server this identity
would come from the transport / OAuth layer; the lab passes it per call so it
stays a single process and the authorization logic is explicit and easy to read.
