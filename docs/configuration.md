# Environment variables

Each scenario is controlled by an independent env var (all default to `"vuln"`):

| Var | Controls | Vuln behaviour | Fixed behaviour |
|---|---|---|---|
| `LAB_MODE` / `LAB_S1` | S1 — `note_delete` | Cross-tenant delete succeeds | `requireOrgAccess()` blocks it |
| `LAB_S2` | S2 — `note_search` | `org_id` param overrides session scope | `org_id` ignored; session scope always used |
| `LAB_S3` | S3 — `note_batch_get` | All resolved notes returned regardless of org | Notes filtered to `session.orgId` |
| `LAB_S4` | S4 — `note_export` | `org_id="*"/"all"` dumps all tenants | `org_id` ignored; own org only |
| `LAB_S5` | S5 — `note_admin_get` | No role check; any token reaches cross-org lookup | `requireAdminRole()` blocks non-admins |
| `LAB_S6` | S6 — `note_create_in_org` | `org_id` param trusted as write target | `org_id` ignored; note created in session's own org |
| `LAB_S7` | S7 — `note_get_by_query` | tenant key omitted from the query filter; any org's id resolves | `orgId` bound into the same filter |
| `LAB_S8` | S8 — `note://` resource | `orgId` URI path segment trusted as scope | URI segment ignored; session's own org used |
| `LAB_S9` | S9 — `note_share_redeem` | decoded grant's `noteId` trusted with no session re-check | `requireOrgAccess()` re-checked against the resolved note |
| `LAB_S10` | S10 — `note_get_scoped` | `X-Org-Id` header trusted as scope (HTTP) | Header ignored; session scope always used |
| `LAB_S11` | S11 — `note_create_limited` | `X-Forwarded-For` header as quota key (HTTP) | Quota keyed to session; header ignored |
| `LAB_S12` | S12 — `note_batch_resolve` | Batch returns all resolved notes regardless of org | Each resolved note filtered to `session.orgId` |
| `LAB_S13` | S13 — `note_get_by_token_scope` | Token's scope/aud claim trusted as scope | Scope claim ignored; session scope always used |
| `LAB_S14` | S14: `collection_add_note`, `collection_remove_note` | A key without `collections:write` still links and unlinks notes | `requireScope()` blocks it |
| `LAB_S15` | S15: `integration_get` | The stored provider key is returned in clear text | `apiKeySet: true` instead, for every role |
| `LAB_S16` | S16: `workspace_report` and the HTTP endpoint | Nobody is asked for a token; the report covers every tenant | The endpoint answers 401 without a known bearer token, and the report covers the caller's organization |
| `LAB_S17` | S17: `note_list_signed` | A token issued for the calendar opens the notes | `jwtVerify` gets the `audience` of this server and refuses it |
| `LAB_S18` | S18: the HTTP endpoint, seen through `note_list_session` | A request with another user's session id continues that session | The session is continued only for the user who opened it; everyone else gets 404 |
| `LAB_S19` | S19: `tools/call`, seen through `support_note_lookup` | A tool that is turned off is missing from `tools/list` and still runs | The call is asked too, and answers as for an unknown tool |
| `LAB_S20` | S20: `archive_list` | Without an `X-Archive-Key` header the server uses its own key, which opens every organization (HTTP) | A missing key is refused |
| `LAB_S21` | S21: `note_list_pooled` | The client that the first caller opened serves everybody | A client per call |
| `LAB_S22` | S22: `note_markdown` | The owner of the note is checked on `GET /api/notes/<id>/markdown` and not in the tool | The operation behind both checks it |

Both servers write one JSON line per call:

| Var | Default | Effect |
|---|---|---|
| `LAB_CALL_LOG` | stderr | File the [call log](../detection/README.md#the-call-log-and-its-sigma-rules) is appended to |

The HTTP server (`src/http-server.js`, used by S10, S11, S16, S18, S20 and S22) also reads:

| Var | Default | Effect |
|---|---|---|
| `PORT` | `3010` | Port it listens on |
| `HOST` | `127.0.0.1` | Address it binds. Change it only if a non-loopback listener is intentional: the server is vulnerable by default |
| `ALLOWED_HOSTS` | none | More names a client reaches it by, separated by commas and without a port. `localhost`, `127.0.0.1`, `[::1]` and the address in `HOST` always work |

Run all scenarios in their fixed state:

```bash
# Linux / macOS
LAB_S1=fixed LAB_S2=fixed LAB_S3=fixed LAB_S4=fixed LAB_S5=fixed LAB_S6=fixed LAB_S7=fixed LAB_S8=fixed LAB_S9=fixed LAB_S10=fixed LAB_S11=fixed LAB_S12=fixed LAB_S13=fixed LAB_S14=fixed LAB_S15=fixed LAB_S16=fixed LAB_S17=fixed LAB_S18=fixed LAB_S19=fixed LAB_S20=fixed LAB_S21=fixed LAB_S22=fixed npm start

# Windows PowerShell
$env:LAB_S1='fixed'; $env:LAB_S2='fixed'; $env:LAB_S3='fixed'; $env:LAB_S4='fixed'; $env:LAB_S5='fixed'; $env:LAB_S6='fixed'; $env:LAB_S7='fixed'; $env:LAB_S8='fixed'; $env:LAB_S9='fixed'; $env:LAB_S10='fixed'; $env:LAB_S11='fixed'; $env:LAB_S12='fixed'; $env:LAB_S13='fixed'; $env:LAB_S14='fixed'; $env:LAB_S15='fixed'; $env:LAB_S16='fixed'; $env:LAB_S17='fixed'; $env:LAB_S18='fixed'; $env:LAB_S19='fixed'; $env:LAB_S20='fixed'; $env:LAB_S21='fixed'; $env:LAB_S22='fixed'; npm start
```

Isolate one scenario (e.g. test only S2):

```bash
LAB_S2=vuln LAB_S1=fixed LAB_S3=fixed LAB_S4=fixed LAB_S5=fixed LAB_S6=fixed LAB_S7=fixed LAB_S8=fixed LAB_S9=fixed LAB_S10=fixed LAB_S11=fixed LAB_S12=fixed LAB_S13=fixed LAB_S14=fixed LAB_S15=fixed LAB_S16=fixed LAB_S17=fixed LAB_S18=fixed LAB_S19=fixed LAB_S20=fixed LAB_S21=fixed LAB_S22=fixed npm start
```

## Transport and deployment boundary

The default `src/server.js` uses local `stdio`; `src/http-server.js` listens on
`127.0.0.1` unless `HOST` is set. S10, S11 and S20 need an HTTP request header; S22 needs a REST
route to compare with; S16 and S18 need the endpoint itself, so they cannot be exercised through the default `stdio` transport. The HTTP
server is a teaching transport whose MCP sessions never expire. It authenticates
its endpoint only under `LAB_S16=fixed` and compares a session's owner only under
`LAB_S18=fixed`. Treat its per-call synthetic token as lab input, not as a
production authentication design.

In every build the HTTP server answers 403 to a request whose `Host` is not one of
its own names, or whose `Origin` is another site. Without that, a web page you visit
could point its own domain at `127.0.0.1` (DNS rebinding) and use the lab through your
browser. In a container (`HOST=0.0.0.0`) `localhost` works on any published port; a
client that uses a container or machine name needs that name in `ALLOWED_HOSTS`.

A local single-user `stdio` process may accept a caller-supplied `memberId`
without creating a cross-user exploit, because there is only one local caller.
If that process is wrapped in a multi-user HTTP service, the wrapper must bind
the principal to each request and resolve `memberId` against that principal.
Record the transport and sharing model before classifying an id argument as
an authorization defect.

The same split applies to a deployed server. A header such as a tenant id is
caller-owned only if the caller can reach the listener directly or the proxy
forwards it unchanged, and source code alone does not show either. Report that
precondition with the finding.
