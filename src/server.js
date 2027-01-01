#!/usr/bin/env node
// Synthetic multi-tenant MCP server (stdio transport).
//
// Scenario env vars (each defaults to "vuln" if absent or any value other than "fixed"):
//
//   LAB_MODE / LAB_S1  — S1: note_delete missing org-scope check (the original bug)
//   LAB_S2             — S2: note_search trusts a caller-supplied org_id ("scope-as-param")
//   LAB_S3             — S3: note_batch_get skips per-object org check ("list→get asymmetry")
//   LAB_S4             — S4: note_export wildcard org_id="*" bypasses scope ("sentinel bypass")
//   LAB_S5             — S5: note_admin_get has no role check ("role/token-type bypass")
//   LAB_S6             — S6: note_create_in_org trusts caller-supplied org_id ("foreign-parent injection")
//   LAB_S7             — S7: note_get_by_query omits the tenant key from the filter ("unscoped query")
//   LAB_S8             — S8: the note:// resource trusts the orgId path segment ("resource-URI-as-scope")
//   LAB_S9             — S9: note_share_redeem trusts the decoded grant's noteId ("authz-from-client-round-tripped-value")
//   LAB_S10            — S10: note_get_scoped trusts X-Org-Id header as scope ("forwarded-header-as-scope", HTTP-only)
//   LAB_S11            — S11: note_create_limited trusts X-Forwarded-For for quota ("XFF quota bypass", HTTP-only)
//   LAB_S12            — S12: note_batch_resolve batch endpoint without per-item tenant filter ("batch-BOLA")
//   LAB_S13            — S13: note_get_by_token_scope trusts token's scope/aud claim ("JWT-scope confusion")
//   LAB_S14            — S14: collection_add_note / _remove_note skip the key's scope ("narrow key still writes")
//   LAB_S15            — S15: integration_get returns the stored provider key ("secret read-back")
//   LAB_S16            — S16: workspace_report and the HTTP endpoint ask for no caller ("anonymous endpoint")
//   LAB_S17            — S17: note_list_signed accepts a token issued for another service ("token audience")
//   LAB_S18            — S18: the HTTP endpoint continues a session for anyone who knows its id ("session owner", HTTP-only)
//   LAB_S19            — S19: a tool the operator turned off is hidden from the list and still runs ("turned-off tool")
//   LAB_S20            — S20: archive_list uses the server's own key when the caller sends none ("credential fallback")
//   LAB_S21            — S21: note_list_pooled keeps the first caller's client for everybody ("shared client")
//   LAB_S22            — S22: note_markdown skips the check that its REST route makes ("second entrance")
//   LAB_S23            — S23: notes_api_get does not check a path that names no organization ("unreadable path")
//
// Each scenario is independent: set all to "fixed" to run the fully hardened server,
// or mix vuln/fixed to isolate one scenario at a time.
//
// Run directly with an MCP client (e.g. the included poc/exploit.js), or wire
// it into any MCP host. The protocol speaks over stdout/stdin — all human
// logging goes to stderr so it cannot corrupt the JSON-RPC stream.

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createStore } from "./store.js";
import { registerTools } from "./tools.js";
import { readModes, describeModes } from "./modes.js";
import { logCalls } from "./call-log.js";
import { applyToolPolicy } from "./tool-policy.js";

// Read the version from package.json rather than restating it here. The two
// had already drifted apart: package.json said 3.1.0 while the version this
// server advertised in its MCP `initialize` handshake — the only one a client
// ever sees — was still the hardcoded 3.0.0.
const HERE = dirname(fileURLToPath(import.meta.url));
const { version } = JSON.parse(
  readFileSync(join(HERE, "..", "package.json"), "utf8"),
);

const modes = readModes(process.env);

const server = new McpServer({
  name: "mcp-objauthz-lab",
  version,
});

const store = logCalls(server, createStore());
applyToolPolicy(server, modes);
registerTools(server, store, modes);

const transport = new StdioServerTransport();
await server.connect(transport);

// stderr only — never stdout (that is the protocol channel).
console.error(
  `[mcp-objauthz-lab] up  ${describeModes(modes)}  (S10 and S11 need HTTP)`,
);
