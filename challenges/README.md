# Challenges

Twenty-two independent BOLA scenarios, each runnable in under 5 minutes.
Solve them in any order. Solutions are in [`../solutions/`](../solutions/).

| # | File | Pattern | Difficulty |
|---|---|---|---|
| S1 | [s1.md](s1.md) | Inconsistent authorization — the single outlier | Beginner |
| S2 | [s2.md](s2.md) | Client-supplied scope trusted as authorization | Beginner–Intermediate |
| S3 | [s3.md](s3.md) | List→get asymmetry — batch skips per-object check | Intermediate |
| S4 | [s4.md](s4.md) | Wildcard/sentinel value bypasses scope filter | Beginner |
| S5 | [s5.md](s5.md) | Role/token-type bypass — admin-named tool, no role check | Beginner–Intermediate |
| S6 | [s6.md](s6.md) | Foreign-parent injection — create trusts a caller-supplied org | Intermediate |
| S7 | [s7.md](s7.md) | Unscoped query — tenant key omitted from the filter | Intermediate |
| S8 | [s8.md](s8.md) | Resource-URI-as-scope — the resources/read surface | Intermediate |
| S9 | [s9.md](s9.md) | Authz-from-client-round-tripped-value — an editable share grant | Intermediate |
| S10 | [s10.md](s10.md) | Forwarded-header-as-scope — a trusted request header (HTTP transport) | Intermediate |
| S11 | [s11.md](s11.md) | X-Forwarded-For quota bypass — a trusted request header for rate limiting (HTTP transport) | Intermediate |
| S12 | [s12.md](s12.md) | Batch/bulk endpoint BOLA — multi-object endpoint without per-item tenant filter | Intermediate |
| S13 | [s13.md](s13.md) | JWT/token scope confusion — token's scope/aud claim vs actual permissions mismatch | Intermediate |
| S14 | [s14.md](s14.md) | Narrow key still writes: a relationship write that skips the key's scope | Intermediate |
| S15 | [s15.md](s15.md) | Stored secret read back: one field too many in a permitted read | Beginner–Intermediate |
| S16 | [s16.md](s16.md) | Anonymous endpoint: an HTTP server that never asks who is calling | Beginner |
| S17 | [s17.md](s17.md) | Token issued for another service: the audience claim is never read | Intermediate |
| S18 | [s18.md](s18.md) | Session continued by another user: the session id is taken as proof of who is asking | Intermediate |
| S19 | [s19.md](s19.md) | Turned-off tool still runs: the restriction is on the list, not on the call | Beginner |
| S20 | [s20.md](s20.md) | Credential fallback: a missing key is replaced by the server's own (HTTP transport) | Beginner–Intermediate |
| S21 | [s21.md](s21.md) | Shared client: the first caller's identity serves everybody after | Intermediate |
| S22 | [s22.md](s22.md) | The other door: the check stands on the REST route, not on the MCP tool (HTTP transport) | Beginner–Intermediate |

## Ground rules

- Each challenge runs the server on your machine, with no third party: over stdio,
  or over HTTP on `127.0.0.1` for S10, S11, S16, S18, S20 and S22.
- Use any MCP client (the included `poc/exploit.js`, Claude Desktop, Cursor, etc.).
- Do not modify server source; only change env vars and tool/resource arguments.
- The toggles are independent: setting `LAB_S2` never changes S1/S3/S4/S5/S6/S7/S8/S9/S10/S11/S12/S13/S14/S15/S16/S17/S18/S19/S20/S21/S22.
- **But every scenario defaults to `vuln` when its variable is unset**, so
  "independent" is not "off". Each challenge's Setup block therefore pins the
  other twenty-one to `fixed`. Run the bare `LAB_S2=vuln node src/server.js` and all
  twenty-two bugs are live at once: as an ordinary user you can reach another org's
  data through many different tools/resources, which makes S1 ("find the one
  tool") unanswerable and turns the rest into guess-which-one-was-meant.

## How to interact with the server

Except for S10, S11, S16, S18, S20 and S22, which use the HTTP server (see their Setup), the lab uses
the stdio transport. The easiest way to call tools interactively is
to wire it into an MCP host (Claude Desktop, Cursor) or write a small client
using `@modelcontextprotocol/sdk`. See `poc/exploit.js` for a working example.

Quick Claude Desktop config (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "objauthz-lab": {
      "command": "node",
      "args": ["/absolute/path/to/mcp-objauthz-lab/src/server.js"],
      "env": { "LAB_MODE": "vuln", "LAB_S2": "vuln", "LAB_S3": "vuln", "LAB_S4": "vuln", "LAB_S5": "vuln", "LAB_S6": "vuln", "LAB_S7": "vuln", "LAB_S8": "vuln", "LAB_S9": "vuln", "LAB_S10": "vuln", "LAB_S11": "vuln", "LAB_S12": "vuln", "LAB_S13": "vuln", "LAB_S14": "vuln", "LAB_S15": "vuln", "LAB_S16": "vuln", "LAB_S17": "vuln", "LAB_S18": "vuln", "LAB_S19": "vuln", "LAB_S20": "vuln", "LAB_S21": "vuln", "LAB_S22": "vuln" }
    }
  }
}
```
