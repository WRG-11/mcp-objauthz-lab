# Challenges

Twenty-three independent BOLA scenarios, each runnable in under 5 minutes.
New to this? Start with S1, S4, S16 and S19, which are marked Beginner. After that, take them in any
order. Solutions are in [`../solutions/`](../solutions/).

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
| S23 | [s23.md](s23.md) | Nothing to check: a path the check cannot read is let through | Beginner–Intermediate |

## Ground rules

- Each challenge runs the server on your machine, with no third party: over stdio,
  or over HTTP on `127.0.0.1` for S10, S11, S16, S18, S20 and S22.
- Use any MCP client (the included `poc/exploit.js`, Claude Desktop, Cursor, etc.).
- Do not modify server source; only change tool/resource arguments and request headers.
- `node challenge.js s2` leaves S2 vulnerable and sets the other twenty-two to `fixed`.
  Add `--fixed` to close S2 as well and check that your exploit stops working.
- Every scenario defaults to `vuln` when its variable is unset. Run the bare
  `node src/server.js` and all twenty-three bugs are live at once: as an ordinary user you
  can reach another org's data through many different tools/resources, which makes S1
  ("find the one tool") unanswerable and turns the rest into guess-which-one-was-meant.
  The variables are in [`docs/configuration.md`](../docs/configuration.md).

## Connect a client

Run `npm install` once. The examples below open S2; put the number of your challenge there.

Claude Code, from the lab's folder:

```bash
claude mcp add objauthz-lab -- node "$PWD/challenge.js" s2
```

Claude Desktop (`claude_desktop_config.json`) or Cursor (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "objauthz-lab": {
      "command": "node",
      "args": ["/absolute/path/to/mcp-objauthz-lab/challenge.js", "s2"]
    }
  }
}
```

The client starts the server itself. Then ask it for the call you want, for example:

> Call `note_search` with token `alice-token` and `q` set to an empty string. Print the raw result.

That returns Alice's own notes.

A model may name the flaw as soon as it sees a result, or solve the page for you if you paste
it. Decide on the calls yourself.

S10, S11, S16, S18, S20 and S22 use HTTP. Start the server in one terminal and connect to it
from another. The endpoint itself asks for the token of the person you play (S16 is about that),
and a challenge may name one more header:

```bash
node challenge.js s10
claude mcp add --transport http objauthz-lab http://127.0.0.1:3010/mcp --header "Authorization: Bearer alice-token" --header "X-Example: value"
```

If port 3010 is taken, set `PORT` before you start the server and use that number in the address.

To change the challenge, remove the entry (`claude mcp remove objauthz-lab`) and add the next one.
S18 and S19 ask for requests that a client may refuse to send. For those, write a few lines with
`@modelcontextprotocol/sdk` or use `curl`; [`poc/exploit.js`](../poc/exploit.js) is a working client.
