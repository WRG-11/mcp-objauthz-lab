// Which tools this deployment offers. S19 lives here.
//
// TURNED-OFF TOOL STILL RUNS (CWE-862).
//
// The operator turned a tool off, and it disappears from tools/list. A client only
// shows what the list contains, so in every client the tool is gone. But the list is
// information and tools/call is the door: in the vulnerable build the door never asks
// whether the tool is on, and whoever knows the name walks through.
//
// S5 is a different mistake: there everybody is offered an admin tool, and nobody
// ever wrote the rule. Here the rule exists, and one of two places applies it.
//
//   Exploit: call support_note_lookup, which no tool list mentions.
//
// The fix asks the same question in both places, with the same function.

import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";

/** Support staff used it to open any customer's note. It has no check of its own. */
const TURNED_OFF = new Set(["support_note_lookup"]);

const isOn = (name) => !TURNED_OFF.has(name);

/** What the SDK answers for a name it does not know: the caller learns nothing more. */
const unknownTool = (name) => ({
  content: [{ type: "text", text: `MCP error -32602: Tool ${name} not found` }],
  isError: true,
});

/**
 * Apply the policy to `server`. Call it after logCalls() and before the tools are
 * registered, so a refused call still leaves its line in the call log.
 */
export function applyToolPolicy(server, modes) {
  const setRequestHandler = server.server.setRequestHandler.bind(server.server);
  server.server.setRequestHandler = (schema, handler) => {
    if (schema === ListToolsRequestSchema) {
      return setRequestHandler(schema, async (request, extra) => {
        const { tools, ...rest } = await handler(request, extra);
        return { ...rest, tools: tools.filter(({ name }) => isOn(name)) };
      });
    }
    // ← S19 PLANTED BUG: without this branch a call is never asked whether its tool is on.
    if (schema === CallToolRequestSchema && modes.s19 === "fixed") { // ← THE FIX
      return setRequestHandler(schema, async (request, extra) => {
        const { name } = request.params;
        return isOn(name) ? handler(request, extra) : unknownTool(name);
      });
    }
    return setRequestHandler(schema, handler);
  };
}
