// One JSON line per call: who called which tool, and whose record it touched.
//
// The line states facts and no verdict. It holds the org of the caller and the
// org of every record that left the server or was written, side by side, and
// leaves the comparison to whoever reads the log (detection/sigma/).
//
// The org is NOT taken from store reads. The fixed S3 and S12 read a foreign
// note and filter it out, and a log of reads would accuse the correct code.
//
// The caller is whoever the server accepted during the call: the code that checks a
// token reports it (accepted() below), else it is the bearer token in the headers.
// The arguments are never read for it. The SDK drops an argument the tool does not
// declare and the call goes on, so a claim in one was checked by nobody.
//
// The caller is never the owner of the MCP session: over HTTP that stands next to
// it as session_owner, because S18 is about the two being different.
//
// S14 and S15 stay inside the caller's own org, so the line also says which scope a
// write needed next to the scopes of the key, and whether a stored secret left. The
// scope follows from the write itself: a tool that forgot the check would also have
// forgotten to announce it.
//
// Never written: a stored secret or the name of the field it left in, the token, the
// arguments, note text, environment values. A caller can choose an org id (S6) or a quota key (S11), and a token can name any
// service, so those are written as they are only when the server knows them; see
// label() and service().
//
// Blind spots: a secret inside a longer text, or one that did not come through the
// logged store, is not noticed. A read names no scope. A record returned with neither
// an org nor an id the store knows leaves no object_org. A call that is refused before a tool checks its token
// (unknown tool, rejected arguments) names the caller only by the header. No line
// at all is left by a request that never reaches a tool: one the HTTP endpoint
// refuses (401, 404), or one the SDK rejects first (no tool name, a `task` field on
// a server without tasks, a call sent as a notification).

import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import { appendFileSync } from "node:fs";
import { isIP } from "node:net";
import {
  CallToolRequestSchema,
  ReadResourceRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { sessionFromHeaders, AuthnError } from "./auth.js";
import { SERVICES } from "./identity.js";

const STDERR = 2;

/** One record as one line of printable ASCII. JSON.stringify leaves U+2028 and U+0085 alone. */
export const formatLine = (record) =>
  JSON.stringify(record).replace(
    /[^\x20-\x7e]/g,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
  ) + "\n";

/**
 * Where lines go: the file named by LAB_CALL_LOG, or stderr. Never stdout, which
 * is the protocol channel. A line that cannot be written must not change the
 * call, so nothing here throws; the loss goes to stderr and into the next line.
 */
export function createSink(
  target = process.env.LAB_CALL_LOG || STDERR,
  { append = appendFileSync, warn = console.error } = {},
) {
  let lost = 0;
  return (build) => {
    try {
      const record = build();
      // The failed write may have left half a line, so start on a fresh one.
      append(target, lost ? "\n" + formatLine({ ...record, lost_before: lost }) : formatLine(record));
      lost = 0;
    } catch (err) {
      lost += 1;
      try {
        // The code only: the message of a file error carries the path.
        warn(`[mcp-objauthz-lab] call log: ${lost} line(s) lost (${err.code ?? err.name})`);
      } catch {
        // stderr is gone too. The next line that is written still says lost_before.
      }
    }
  };
}

/**
 * Log every tools/call and resources/read of `server`. Call it before the tools
 * are registered, and register them with the store it returns. What a tool does
 * with another store is not seen here: a token checked there leaves the caller to
 * the header or anonymous and writes no token_audience, a write there leaves no
 * object_org unless the answer carries the record, and a quota there no quota_key.
 * The rules then stay silent, over stdio all three of them.
 *
 * A call that succeeded without the returned store says `incomplete: StoreNotUsed`.
 * So does a tool that needs no store. A tool that uses both stores is not noticed.
 *
 * Over HTTP, pass who opened the MCP session, or null when nobody was named.
 */
export function logCalls(server, store, sink = createSink(), sessionOwner = undefined) {
  const current = new AsyncLocalStorage();
  const tools = new Set();
  const resources = [];

  const { registerTool, registerResource } = server;
  server.registerTool = (name, ...rest) => {
    tools.add(name);
    return registerTool.call(server, name, ...rest);
  };
  server.registerResource = (name, template, ...rest) => {
    resources.push({ name, template });
    return registerResource.call(server, name, template, ...rest);
  };

  // An id the server gave out or an address is written as it is. Anything else
  // came from the caller and could be a token, so only its hash is written.
  const digest = (value) =>
    `sha256:${createHash("sha256").update(String(value)).digest("hex").slice(0, 16)}`;
  const label = (value) =>
    store.getOrg(value) || store.getUser(value) || isIP(value) ? value : digest(value);

  // One string for the rule to compare. A token that is also meant for this server
  // is no finding, so then this server is the only one named.
  const service = (audience) => {
    const named = [audience].flat();
    if (named.includes(SERVICES.notes)) return SERVICES.notes;
    return named.map((a) => (Object.values(SERVICES).includes(a) ? a : digest(a))).sort().join(",");
  };

  const recordById = (id) =>
    store.getNote(id) ?? store.getCollection(id) ?? store.getIntegration(id);

  /** Every record in a result, found by structure: text inside a note is not searched. */
  const returned = (result, readable) => {
    const found = [];
    const walk = (value) => {
      if (value === null || typeof value !== "object") return;
      const record = recordById(value.id);
      const orgId = value.orgId ?? record?.orgId;
      if (orgId) found.push({ orgId, sharedWith: (record ?? value).sharedWith ?? [] });
      Object.values(value).forEach(walk);
    };
    for (const item of result.content ?? result.contents ?? []) {
      readable(() => walk(JSON.parse(item.text)));
    }
    return found;
  };

  /** Whether an answer carries one of `secrets` as a whole value or as a name. */
  const carries = (result, secrets) => {
    const found = (value) =>
      typeof value === "string"
        ? secrets.has(value)
        : value !== null && typeof value === "object" && Object.entries(value).flat().some(found);
    return (result.content ?? result.contents ?? []).some(({ text }) => {
      if (found(text)) return true;
      try {
        return found(JSON.parse(text));
      } catch {
        return false; // returned() has put the error on the line
      }
    });
  };

  const caller = ({ session, audience } = {}, headers) => {
    try {
      const { userId, orgId, role = "user", scopes } = session ?? sessionFromHeaders(store, headers);
      return {
        caller_id: userId,
        caller_org: orgId,
        caller_role: role,
        caller_scopes: scopes ? [...scopes].sort().join(",") || "none" : "unknown",
        ...(audience && { token_audience: service(audience) }),
      };
    } catch (err) {
      if (!(err instanceof AuthnError)) throw err;
      return { caller_id: "anonymous", caller_org: "none", caller_role: "none", caller_scopes: "none" };
    }
  };

  /**
   * The registered name behind a request. Any other name is the caller's text.
   * An address is matched in the form the SDK matches: NOTE:// is note:// there.
   */
  const target = {
    "tools/call": ({ name }) => (tools.has(name) ? name : "unregistered"),
    "resources/read": ({ uri }) =>
      URL.canParse(uri)
        ? (resources.find(({ template }) => template.uriTemplate.match(new URL(uri).href))?.name ?? "unregistered")
        : "unregistered",
  };

  const describe = (request, result, call, requestInfo) => {
    // A part that cannot be read must not take the line with it: the line says so.
    const failed = new Set();
    const readable = (part, instead) => {
      try {
        return part();
      } catch (err) {
        failed.add(err.name);
        return instead;
      }
    };
    const refused = !result || result.isError === true;
    if (!refused && !call.usedStore) failed.add("StoreNotUsed");
    const who = readable(
      () => caller(call.accepted, requestInfo?.headers),
      { caller_id: "unknown", caller_org: "unknown", caller_role: "unknown", caller_scopes: "unknown" },
    );
    const read = refused ? [] : returned(result, readable);
    const orgs = new Set([...call.written, ...read.map((r) => r.orgId)].map(label));
    const foreign = read.filter((r) => r.orgId !== who.caller_org);
    // Sharing gives a right to read. A foreign record that was written is never "shared".
    const shared =
      foreign.length > 0 &&
      foreign.every((r) => r.sharedWith.includes(who.caller_org)) &&
      [...call.written].every((org) => org === who.caller_org);
    return {
      time: new Date().toISOString(),
      mcp_method: request.method,
      tool: readable(() => target[request.method](request.params), "unregistered"),
      ...who,
      ...(sessionOwner !== undefined && { session_owner: sessionOwner?.userId ?? "none" }),
      // Without an HTTP request the caller is whoever started the process.
      transport: requestInfo ? "http" : "local",
      outcome: refused ? "refused" : "ok",
      // One string, not a list: "a,b" differs from every single org, so a batch
      // that mixes the caller's records with foreign ones still compares unequal.
      // object_shared goes with it even when false: in ES|QL a missing field makes
      // `not object_shared == true` null, and the rule would match nothing.
      ...(orgs.size > 0 && { object_org: [...orgs].sort().join(","), object_shared: shared }),
      ...(call.needed.size > 0 && { needed_scope: [...call.needed].sort().join(",") }),
      ...(!refused && { secret_returned: carries(result, call.secrets) }),
      ...(call.quotaKey !== undefined && { quota_key: label(call.quotaKey) }),
      ...(failed.size > 0 && { incomplete: [...failed].sort().join(",") }),
    };
  };

  // Hooked in where the SDK takes its request handlers, so an unknown tool and
  // arguments the schema rejects are logged as well.
  const setRequestHandler = server.server.setRequestHandler.bind(server.server);
  server.server.setRequestHandler = (schema, handler) => {
    if (schema !== CallToolRequestSchema && schema !== ReadResourceRequestSchema) {
      return setRequestHandler(schema, handler);
    }
    return setRequestHandler(schema, async (request, extra) => {
      const call = { written: new Set(), needed: new Set(), secrets: new Set(), quotaKey: undefined, accepted: undefined, usedStore: false };
      let result;
      try {
        result = await current.run(call, () => handler(request, extra));
        return result;
      } finally {
        sink(() => describe(request, result, call, extra.requestInfo));
      }
    });
  };

  const wrote = (record, scope) => {
    const call = current.getStore();
    if (record && call) {
      call.written.add(record.orgId);
      if (scope) call.needed.add(scope);
    }
    return record;
  };
  // Kept only while the call runs, to be compared with its answer.
  const keep = (secret) => {
    if (secret) current.getStore()?.secrets.add(secret);
  };
  const logged = {
    ...store,
    /** Called by the code that checks a token, once it has accepted one. */
    accepted: (session, audience) => {
      const call = current.getStore();
      if (call) call.accepted = { session, audience };
    },
    createNote: (note) => wrote(store.createNote(note), "notes:write"),
    updateNote: (id, patch) => wrote(store.updateNote(id, patch), "notes:write"),
    deleteNote: (id) => {
      wrote(store.getNote(id), "notes:write");
      return store.deleteNote(id);
    },
    updateCollection: (id, patch) => wrote(store.updateCollection(id, patch), "collections:write"),
    linkNote: (id, noteId) => wrote(store.linkNote(id, noteId), "collections:write"),
    unlinkNote: (id, noteId) => wrote(store.unlinkNote(id, noteId), "collections:write"),
    getIntegration: (id) => {
      const integration = store.getIntegration(id);
      keep(integration?.apiKey);
      return integration;
    },
    setIntegrationKey: (id, apiKey) => {
      wrote(store.getIntegration(id), "integrations:write");
      keep(apiKey);
      return store.setIntegrationKey(id, apiKey);
    },
    getQuotaCount: (key) => {
      const call = current.getStore();
      if (call) call.quotaKey = key;
      return store.getQuotaCount(key);
    },
  };
  return Object.fromEntries(
    Object.entries(logged).map(([name, method]) => [
      name,
      (...args) => {
        const call = current.getStore();
        if (call) call.usedStore = true;
        return method(...args);
      },
    ]),
  );
}
