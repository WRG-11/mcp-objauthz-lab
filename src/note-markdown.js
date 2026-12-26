// One operation with two entrances: a REST route and an MCP tool. S22 lives here.
//
// CHECK ON ONE ENTRANCE ONLY (CWE-424, improper protection of an alternate path).
//
// The REST route came first. Whose note it is gets checked there, on the way in, and the
// operation behind it relies on that. Later the server learned MCP, and the new tool
// calls the operation directly, in the same process. No request passes the route, so
// nothing on the route runs.
//
// S14 is a different mistake: there a tool forgot what its sibling tools do. Here no
// sibling tool got it wrong. The check hangs on a door, and there is a second door.
//
//   Exploit: GET /api/notes/n_acme_1/markdown as Bob is refused. Call note_markdown.
//
// The fix puts the check where both entrances meet: into the operation.

import { requireScope, AuthzError, NotFoundError } from "./auth.js";

/** The note, if it belongs to the caller's organization. */
function requireOwnNote(store, session, id) {
  const note = store.getNote(id);
  if (!note || note.orgId !== session.orgId) throw new NotFoundError("requested note is unavailable");
  return note;
}

/** The operation: one note as Markdown. */
export function noteAsMarkdown(store, modes, session, id) {
  if (modes.s22 === "fixed") requireOwnNote(store, session, id); // ← THE FIX
  // ← S22 PLANTED BUG: without that line, "the route has checked it" is an assumption.
  const note = store.getNote(id);
  if (!note) throw new NotFoundError("requested note is unavailable");
  return { id: note.id, orgId: note.orgId, markdown: `# ${note.title}\n\n${note.body}\n` };
}

const PATH = /^\/api\/notes\/([\w-]+)\/markdown$/;

/**
 * The REST entrance, correct in every build. Answers `req` and returns true when the
 * path is this route; returns false and leaves the request alone when it is not.
 */
export function handleMarkdownRoute(req, res, store, modes, caller) {
  const [, id] = PATH.exec(req.url) ?? [];
  if (!id) return false;
  const answer = (status, body, headers = {}) => {
    req.resume();
    res.writeHead(status, { "content-type": "application/json", ...headers }).end(JSON.stringify(body));
    return true;
  };
  if (!caller) return answer(401, { error: "authentication required" }, { "www-authenticate": "Bearer" });
  if (req.method !== "GET") return answer(405, { error: "method not allowed" }, { allow: "GET" });
  try {
    requireScope(caller, "notes:read");
    requireOwnNote(store, caller, id);
    return answer(200, noteAsMarkdown(store, modes, caller, id));
  } catch (err) {
    if (err instanceof AuthzError) return answer(403, { error: err.message });
    if (err instanceof NotFoundError) return answer(404, { error: err.message });
    throw err;
  }
}
