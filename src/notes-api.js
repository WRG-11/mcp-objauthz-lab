// A tool that passes a path on to the notes API. S23 lives here.
//
// THE CHECK FINDS NOTHING TO CHECK, AND LETS THE REQUEST THROUGH (CWE-862).
//
// The API belongs to the operator and answers for every organization, so the tool has to
// hold the caller to their own. It reads the organization out of the path and compares it
// with the caller's. That works for every path that names one. For the others the check
// has no value to compare, returns early, and the request goes on as if it had passed.
//
// S20 is a different mistake: there a credential is missing and a stronger one takes its
// place. Here nothing is missing. The caller has chosen an address the check cannot read.
//
//   Exploit: GET /orgs/org_acme/notes as Bob is refused. Ask for /notes/n_acme_1.
//
// The fix turns "no organization found" into a refusal.

import { AuthzError, NotFoundError } from "./auth.js";

/** The organization a path names, or undefined. */
const orgInPath = (path) => /^\/orgs\/([^/]+)/.exec(path)?.[1];

function requireOwnPath(modes, session, path) {
  const orgId = orgInPath(path);
  if (orgId === undefined) {
    if (modes.s23 === "fixed") throw new AuthzError("the path names no organization"); // ← THE FIX
    return; // ← S23 PLANTED BUG: "nothing to compare" is treated as "allowed".
  }
  if (orgId !== session.orgId) throw new AuthzError("the path is outside your organization");
}

// The API itself. It trusts this server and asks nobody who is calling. An address under
// /orgs/<org> only ever finds notes of that organization.
const ROUTES = [
  [/^\/orgs\/([\w-]+)\/notes$/, (store, orgId) => store.listNotesByOrg(orgId)],
  [/^\/orgs\/([\w-]+)\/notes\/([\w-]+)$/, (store, orgId, id) => store.findNoteBy({ id, orgId })],
  [/^\/notes$/, (store) => store.listAllNotes()],
  [/^\/notes\/([\w-]+)$/, (store, id) => store.getNote(id)],
];

/** GET `path` from the notes API on behalf of `session`. */
export function getFromNotesApi(store, modes, session, path) {
  requireOwnPath(modes, session, path);
  for (const [route, answer] of ROUTES) {
    const match = route.exec(path);
    const found = match && answer(store, ...match.slice(1));
    if (found) return found;
  }
  throw new NotFoundError("the notes API has nothing at this path");
}
