// A second service behind the lab: the archive of old notes (S20).
//
// It knows nothing about the users of the MCP server. It asks for a key of its own,
// and the key decides which organizations it opens. The keys are made up.

import { AuthnError } from "./auth.js";

const ARCHIVE = [
  { id: "a_acme_1", orgId: "org_acme", title: "Acme board minutes 2019" },
  { id: "a_globex_1", orgId: "org_globex", title: "Globex price list 2019" },
  { id: "a_initech_1", orgId: "org_initech", title: "Initech audit 2019" },
];

/** The MCP server's own key, for its nightly index job. It opens every organization. */
export const SERVER_ARCHIVE_KEY = "lab-not-a-real-key-archive-server";

const KEYS = new Map([
  ["lab-not-a-real-key-archive-acme", ["org_acme"]],
  ["lab-not-a-real-key-archive-globex", ["org_globex"]],
  [SERVER_ARCHIVE_KEY, ["org_acme", "org_globex", "org_initech"]],
]);

/** The archived notes that `key` opens. */
export function listArchive(key) {
  const orgIds = KEYS.get(key);
  if (!orgIds) throw new AuthnError("the archive does not know this key");
  return ARCHIVE.filter((note) => orgIds.includes(note.orgId));
}
