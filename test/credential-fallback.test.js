// S20: the caller sends no archive key. Whose key is used?

import { test } from "node:test";
import assert from "node:assert/strict";
import { createStore } from "../src/store.js";
import { registerTools } from "../src/tools.js";
import { SERVER_ARCHIVE_KEY } from "../src/archive.js";
import { readModes } from "../src/modes.js";

const FIXED = Object.fromEntries(Object.keys(readModes({})).map((id) => [id, "fixed"]));
const GLOBEX_KEY = "lab-not-a-real-key-archive-globex";

async function list(s20, headers, token = "bob-token") {
  const handlers = new Map();
  registerTools(
    { registerTool: (name, _config, handler) => handlers.set(name, handler), registerResource() {} },
    createStore(),
    { ...FIXED, s20 },
  );
  const res = await handlers.get("archive_list")({ token }, headers && { requestInfo: { headers } });
  const text = res.content[0].text;
  assert.ok(!text.includes(SERVER_ARCHIVE_KEY), "the server's key is in no answer");
  return res.isError ? JSON.parse(text).error : JSON.parse(text).map((note) => note.orgId);
}

/** No request at all (stdio), no header, an empty one. */
const WITHOUT_A_KEY = [undefined, {}, { "x-archive-key": "" }];

test("S20 vuln: a missing key is replaced by the server's, which opens every organization", async () => {
  for (const headers of WITHOUT_A_KEY) {
    assert.deepEqual(await list("vuln", headers), ["org_acme", "org_globex", "org_initech"]);
  }
});

test("S20 fixed: a missing key is refused", async () => {
  for (const headers of WITHOUT_A_KEY) {
    assert.equal(await list("fixed", headers), "AuthnError: no archive key in the request");
  }
});

test("S20: the caller's own key opens the caller's archive in both builds", async () => {
  for (const s20 of ["vuln", "fixed"]) {
    assert.deepEqual(await list(s20, { "x-archive-key": GLOBEX_KEY }), ["org_globex"], s20);
  }
});

test("S20: a wrong key is refused in both builds, so only the missing one opens the door", async () => {
  for (const s20 of ["vuln", "fixed"]) {
    assert.equal(await list(s20, { "x-archive-key": "guessed" }), "AuthnError: the archive does not know this key", s20);
  }
});

test("S20: an archive key does not replace the caller's token", async () => {
  for (const s20 of ["vuln", "fixed"]) {
    assert.equal(await list(s20, { "x-archive-key": GLOBEX_KEY }, "nobody"), "AuthnError: invalid or missing token", s20);
  }
});
