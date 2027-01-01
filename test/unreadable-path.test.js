// S23: a check reads the organization out of an API path. What does it do with a path
// that names none?

import { test } from "node:test";
import assert from "node:assert/strict";
import { createStore } from "../src/store.js";
import { registerTools } from "../src/tools.js";
import { readModes } from "../src/modes.js";

const FIXED = Object.fromEntries(Object.keys(readModes({})).map((id) => [id, "fixed"]));
const BUILDS = ["vuln", "fixed"];

async function get(s23, token, path) {
  const handlers = new Map();
  registerTools(
    { registerTool: (name, _config, handler) => handlers.set(name, handler), registerResource() {} },
    createStore(),
    { ...FIXED, s23 },
  );
  const res = await handlers.get("notes_api_get")({ token, path }, {});
  const body = JSON.parse(res.content[0].text);
  return { denied: Boolean(res.isError), body, error: body.error };
}

const ids = ({ body }) => body.map((n) => n.id);

test("S23: a path that names the caller's organization works in both builds", async () => {
  for (const s23 of BUILDS) {
    assert.deepEqual(ids(await get(s23, "bob-token", "/orgs/org_globex/notes")), ["n_globex_1", "n_globex_2"], s23);
    assert.equal((await get(s23, "bob-token", "/orgs/org_globex/notes/n_globex_1")).body.title, "Globex roadmap", s23);
  }
});

test("S23: a path that names another organization is refused in both builds", async () => {
  for (const s23 of BUILDS) {
    for (const path of ["/orgs/org_acme/notes", "/orgs/org_acme/notes/n_acme_1", "/orgs/org_none/notes", "/orgs/org%5Facme/notes"]) {
      const res = await get(s23, "bob-token", path);
      assert.equal(res.error, "AuthzError: the path is outside your organization", `${s23} ${path}`);
    }
  }
});

test("S23 vuln: a path that names no organization is not checked at all", async () => {
  assert.equal((await get("vuln", "bob-token", "/notes/n_acme_1")).body.orgId, "org_acme");
  assert.equal(ids(await get("vuln", "bob-token", "/notes")).length, 6);
});

test("S23 fixed: a path that names no organization is refused, whatever it points at", async () => {
  for (const path of ["/notes/n_acme_1", "/notes", "/notes/n_globex_1", "/notes/n_none", "/", "", "orgs/org_globex/notes", "//orgs/org_globex/notes"]) {
    const res = await get("fixed", "bob-token", path);
    assert.equal(res.error, "AuthzError: the path names no organization", path);
  }
});

// The check and the API have to read a path the same way. Where they differ, the check
// approves one record and the API returns another.
test("S23: an approved path never reaches another organization's note", async () => {
  for (const s23 of BUILDS) {
    for (const path of [
      "/orgs/org_globex/notes/n_acme_1",
      "/orgs/org_globex/../org_acme/notes",
      "/orgs/org_globex/../../notes",
      "/orgs/org_globex/notes/../../org_acme/notes/n_acme_1",
      "/orgs/org_globex/notes/",
      "/orgs/org_globex",
      "/orgs/org_globex/notes\n",
    ]) {
      const res = await get(s23, "bob-token", path);
      assert.match(res.error ?? "", /^NotFoundError: /, `${s23} ${JSON.stringify(path)}`);
    }
  }
});

test("S23: the tool asks for a known caller", async () => {
  for (const s23 of BUILDS) assert.match((await get(s23, "nobody", "/notes")).error, /^AuthnError/, s23);
});
