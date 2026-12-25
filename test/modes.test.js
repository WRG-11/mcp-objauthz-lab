// Both servers read the scenario toggles through one function. They used to
// carry a copy each, and the copies disagreed: LAB_S1=1 meant "fixed" over HTTP
// and "vuln" over stdio.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { readModes, describeModes } from "../src/modes.js";

const SRC = join(dirname(fileURLToPath(import.meta.url)), "..", "src");

test("a scenario is fixed only by the literal value fixed, and vuln by default", () => {
  const modes = readModes({ LAB_S2: "fixed", LAB_S3: "1", LAB_S4: "true", LAB_S5: "FIXED", LAB_S6: "" });
  assert.equal(modes.s2, "fixed");
  for (const id of ["s1", "s3", "s4", "s5", "s6", "s15"]) assert.equal(modes[id], "vuln", id);
});

test("each toggle sets its own scenario and no other", () => {
  const ids = Object.keys(readModes({}));
  assert.deepEqual(ids, Array.from({ length: ids.length }, (_, i) => `s${i + 1}`));
  for (const id of ids) {
    const modes = readModes({ [`LAB_${id.toUpperCase()}`]: "fixed" });
    assert.deepEqual(ids.filter((other) => modes[other] === "fixed"), [id]);
  }
});

test("LAB_MODE is an alias for S1, and LAB_S1 wins over it", () => {
  assert.equal(readModes({ LAB_MODE: "fixed" }).s1, "fixed");
  assert.equal(readModes({ LAB_MODE: "fixed", LAB_S1: "vuln" }).s1, "vuln");
});

test("the startup text states the state of every scenario", () => {
  const modes = readModes({ LAB_S1: "fixed" });
  const text = describeModes(modes);
  assert.match(text, /^S1=fixed {2}S2=vuln {2}/);
  assert.equal(text.split("  ").length, Object.keys(modes).length);
});

test("neither server reads a scenario toggle on its own", () => {
  for (const file of ["server.js", "http-server.js"]) {
    const src = readFileSync(join(SRC, file), "utf8");
    assert.match(src, /readModes\(process\.env\)/, file);
    assert.match(src, /describeModes\(modes\)/, file);
    assert.doesNotMatch(src, /env\.LAB_|default vuln/, file);
  }
});
