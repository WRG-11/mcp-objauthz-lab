// The action's `path` input reaches semgrep's argument list, so it must not be
// read as an option or point outside the caller's checkout.

import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const RESOLVER = fileURLToPath(new URL("../detection/resolve_scan_path.py", import.meta.url));
const PYTHON = process.platform === "win32" ? "python" : "python3";

const base = realpathSync(mkdtempSync(join(tmpdir(), "scan-path-")));
const workspace = join(base, "workspace");
const outside = join(base, "outside");
mkdirSync(join(workspace, "src"), { recursive: true });
mkdirSync(outside);
writeFileSync(join(workspace, "--config=local"), "");
// A junction needs no privilege on Windows; elsewhere the type is ignored.
symlinkSync(outside, join(workspace, "linked"), "junction");

function resolve(value) {
  return spawnSync(PYTHON, [RESOLVER], {
    cwd: workspace,
    env: { ...process.env, GITHUB_WORKSPACE: workspace, SCAN_PATH: value },
    encoding: "utf8",
  });
}

test("paths inside the workspace come back relative and never option-shaped", () => {
  for (const [value, expected] of [
    [".", "./."],
    ["src", "./src"],
    [join(workspace, "src"), "./src"],
    ["--config=local", "./--config=local"],
  ]) {
    const run = resolve(value);
    assert.equal(run.status, 0, `${value}: ${run.stderr}`);
    assert.equal(run.stdout, expected);
  }
});

test("options, escapes and missing paths are rejected with nothing on stdout", () => {
  for (const value of ["", "--config=https://example.invalid/r.yml", "missing", "..", "../outside", outside, "linked"]) {
    const run = resolve(value);
    assert.equal(run.status, 1, `${JSON.stringify(value)} was accepted: ${run.stdout}`);
    assert.equal(run.stdout, "");
    assert.match(run.stderr, /inside GITHUB_WORKSPACE/);
  }
});

test("action.yml hands semgrep the resolved path, not the raw input", () => {
  const action = readFileSync(new URL("../action.yml", import.meta.url), "utf8");
  assert.match(action, /scan_target=\$\(python3 "\$RESOLVER"\)/);
  assert.match(action, /"\$scan_target" --no-git-ignore --sarif/);
  assert.doesNotMatch(action, /"\$SCAN_PATH"/);
});
