// Semgrep drops a rule on a file when it runs over the time limit, exits 0 and prints
// no word of it. The action would then report a clean scan for a file it did not finish.

import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const REPORT = fileURLToPath(new URL("../detection/report_incomplete_scan.py", import.meta.url));
const PYTHON = process.platform === "win32" ? "python" : "python3";
const dir = mkdtempSync(join(tmpdir(), "incomplete-scan-"));

/** One entry of `errors`, as semgrep 1.190.0 writes it. */
const timeout = (rule, path) => ({
  code: 2, level: "warn", type: "Timeout", rule_id: `home.runner.detection.semgrep.${rule}`,
  message: `Timeout when running ${rule} on ${path}:\n `, path,
});

let n = 0;
/** Run the report over `scan` (an object, raw text, or undefined for no file). */
function report(scan, env = {}) {
  n += 1;
  const file = join(dir, `${n}.json`);
  const summary = join(dir, `${n}.md`);
  if (scan !== undefined) writeFileSync(file, typeof scan === "string" ? scan : JSON.stringify(scan));
  const run = spawnSync(PYTHON, [REPORT, file], {
    env: { ...process.env, GITHUB_STEP_SUMMARY: summary, FAIL_ON_TIMEOUT: "false", SCAN_TIMEOUT: "60", ...env },
    encoding: "utf8",
  });
  assert.equal(run.stderr, "");
  return { status: run.status, lines: run.stdout.split(/\r?\n/).filter(Boolean), summary: existsSync(summary) ? readFileSync(summary, "utf8") : "" };
}
const SLOW = { results: [], errors: [timeout("rule-b", "src/big.js"), timeout("rule-a", "src/big.js"), timeout("rule-a", "src/other.js")] };

test("a scan that ran over the limit warns with the files and the rules, and stays green", () => {
  const { status, lines, summary } = report(SLOW);
  assert.equal(status, 0);
  assert.equal(lines.length, 1);
  assert.match(lines[0], /^::warning title=Incomplete scan::.*2 file\(s\)/);
  assert.match(lines[0], /rule-a, rule-b\b/);
  assert.match(lines[0], /60 seconds/);
  assert.doesNotMatch(lines[0], /home\.runner/);
  assert.match(summary, /incomplete/i);
  assert.match(summary, /- `src\/big\.js`: rule-a, rule-b\n/);
  assert.match(summary, /- `src\/other\.js`: rule-a\n/);
});

test("fail-on-timeout turns the same scan red, and only that one", () => {
  const { status, lines } = report(SLOW, { FAIL_ON_TIMEOUT: "true" });
  assert.equal(status, 1);
  assert.match(lines[0], /^::error title=Incomplete scan::/);
  assert.equal(report({ results: [], errors: [] }, { FAIL_ON_TIMEOUT: "true" }).status, 0);
});

test("a scan that finished says so and warns about nothing", () => {
  for (const errors of [[], [{ type: "Syntax error", path: "src/a.js", level: "warn" }], [{ type: ["PartialParsing", []], path: "src/a.js" }]]) {
    const { status, lines, summary } = report({ results: [], errors });
    assert.deepEqual([status, lines, summary], [0, ["No rule ran over the time limit."], ""]);
  }
});

test("a result that cannot be read is not measured, never clean", () => {
  for (const scan of [undefined, "", "{", "[]", "null", "{}", '{"errors": null}', '{"errors": ["Timeout"]}', '{"errors": [{"type": "Timeout"}]}', '{"errors": [{"type": "Timeout", "rule_id": 5, "path": "a.js"}]}']) {
    const { status, lines, summary } = report(scan);
    assert.equal(status, 0, String(scan));
    assert.match(lines.join("\n"), /^::warning title=Scan not measured::[^\n]*not known/, String(scan));
    assert.match(summary, /not known/, String(scan));
    assert.equal(report(scan, { FAIL_ON_TIMEOUT: "true" }).status, 1, String(scan));
  }
});

test("fail-on-timeout takes true or false and nothing else", () => {
  for (const value of ["yes", "True", ""]) {
    const { status, lines } = report({ results: [], errors: [] }, { FAIL_ON_TIMEOUT: value });
    assert.equal(status, 1, value);
    assert.match(lines[0], /^::error::fail-on-timeout must be true or false/);
  }
});

test("a file name cannot start a workflow command or leave its code span", () => {
  const { lines, summary } = report({ errors: [timeout("rule-a", "src/x\n::error::fake`<b>%0A.js")] });
  assert.equal(lines.length, 1);
  assert.doesNotMatch(summary, /^::error/m);
  assert.match(summary, /- `src\/x\?::error::fake\?<b>%0A\.js`: rule-a\n/);
  // A rule id comes from our own files, but it is on the same line.
  const rule = report({ errors: [timeout("a%0Ab\nc", "src/a.js")] });
  assert.equal(rule.lines.length, 1);
  assert.match(rule.lines[0], /Rules: a%250Ab\?c\./);
  // Characters that some readers also take for the end of a line.
  assert.match(report({ errors: [timeout("rule-a", "a\u0085b\u2028c\u2029d.js")] }).summary, /- `a\?b\?c\?d\.js`: rule-a\n/);
  // The limit is an input of the action.
  const limit = report(SLOW, { SCAN_TIMEOUT: "60\n::error::fake" });
  assert.equal(limit.lines.length, 1);
  assert.match(limit.lines[0], /limit of 60\?::error::fake seconds/);
});

test("three timeouts in one file say that its other rules were skipped, and a long list is cut", () => {
  const three = report({ errors: ["a", "b", "c"].map((r) => timeout(r, "src/big.js")) });
  assert.match(three.summary, /did not run its other rules on `src\/big\.js`/);
  assert.doesNotMatch(report(SLOW).summary, /other rules/);
  const many = report({ errors: Array.from({ length: 60 }, (_, i) => timeout("a", `src/${String(i).padStart(2, "0")}.js`)) });
  assert.equal(many.summary.match(/^- `/gm).length, 50);
  assert.match(many.summary, /and 10 more/);
  assert.match(many.lines[0], /60 file\(s\)/);
});

test("without a step summary the warning is still printed, and one that has text keeps it", () => {
  const earlier = join(dir, "earlier.md");
  writeFileSync(earlier, "earlier step\n");
  report(SLOW, { GITHUB_STEP_SUMMARY: earlier });
  assert.match(readFileSync(earlier, "utf8"), /^earlier step\n### Incomplete scan\n/);
  const { status, lines } = report(SLOW, { GITHUB_STEP_SUMMARY: "" });
  assert.equal(status, 0);
  assert.match(lines[0], /^::warning/);
});

test("action.yml asks semgrep for the errors and hands both inputs on", () => {
  const action = readFileSync(new URL("../action.yml", import.meta.url), "utf8").replaceAll("\r\n", "\n");
  const step = (name) => action.split("    - name: ").find((s) => s.startsWith(name)) ?? "";
  const scan = step("Run MCP object-authz scan");
  // One word with `=`: a value such as --config=... stays the value of --timeout.
  assert.match(scan, /--timeout="\$SCAN_TIMEOUT"/);
  assert.match(scan, /SCAN_TIMEOUT: \$\{\{ inputs\.timeout \}\}/);
  assert.match(scan, /--json-output=mcp-objauthz-results\.json/);
  const incomplete = step("Report rules that ran over the time limit");
  assert.match(incomplete, /id: incomplete\n/);
  assert.match(incomplete, /FAIL_ON_TIMEOUT: \$\{\{ inputs\.fail-on-timeout \}\}/);
  assert.match(incomplete, /SCAN_TIMEOUT: \$\{\{ inputs\.timeout \}\}/);
  assert.match(incomplete, /python3 "\$REPORT" mcp-objauthz-results\.json\n/);
  // A red step here must not hide the findings.
  assert.match(step("Fail if findings present"), /if: success\(\) \|\| steps\.incomplete\.outcome == 'failure'\n/);
  assert.match(action, /\n  timeout:\n[\s\S]*?default: '60'\n/);
  assert.match(action, /\n  fail-on-timeout:\n[\s\S]*?default: 'false'\n/);
});
