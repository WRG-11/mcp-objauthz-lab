#!/usr/bin/env node
// Start the server for one challenge: that scenario vulnerable, every other one fixed.
//
//   node challenge.js s2            S2 is open
//   node challenge.js s2 --fixed    S2 is closed as well, to check the fix
//
// The scenarios come from src/modes.js, so a new one needs no change here unless it
// needs HTTP. stdout belongs to the protocol: everything for people goes to stderr.

import { readModes } from "./src/modes.js";

/** Scenarios that need a request header, a session or a REST route. */
const HTTP = new Set(["s10", "s11", "s16", "s18", "s20", "s22"]);

const ids = Object.keys(readModes({}));
const [picked, flag, ...rest] = process.argv.slice(2);
const id = picked?.toLowerCase();

if (!ids.includes(id) || (flag !== undefined && flag !== "--fixed") || rest.length > 0) {
  console.error(`usage: node challenge.js <${ids[0]}..${ids.at(-1)}> [--fixed]`);
  process.exit(2);
}

for (const other of ids) process.env[`LAB_${other.toUpperCase()}`] = "fixed";
if (!flag) process.env[`LAB_${id.toUpperCase()}`] = "vuln";

// As process 1 of a container, node ignores these unless somebody listens.
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => process.exit(0));

if (HTTP.has(id)) {
  await import("./src/http-server.js");
} else {
  await import("./src/server.js");
  if (process.stdin.isTTY) {
    console.error(
      "This server talks to an MCP client over stdin, so nothing more will appear here.\n" +
        "Let your client start this command: challenges/README.md, \"Connect a client\". Ctrl+C stops it.",
    );
  }
}
