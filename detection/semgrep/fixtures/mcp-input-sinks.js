import path from "node:path";
import { readFile } from "node:fs/promises";

export async function readRequestedFile(filePath) {
  const absolutePath = path.resolve(filePath);
  // ruleid: mcp-client-path-file-read-js
  const data = await readFile(absolutePath);
  return data;
}

export async function readServerFile() {
  const trustedPath = path.join("/srv/mcp/public", "notice.txt");
  const absolutePath = path.resolve(trustedPath);
  // ok: mcp-client-path-file-read-js
  const data = await readFile(absolutePath);
  return data;
}
