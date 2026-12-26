// S6 in a test file. A test makes its own tenants, so nobody chose this key from outside.
// The same call in a source file is reported: see write-parent-from-client-argument.js.
export async function seed({ orgId, title }) {
  // ok: mcp-write-parent-from-client-argument
  return store.create({ orgId, title });
}
