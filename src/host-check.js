// Whether an HTTP request is meant for this server.
//
// Binding to 127.0.0.1 keeps other machines out, not the browser on this one. A web
// page can point its own domain at 127.0.0.1 (DNS rebinding), and to the browser this
// server is then part of that page's site. The browser still sends the page's domain
// in Host, and that is what gives it away.
//
// The SDK's transport has options for this (allowedHosts, allowedOrigins,
// enableDnsRebindingProtection). As of 1.32.3 they are deprecated in favour of a check
// in front of the transport, and they would run after a session was set up.

const LOOPBACK = ["localhost", "127.0.0.1", "[::1]"];
/** Addresses that mean "every interface". No client has a reason to name one. */
const WILDCARDS = ["0.0.0.0", "::"];

/**
 * @param {string} bound the address the server listens on (HOST)
 * @param {string} [extra] more names it is reached by, separated by commas (ALLOWED_HOSTS)
 * @returns {(headers: import("node:http").IncomingHttpHeaders) => boolean}
 */
export function hostCheck(bound, extra = "") {
  const own = WILDCARDS.includes(bound) ? [] : [bound.includes(":") ? `[${bound}]` : bound];
  const names = new Set([...LOOPBACK, ...own, ...extra.split(",")].map((name) => name.trim().toLowerCase()));
  return ({ host = "", origin }) => {
    // The port is not compared: a container publishes another one than it listens on.
    const [, name] = /^(\[[\da-f:.]+\]|[\w.-]+)(?::\d+)?$/i.exec(host) ?? [];
    if (!names.has(name?.toLowerCase())) return false;
    // Only browsers send Origin. A page of this server has the server's own host there,
    // port included; every other page, and a page without an origin ("null"), has not.
    return origin === undefined || (URL.canParse(origin) && new URL(origin).host === new URL(`http://${host}`).host);
  };
}
