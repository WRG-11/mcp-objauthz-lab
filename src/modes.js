// The scenario toggles, read in one place for both servers.
//
// A scenario is fixed only when its variable is exactly "fixed". Anything else,
// "1" and "true" included, leaves it vulnerable, so a typo cannot look like a fix.

const fixed = (v) => (v === "fixed" ? "fixed" : "vuln");

/** @param {Record<string, string | undefined>} env */
export function readModes(env) {
  return {
    // LAB_MODE is the older name of the S1 toggle; LAB_S1 wins when both are set.
    s1: fixed(env.LAB_S1 ?? env.LAB_MODE),
    s2: fixed(env.LAB_S2),
    s3: fixed(env.LAB_S3),
    s4: fixed(env.LAB_S4),
    s5: fixed(env.LAB_S5),
    s6: fixed(env.LAB_S6),
    s7: fixed(env.LAB_S7),
    s8: fixed(env.LAB_S8),
    s9: fixed(env.LAB_S9),
    s10: fixed(env.LAB_S10),
    s11: fixed(env.LAB_S11),
    s12: fixed(env.LAB_S12),
    s13: fixed(env.LAB_S13),
    s14: fixed(env.LAB_S14),
    s15: fixed(env.LAB_S15),
    s16: fixed(env.LAB_S16),
    s17: fixed(env.LAB_S17),
    s18: fixed(env.LAB_S18),
    s19: fixed(env.LAB_S19),
    s20: fixed(env.LAB_S20),
    s21: fixed(env.LAB_S21),
    s22: fixed(env.LAB_S22),
    s23: fixed(env.LAB_S23),
  };
}

/** The state of every scenario, for the startup line of both servers. */
export const describeModes = (modes) =>
  Object.entries(modes)
    .map(([id, state]) => `${id.toUpperCase()}=${state}`)
    .join("  ");
