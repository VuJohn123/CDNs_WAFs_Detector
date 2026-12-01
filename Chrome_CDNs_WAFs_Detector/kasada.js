// Kasada Bot Defense Provider  v9.5.20 (new in this build)
// ============================================================
// Kasada is an inline bot-management / anti-automation product (used by
// PlayStation, Sony, Ticketmaster, etc.). It is NOT a CDN — it is deployed
// as middleware in front of an origin.
//
// Client-detectable signals (Kasada docs + multiple independent write-ups):
//   x-kpsdk-ct / -r / -cd / -st   — response headers (Kasada-exclusive prefix)
//   KP_UIDz (and KP_UIDz-ssn)     — clearance cookie
//   collector script whose first UUID is always
//     149e9513-01fa-4fb0-aad4-566afd725d1b
// The block page is often blank, so the cookie/headers are the reliable tell.

self.CDN_PROVIDERS = self.CDN_PROVIDERS || [];
self.CDN_PROVIDERS.push({
  id: 'kasada', name: 'Kasada', color: '#ff2d55', icon: '🧠',

  knownHeaders: ['x-kpsdk-ct', 'x-kpsdk-r', 'x-kpsdk-cd', 'x-kpsdk-st'],
  productType: 'Bot management (inline, not a CDN)',
  ipConfig: null,

  freshSignals: () => ({
    xKpsdk: false, kpsdkScript: false,
    cookies: { kpUidz: false },
    dnsShortTtl: false, dnsVeryShortTtl: false, timingAnomaly: false,
    meta: {},
  }),

  extract(res, body, s) {
    const keys = Array.from(res.headers.keys()).map(k => k.toLowerCase());
    if (keys.some(k => k.startsWith('x-kpsdk-'))) s.xKpsdk = true;
    if (!body) return;
    if (/149e9513-01fa-4fb0-aad4-566afd725d1b/i.test(body)) s.kpsdkScript = true;
  },

  probes: [],
  cnamePatterns: [], // inline middleware, not CNAME-based
  ptrPatterns: [],
  orgNames: ['kasada'],
  mxPatterns: [],

  extractCookies(cookies, s) {
    const names = new Set(cookies.map(c => c.name));
    s.cookies.kpUidz = names.has('KP_UIDz') || names.has('KP_UIDz-ssn');
  },

  score(s) {
    let n = 0;
    if (s.xKpsdk)        n += 60; // x-kpsdk-* prefix is Kasada-exclusive
    if (s.kpsdkScript)   n += 50; // documented collector UUID
    if (s.cookies?.kpUidz) n += 45; // clearance cookie
    if (s.ipEvidenceMatch) n += 10;
    n = Math.min(n, 100);
    let label = 'Unlikely';
    if      (n >= 80) label = 'Confirmed Kasada';
    else if (n >= 55) label = 'Highly Likely Kasada';
    else if (n >= 30) label = 'Possible Kasada';
    return { score: n, label, detected: n >= 30 };
  },
});