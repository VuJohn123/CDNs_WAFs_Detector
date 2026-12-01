// Netacea Bot Management Provider  v9.5.20 (new in this build)
// ============================================================
// Netacea is an inline bot-management / anti-automation product (detects and
// mitigates bots in real time). Not a CDN — deployed as middleware/reverse
// proxy in front of an origin.
//
// Client-detectable signals (Netacea docs + independent write-ups):
//   x-netacea-*            — response headers (Netacea-exclusive prefix), e.g.
//                            x-netacea-match, x-netacea-mitigate,
//                            x-netacea-captcha, x-netacea-request-id
//   X-Netacea-Match / -Mitigate / -Captcha — action taken on the request
//   htp / htpst / netacea  — clearance/session cookies
// The x-netacea-* prefix is reserved by Netacea and not reused by unrelated
// vendors, so header presence is a strong signal.

self.CDN_PROVIDERS = self.CDN_PROVIDERS || [];
self.CDN_PROVIDERS.push({
  id: 'netacea', name: 'Netacea', color: '#00c2a8', icon: '🐝',

  knownHeaders: [
    'x-netacea-match', 'x-netacea-mitigate', 'x-netacea-captcha',
    'x-netacea-request-id',
  ],
  productType: 'Bot management (inline, not a CDN)',
  ipConfig: null,

  freshSignals: () => ({
    xNetacea: false, netaceaAction: false,
    cookies: { htp: false },
    dnsShortTtl: false, dnsVeryShortTtl: false, timingAnomaly: false,
    meta: { action: null },
  }),

  extract(res, body, s) {
    const hR = n => res.headers.get(n) || '';
    const keys = Array.from(res.headers.keys()).map(k => k.toLowerCase());
    if (keys.some(k => k.startsWith('x-netacea-'))) s.xNetacea = true;
    const action = hR('x-netacea-mitigate') || hR('x-netacea-match') || hR('x-netacea-captcha');
    if (action.trim()) { s.netaceaAction = true; s.meta.action = action.trim(); }
  },

  probes: [],
  cnamePatterns: [], // inline middleware, not CNAME-based
  ptrPatterns: [],
  orgNames: ['netacea'],
  mxPatterns: [],

  extractCookies(cookies, s) {
    const names = new Set(cookies.map(c => c.name));
    s.cookies.htp = names.has('htp') || names.has('htpst') || names.has('netacea');
  },

  score(s) {
    let n = 0;
    if (s.xNetacea)      n += 60; // x-netacea-* prefix is Netacea-exclusive
    if (s.netaceaAction) n += 45; // explicit match/mitigate/captcha action
    if (s.cookies?.htp)  n += 40; // clearance cookie
    if (s.ipEvidenceMatch) n += 8;
    n = Math.min(n, 100);
    let label = 'Unlikely';
    if      (n >= 80) label = 'Confirmed Netacea';
    else if (n >= 55) label = 'Highly Likely Netacea';
    else if (n >= 30) label = 'Possible Netacea';
    return { score: n, label, detected: n >= 30 };
  },
});