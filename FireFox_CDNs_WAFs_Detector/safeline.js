// SafeLine (Chaitin) WAF Provider  v9.5.20 (new in this build)
// ============================================================
// SafeLine (雷池) is Chaitin Tech's open-source / self-hosted next-gen WAF —
// a reverse-proxy WAF widely deployed in China and increasingly worldwide.
//
// Client-detectable signals (Chaitin docs + community challenge write-ups):
//   sl-challenge-jwt   — cookie set when a JS challenge is issued
//   Server banner may read "SafeLine" / "Chaitin" on some builds
// SafeLine is otherwise a transparent proxy, so the challenge cookie is the
// reliable client-side tell; the server banner is a weak corroborator only.

self.CDN_PROVIDERS = self.CDN_PROVIDERS || [];
self.CDN_PROVIDERS.push({
  id: 'safeline', name: 'SafeLine (Chaitin) WAF', color: '#1677ff', icon: '🧊',

  knownHeaders: [],
  productType: 'WAF (self-hosted reverse proxy)',
  ipConfig: null,

  freshSignals: () => ({
    serverSafeLine: false,
    cookies: { slChallengeJwt: false },
    dnsShortTtl: false, dnsVeryShortTtl: false, timingAnomaly: false,
    meta: {},
  }),

  extract(res, body, s) {
    const srv = (res.headers.get('server') || '').trim();
    if (/safeline|chaitin/i.test(srv)) s.serverSafeLine = true;
  },

  probes: [],
  cnamePatterns: [],
  ptrPatterns: [],
  orgNames: ['chaitin', 'safeline'],
  mxPatterns: [],

  extractCookies(cookies, s) {
    const names = new Set(cookies.map(c => c.name));
    s.cookies.slChallengeJwt = names.has('sl-challenge-jwt') || names.has('sl-session');
  },

  score(s) {
    let n = 0;
    if (s.cookies?.slChallengeJwt) n += 75; // documented challenge cookie = strong
    if (s.serverSafeLine)          n += 40; // weak corroborator
    if (s.ipEvidenceMatch)         n += 8;
    n = Math.min(n, 100);
    let label = 'Unlikely';
    if      (n >= 72) label = 'Confirmed SafeLine WAF';
    else if (n >= 50) label = 'Highly Likely SafeLine';
    else if (n >= 28) label = 'Possible SafeLine';
    return { score: n, label, detected: n >= 28 };
  },
});