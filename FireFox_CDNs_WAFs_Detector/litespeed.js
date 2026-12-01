// LiteSpeed / QUIC.cloud Provider  v9.5.20 (new in this build)
// ============================================================
// LiteSpeed Web Server / Web ADC and QUIC.cloud CDN (LiteSpeed's own edge
// network). Client-detectable signals (docs.litespeedtech.com + http.dev):
//   x-litespeed-cache   — LiteSpeed server/ADC cache status
//   x-lsadc-cache       — LiteSpeed Web ADC cache status
//   x-qc-cache          — QUIC.cloud CDN edge cache (hit/miss/bkd) = definitive
//   x-qc-pop            — QUIC.cloud PoP location code
//   x-turbo-charged-by  — LiteSpeed "Turbo" page-optimization marker
//   Server: LiteSpeed   — server banner (weak alone; needs corroboration)
//   CNAME → *.quic.cloud
// Confidence is honest: Server: LiteSpeed alone is common on ordinary
// self-hosted sites, so it is only a weak corroborator, never a verdict.

self.CDN_PROVIDERS = self.CDN_PROVIDERS || [];
self.CDN_PROVIDERS.push({
  id: 'litespeed', name: 'LiteSpeed / QUIC.cloud', color: '#f5a623', icon: '⚡',

  knownHeaders: [
    'x-litespeed-cache', 'x-lsadc-cache', 'x-qc-cache', 'x-qc-pop',
    'x-turbo-charged-by',
  ],
  ipConfig: null,
  productType: 'CDN / edge cache (LiteSpeed ADC + QUIC.cloud)',

  freshSignals: () => ({
    litespeedCname: false,
    serverLiteSpeed: false,
    xLitespeedCache: false, xLsadcCache: false,
    xQcCache: false, xQcPop: false, xTurboCharged: false,
    dnsShortTtl: false, dnsVeryShortTtl: false, timingAnomaly: false,
    meta: { qcPop: null },
  }),

  extract(res, body, s) {
    const hR = n => res.headers.get(n) || '';
    if (/^litespeed$/i.test(hR('server').trim())) s.serverLiteSpeed = true;
    if (hR('x-litespeed-cache').trim()) s.xLitespeedCache = true;
    if (hR('x-lsadc-cache').trim())    s.xLsadcCache = true;
    if (hR('x-qc-cache').trim())       s.xQcCache = true;
    const pop = hR('x-qc-pop');
    if (pop.trim()) { s.xQcPop = true; s.meta.qcPop = pop.trim(); }
    if (hR('x-turbo-charged-by').trim()) s.xTurboCharged = true;
  },

  probes: [],

  cnamePatterns: [
    { re: /\.quic\.cloud$/, signal: 'litespeedCname' },
    { re: /\.quicns\.net$/, signal: 'litespeedCname' },
  ],
  ptrPatterns: [],
  orgNames: ['litespeed', 'quic.cloud'],
  mxPatterns: [],
  extractCookies() {},

  score(s) {
    let n = 0;
    if (s.xQcCache)          n = Math.max(n, 92); // QUIC.cloud edge = definitive
    if (s.xQcPop)            n = Math.max(n, 88);
    if (s.litespeedCname)    n = Math.max(n, 82);
    if (s.serverLiteSpeed && (s.xLitespeedCache || s.xLsadcCache)) n = Math.max(n, 80);
    if (s.xLsadcCache)       n += 30;
    if (s.xLitespeedCache)   n += 26;
    if (s.serverLiteSpeed)   n += 22; // weak alone
    if (s.xTurboCharged)     n += 18;
    if (s.ipEvidenceMatch)   n += 10;
    n = Math.min(n, 100);
    let label = 'Unlikely';
    if      (n >= 82) label = 'Confirmed LiteSpeed / QUIC.cloud';
    else if (n >= 60) label = 'Highly Likely LiteSpeed';
    else if (n >= 38) label = 'Possible LiteSpeed';
    else if (n >= 22) label = 'Weak LiteSpeed Indicators';
    return { score: n, label, detected: n >= 22 };
  },
});