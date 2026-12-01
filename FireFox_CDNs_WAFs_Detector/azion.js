// Azion Edge Platform / CDN Provider  v9.5.20 (new in this build)
// ============================================================
// Azion is a major edge/CDN + edge-firewall platform (strong in LATAM and
// global). Client-detectable signals (Azion docs + WebPageTest agent rules):
//   X-Cache: HIT/MISS from <node>   — Azion edge cache status
//   X-Cache-Key                     — cache key (scheme/host/...)
//   X-Azion-Debug-Cache             — present with Pragma: azion-debug-cache
//   X-Beluga-Cache-Status / -Node   — Azion "Beluga" edge cache layer
//   CNAME → *.azioncdn.net
// Note: X-Cache is a shared header name, so it only counts alongside an
// Azion-specific token (azion/azioncdn/beluga) in the value.

self.CDN_PROVIDERS = self.CDN_PROVIDERS || [];
self.CDN_PROVIDERS.push({
  id: 'azion', name: 'Azion', color: '#e8112d', icon: '🟦',

  knownHeaders: [
    'x-cache', 'x-cache-key', 'x-azion-debug-cache',
    'x-beluga-cache-status', 'x-beluga-node',
  ],
  ipConfig: null,
  productType: 'Edge CDN / edge firewall',

  freshSignals: () => ({
    azionCname: false,
    xCacheAzion: false, xCacheKey: false,
    xAzionDebugCache: false,
    xBelugaCacheStatus: false, xBelugaNode: false,
    dnsShortTtl: false, dnsVeryShortTtl: false, timingAnomaly: false,
    meta: { cacheNode: null },
  }),

  extract(res, body, s) {
    const hR = n => res.headers.get(n) || '';
    const xc = hR('x-cache');
    if (/HIT|MISS/i.test(xc) && /azion|azioncdn|beluga/i.test(xc)) {
      s.xCacheAzion = true; s.meta.cacheNode = xc.trim();
    }
    if (hR('x-cache-key').trim())        s.xCacheKey = true;
    if (hR('x-azion-debug-cache').trim()) s.xAzionDebugCache = true;
    if (hR('x-beluga-cache-status').trim()) s.xBelugaCacheStatus = true;
    if (hR('x-beluga-node').trim())      s.xBelugaNode = true;
  },

  probes: [],

  cnamePatterns: [
    { re: /\.azioncdn\.net$/, signal: 'azionCname' },
    { re: /\.azion\.com$/,    signal: 'azionCname' },
  ],
  ptrPatterns: [],
  orgNames: ['azion'],
  mxPatterns: [],
  extractCookies() {},

  score(s) {
    let n = 0;
    if (s.xBelugaCacheStatus) n = Math.max(n, 88);
    if (s.xAzionDebugCache)   n = Math.max(n, 85);
    if (s.xCacheAzion)        n = Math.max(n, 80);
    if (s.azionCname)         n = Math.max(n, 78);
    if (s.xBelugaNode)        n += 30;
    if (s.xCacheKey)          n += 20;
    if (s.ipEvidenceMatch)    n += 10;
    n = Math.min(n, 100);
    let label = 'Unlikely';
    if      (n >= 80) label = 'Confirmed Azion';
    else if (n >= 58) label = 'Highly Likely Azion';
    else if (n >= 36) label = 'Possible Azion';
    else if (n >= 22) label = 'Weak Azion Indicators';
    return { score: n, label, detected: n >= 22 };
  },
});