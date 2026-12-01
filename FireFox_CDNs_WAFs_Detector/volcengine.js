// Volcengine / ByteDance CDN Provider  v9.5.20 (new in this build)
// ============================================================
// Volcengine (ByteDance's cloud) CDN, also sold internationally as BytePlus
// CDN. One of the largest CDNs in China/Asia by node count.
//
// Client-detectable signals (Volcengine docs + community cdn_rules):
//   Server: Byte-nginx                 — default ByteDance origin/edge banner
//   x-tt-trace-tag / x-tt-trace-id     — ByteDance request trace headers
//   x-tt-logid                         — unique request log id
//   x-bdcdn-cache-status               — ByteDance CDN cache status
//   CNAME → *.volccdn.com / *.vedcdnlb.com / *.bytecdn.cn / *.volcmcdn*.com
// The x-tt-* / x-bdcdn-* prefixes are reserved by Volcengine and are not
// used by unrelated vendors, so they are strong signals.

self.CDN_PROVIDERS = self.CDN_PROVIDERS || [];
self.CDN_PROVIDERS.push({
  id: 'volcengine', name: 'Volcengine / ByteDance CDN', color: '#1664ff', icon: '🌊',

  knownHeaders: [
    'x-tt-trace-tag', 'x-tt-trace-id', 'x-tt-logid', 'x-bdcdn-cache-status',
  ],
  ipConfig: null,
  productType: 'CDN (ByteDance / Volcengine)',

  freshSignals: () => ({
    volcCname: false, serverByteNginx: false,
    xTtTraceTag: false, xTtTraceId: false, xTtLogid: false,
    xBdcdnCacheStatus: false,
    dnsShortTtl: false, dnsVeryShortTtl: false, timingAnomaly: false,
    meta: { logid: null },
  }),

  extract(res, body, s) {
    const hR = n => res.headers.get(n) || '';
    if (/^byte-nginx$/i.test(hR('server').trim())) s.serverByteNginx = true;
    if (hR('x-tt-trace-tag').trim())  s.xTtTraceTag = true;
    if (hR('x-tt-trace-id').trim())   s.xTtTraceId = true;
    const lid = hR('x-tt-logid');
    if (lid.trim()) { s.xTtLogid = true; s.meta.logid = lid.trim(); }
    if (hR('x-bdcdn-cache-status').trim()) s.xBdcdnCacheStatus = true;
  },

  probes: [],

  cnamePatterns: [
    { re: /\.volccdn\.com$/,          signal: 'volcCname' },
    { re: /\.vedcdnlb\.com$/,         signal: 'volcCname' },
    { re: /\.bytecdn\.cn$/,           signal: 'volcCname' },
    { re: /\.volcmcdn[a-z0-9]*\.com$/, signal: 'volcCname' },
    { re: /\.byteplus\.com$/,         signal: 'volcCname' },
  ],
  ptrPatterns: [],
  orgNames: ['volcengine', 'bytedance', 'byteplus'],
  mxPatterns: [],
  extractCookies() {},

  score(s) {
    let n = 0;
    if (s.xTtTraceTag)                              n = Math.max(n, 90);
    if (s.serverByteNginx && (s.xTtLogid || s.xTtTraceId)) n = Math.max(n, 86);
    if (s.volcCname)                                n = Math.max(n, 80);
    if (s.xBdcdnCacheStatus) n += 30;
    if (s.xTtLogid)          n += 26;
    if (s.xTtTraceId)        n += 22;
    if (s.serverByteNginx)   n += 28;
    if (s.ipEvidenceMatch)   n += 10;
    n = Math.min(n, 100);
    let label = 'Unlikely';
    if      (n >= 82) label = 'Confirmed Volcengine / ByteDance CDN';
    else if (n >= 58) label = 'Highly Likely Volcengine';
    else if (n >= 36) label = 'Possible Volcengine';
    else if (n >= 22) label = 'Weak Volcengine Indicators';
    return { score: n, label, detected: n >= 22 };
  },
});