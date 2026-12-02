// Cequence Application Security Platform (ASP) Provider  (new in v9.5.33)
// ============================================================
// Cequence ASP (Defender / Mitigator) is an inline API-security and bot-
// management platform. The documented integration fronts the application by
// pointing its DNS CNAME at a Cequence-provided target — e.g.
// `customerapp.example.com` → `customerapp.cequence.cloud` (Cequence docs).
// The `*.cequence.cloud` CNAME suffix is therefore the reliable, documented,
// client-observable signal.
//
// Cequence also injects a `cequence-client-ip` REQUEST header toward the
// origin, but that is a request header (not observable on the response), so
// detection here is CNAME-only. Per the no-bịa rule we do NOT invent a response
// header; knownHeaders is an explicit [] (no provider-specific response vocab).
// ============================================================

self.CDN_PROVIDERS = self.CDN_PROVIDERS || [];
self.CDN_PROVIDERS.push({
  id: 'cequence', name: 'Cequence', color: '#0057b8', icon: '🧬',
  productType: 'API security / bot management (inline; CNAME-based)',

  // No provider-specific response headers — detection is CNAME-only. Explicit []
  // so the no-bịa audit sees this as intentional, not missing.
  knownHeaders: [],
  ipConfig: null,

  freshSignals: () => ({
    cequenceCname: false,
    dnsShortTtl: false, dnsVeryShortTtl: false, timingAnomaly: false,
    meta: {}
  }),

  extract(res, body, s) {},

  probes: [],

  cnamePatterns: [
    { re: /\.cequence\.cloud$/, signal: 'cequenceCname' },
  ],
  ptrPatterns: [],
  orgNames: ['cequence'],
  mxPatterns: [],
  extractCookies() {},

  score(s) {
    let n = 0;
    if (s.cequenceCname)        n = Math.max(n, 85); // documented *.cequence.cloud target
    if (s.ipEvidenceMatch)      n += 10;
    n = Math.min(n, 100);
    let label = 'Unlikely';
    if      (n >= 80) label = 'Likely Cequence';
    else if (n >= 45) label = 'Possible Cequence';
    else if (n >= 22) label = 'Weak Cequence Indicators';
    return { score: n, label, detected: n >= 22 };
  }
});