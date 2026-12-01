// botweak.js — Transparent inline WAAP vendors (Batch 4, v9.5.20)
// ============================================================
// Radware Bot Manager, Wallarm, and Reblaze are real inline WAAP / bot /
// API-security products. Unlike Kasada / Netacea / SafeLine they do NOT
// publish a stable, client-observable header or cookie that can be detected
// from the browser. Per the project's "no bịa / honest confidence" rule we
// therefore do NOT invent signals: each entry fires ONLY when the origin
// literally advertises the vendor in its `Server` banner (a real, observable
// — if weak and optional — signal), and is CAPPED low with an explicit
// "unverified" label. When the banner is absent (the common case) these stay
// silent rather than guessing.
(function () {
  const P = self.CDN_PROVIDERS = self.CDN_PROVIDERS || [];

  function make(spec) {
    const sig = spec.id + 'Server';
    const re = new RegExp(spec.serverRe, 'i');
    P.push({
      id: spec.id, name: spec.name, color: spec.color, icon: spec.icon || '🛡️',
      knownHeaders: [],
      productType: 'WAAP / bot management (inline; unverified client spec)',
      ipConfig: null,

      freshSignals: () => ({
        [sig]: false,
        dnsShortTtl: false, dnsVeryShortTtl: false, timingAnomaly: false,
        meta: {},
      }),

      extract(res, body, s) {
        if (re.test(res.headers.get('server') || '')) s[sig] = true;
      },

      probes: [],
      cnamePatterns: [],
      ptrPatterns: [],
      orgNames: spec.orgs || [spec.name.toLowerCase()],
      mxPatterns: [],
      extractCookies() {},

      score(s) {
        let n = 0;
        if (s[sig]) n = 50;              // literal vendor Server banner only
        if (s.ipEvidenceMatch) n += 8;
        n = Math.min(n, 58);             // hard cap: banner-only, unverified
        let label = 'Unlikely';
        if      (n >= 50) label = `Possible ${spec.name} (server banner only — unverified)`;
        else if (n >= 20) label = `Weak ${spec.name} Indicators`;
        return { score: n, label, detected: n >= 50 };
      },
    });
  }

  make({ id:'radware', name:'Radware Bot Manager', color:'#e4002b', icon:'🛡️',
    serverRe:'^radware(?:\\s|/|$)', orgs:['radware'] });
  make({ id:'wallarm', name:'Wallarm', color:'#0b5fff', icon:'🧱',
    serverRe:'^wallarm(?:\\s|/|$)', orgs:['wallarm'] });
  make({ id:'reblaze', name:'Reblaze (Link11)', color:'#00a3a3', icon:'🧱',
    serverRe:'^reblaze(?:\\s|/|$)', orgs:['reblaze','link11'] });
})();