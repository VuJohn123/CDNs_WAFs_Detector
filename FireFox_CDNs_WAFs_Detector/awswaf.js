// AWS WAF Provider  (new in v9.5.33)
// ============================================================
// AWS WAF is distinct from Amazon CloudFront (the CDN, tracked separately):
// it is a web application firewall that can be attached to CloudFront, an ALB,
// API Gateway, AppSync or Cognito. When a request is challenged or shown a
// CAPTCHA, AWS WAF sets the DOCUMENTED `x-amzn-waf-action` response header to
// `challenge` or `captcha` (AWS WAF docs). That header is the reliable,
// client-observable signal.
//
// There is no stable AWS-WAF CNAME (the hostname is whatever the protected
// origin uses), so detection is header-only. Per the no-bịa rule we do NOT
// invent a CNAME/header beyond the documented one, and we keep the network
// corroborator (ipEvidenceMatch) as a weak add-on only.
// ============================================================

self.CDN_PROVIDERS = self.CDN_PROVIDERS || [];
self.CDN_PROVIDERS.push({
  id: 'awswaf', name: 'AWS WAF', color: '#ff9900', icon: '🛡️',
  productType: 'WAF (AWS; inline, header-only client spec)',

  // Documented AWS WAF response header. Any other header seen on an AWS-WAF
  // domain is treated as "unknown" by the crowd filter (correct — AWS WAF's
  // only documented client signal is this one).
  knownHeaders: ['x-amzn-waf-action'],
  ipConfig: null,

  freshSignals: () => ({
    awsWafAction: false,      // x-amzn-waf-action present (any value)
    awsWafChallenge: false,   // value is challenge|captcha (documented)
    dnsShortTtl: false, dnsVeryShortTtl: false, timingAnomaly: false,
    meta: {}
  }),

  extract(res, body, s) {
    const a = (res.headers.get('x-amzn-waf-action') || '').trim().toLowerCase();
    if (a) {
      s.awsWafAction = true;
      s.meta.action = a;
      if (a === 'challenge' || a === 'captcha') s.awsWafChallenge = true;
    }
  },

  probes: [],

  cnamePatterns: [],
  ptrPatterns: [],
  orgNames: [], // header-only; avoid a broad "aws" org match (false corroboration)
  mxPatterns: [],
  extractCookies() {},

  score(s) {
    let n = 0;
    if (s.awsWafChallenge)      n = Math.max(n, 82); // documented challenge/captcha
    else if (s.awsWafAction)    n = Math.max(n, 70); // some x-amzn-waf-action value
    if (s.ipEvidenceMatch)      n += 8;
    n = Math.min(n, 100);
    let label = 'Unlikely';
    if      (n >= 70) label = 'Likely AWS WAF (challenge/captcha)';
    else if (n >= 40) label = 'Possible AWS WAF';
    else if (n >= 22) label = 'Weak AWS WAF Indicators';
    return { score: n, label, detected: n >= 22 };
  }
});